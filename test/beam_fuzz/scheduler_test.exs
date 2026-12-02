defmodule BeamFuzz.SchedulerTest do
  use ExUnit.Case, async: true

  alias BeamFuzz.{Mutator, Scheduler}

  test "prioritizes rare, compact, and recently discovered corpus entries" do
    sched = Scheduler.new(16)

    # Add 5 large common entries all hitting the exact same common probe
    sched =
      Enum.reduce(1..5, sched, fn i, s ->
        bin = :binary.copy(<<i>>, 1_024)
        {:added, s2} = Scheduler.add(s, bin, [{Mod, 1}], false)
        s2
      end)

    # Add 1 compact entry hitting a unique rare probe with new_cov?: true
    rare_bin = <<0xDE, 0xAD>>
    {:added, sched} = Scheduler.add(sched, rare_bin, [{Mod, 99}], true)

    assert Scheduler.size(sched) == 6
    assert {:duplicate, _} = Scheduler.add(sched, rare_bin, [{Mod, 99}], false)

    rng = Mutator.seed_rng(1234)

    {picks, _} =
      Enum.map_reduce(1..600, rng, fn _, r ->
        Scheduler.pick(sched, r)
      end)

    rare_picks = Enum.count(picks, &(&1 == rare_bin))

    # Uniform would be ~100/600 (~16.7%); weighted energy scheduling should pick it much more often.
    assert rare_picks > 200
  end

  test "eviction at max_corpus preserves rare compact entries over bloated common ones" do
    sched = Scheduler.new(3)
    {:added, sched} = Scheduler.add(sched, <<1>>, [{Mod, 1}, {Mod, 99}], true)
    {:added, sched} = Scheduler.add(sched, :binary.copy(<<2>>, 2_000), [{Mod, 1}], false)
    {:added, sched} = Scheduler.add(sched, :binary.copy(<<3>>, 500), [{Mod, 1}], false)
    {:added, sched} = Scheduler.add(sched, <<4>>, [{Mod, 2}], true)

    assert Scheduler.size(sched) == 3
    bins = Enum.map(Scheduler.entries(sched), & &1.bin)
    assert <<1>> in bins
    assert <<4>> in bins
    refute :binary.copy(<<2>>, 2_000) in bins
  end

  test "sole holder of a feature is never evicted when another candidate exists" do
    sched = Scheduler.new(3)
    huge_sole = :binary.copy(<<1>>, 10_000)
    {:added, sched} = Scheduler.add(sched, huge_sole, [{Mod, 1, 1}, {Mod, 42, 3}], false)
    {:added, sched} = Scheduler.add(sched, <<2>>, [{Mod, 1, 1}], false)
    {:added, sched} = Scheduler.add(sched, <<3>>, [{Mod, 1, 1}], false)

    # Adding a 4th entry must evict one of the non-sole-holders (<<2>> or <<3>>), never huge_sole.
    {:added, sched} = Scheduler.add(sched, <<4>>, [{Mod, 7, 1}], true)

    bins = Enum.map(Scheduler.entries(sched), & &1.bin)
    assert huge_sole in bins
    assert <<4>> in bins
    assert Scheduler.size(sched) == 3
  end

  test "new-feature-only entry (same probe, new bucket) receives rarity bonus and is favored" do
    sched = Scheduler.new(8)

    sched =
      Enum.reduce(1..5, sched, fn i, s ->
        {:added, s2} = Scheduler.add(s, <<"common", i>>, [{Mod, 1, 1}], false, exec: i)
        s2
      end)

    # Same probe {Mod, 1}, but bucket 4 instead of bucket 1
    {:added, sched} = Scheduler.add(sched, <<"bucket4">>, [{Mod, 1, 4}], true, exec: 10)

    [ft_entry] = Enum.filter(Scheduler.entries(sched), &(&1.bin == <<"bucket4">>))
    [common_entry | _] = Enum.filter(Scheduler.entries(sched), &(&1.bin != <<"bucket4">>))

    assert ft_entry.favored?
    assert Map.fetch!(sched.feature_freq, {Mod, 1, 4}) == 1

    ft_w = Scheduler.entry_weight(ft_entry, sched.feature_freq, 10, ft_entry.favored?)
    common_w = Scheduler.entry_weight(common_entry, sched.feature_freq, 10, common_entry.favored?)
    assert ft_w > common_w
  end

  test "weight of a heavily-picked non-productive entry decreases after periodic rebuild" do
    sched = Scheduler.new(8, rebuild_every: 64)
    {:added, sched} = Scheduler.add(sched, <<"a">>, [{Mod, 1, 1}], true, exec: 0)
    {:added, sched} = Scheduler.add(sched, <<"b">>, [{Mod, 2, 1}], true, exec: 0)

    [entry_a, entry_b] = Scheduler.entries(sched)
    w_before = Scheduler.entry_weight(entry_a, sched.feature_freq, sched.current_exec, true)

    # Simulate 2048 fruitless picks of entry_a (triggers rebuilds + fuzz-level decay)
    sched =
      Enum.reduce(1..2_048, sched, fn _, s ->
        Scheduler.record(s, entry_a.id, :nothing)
      end)

    entry_a_after = Map.fetch!(sched.entries, entry_a.id)
    entry_b_after = Map.fetch!(sched.entries, entry_b.id)

    w_a_after =
      Scheduler.entry_weight(entry_a_after, sched.feature_freq, sched.current_exec, true)

    w_b_after =
      Scheduler.entry_weight(entry_b_after, sched.feature_freq, sched.current_exec, true)

    assert entry_a_after.picks == 2_048
    assert entry_a_after.finds == 0
    assert w_a_after < w_before
    assert w_a_after < w_b_after

    # Verify schedule_tuple actually reflects the lower weight of entry_a
    slots = Tuple.to_list(sched.schedule_tuple)
    a_slots = Enum.count(slots, &(&1 == 0))
    b_slots = Enum.count(slots, &(&1 == 1))
    assert a_slots < b_slots
  end

  test "compactness distinguishes <=64, <=512, <=4096 and recency expires after 10k execs" do
    base = %{
      id: 0,
      bin: <<>>,
      hash: <<>>,
      size: 32,
      features: [{Mod, 1, 1}],
      new_cov?: true,
      picks: 0,
      finds: 0,
      added_at_exec: 100,
      favored?: true
    }

    freq = %{{Mod, 1, 1} => 1}

    w_small = Scheduler.entry_weight(%{base | size: 32}, freq, 100, true)
    w_med = Scheduler.entry_weight(%{base | size: 256}, freq, 100, true)
    w_large = Scheduler.entry_weight(%{base | size: 2_048}, freq, 100, true)
    w_huge = Scheduler.entry_weight(%{base | size: 8_192}, freq, 100, true)

    assert w_small > w_med
    assert w_med > w_large
    assert w_large > w_huge

    w_recent = Scheduler.entry_weight(base, freq, 5_000, true)
    w_stale = Scheduler.entry_weight(base, freq, 15_000, true)
    assert w_recent > w_stale
  end

  test "favored set picks smallest holder per feature with ties broken by lowest id" do
    sched = Scheduler.new(16)
    {:added, sched} = Scheduler.add(sched, :binary.copy(<<1>>, 100), [{Mod, 1, 1}], false)
    {:added, sched} = Scheduler.add(sched, <<2, 2>>, [{Mod, 1, 1}], false)
    {:added, sched} = Scheduler.add(sched, <<3, 3>>, [{Mod, 1, 1}], false)

    [e0, e1, e2] = Scheduler.entries(sched)
    refute e0.favored?
    assert e1.favored?
    refute e2.favored?
    assert MapSet.equal?(Scheduler.favored_ids(sched), MapSet.new([e1.id]))
  end

  test "pick/2 and pick_entry/2 are deterministic for a fixed seed" do
    sched = Scheduler.new(16)
    {:added, sched} = Scheduler.add(sched, <<"a">>, [{Mod, 1, 1}], true, exec: 1)
    {:added, sched} = Scheduler.add(sched, <<"bb">>, [{Mod, 2, 1}], true, exec: 2)
    {:added, sched} = Scheduler.add(sched, <<"ccc">>, [{Mod, 1, 2}], true, exec: 3)

    run = fn ->
      rng = Mutator.seed_rng(4242)

      {seq, _} =
        Enum.map_reduce(1..100, rng, fn _, r ->
          {id, bin, r2} = Scheduler.pick_entry(sched, r)
          {{id, bin}, r2}
        end)

      seq
    end

    assert run.() == run.()
  end

  test "incremental feature_freq, count, total_bytes, and hashes match full recompute" do
    rng = Mutator.seed_rng(98_765)
    sched = Scheduler.new(12, rebuild_every: 16)

    {sched, _rng} =
      Enum.reduce(1..200, {sched, rng}, fn step, {s, r} ->
        {len, r} = Mutator.rand_range(r, 1, 64)
        {byte, r} = Mutator.rand_range(r, 0, 255)
        bin = <<step::16, :binary.copy(<<byte>>, len)::binary>>

        {num_ft, r} = Mutator.rand_range(r, 0, 5)

        {features, r} =
          Enum.map_reduce(1..max(num_ft, 1), r, fn _, r_acc ->
            {probe, r_acc} = Mutator.rand_range(r_acc, 0, 15)
            {bucket, r_acc} = Mutator.rand_range(r_acc, 1, 8)
            {{Mod, probe, bucket}, r_acc}
          end)

        features = if num_ft == 0, do: [], else: features
        {:added, s} = Scheduler.add(s, bin, features, rem(step, 3) == 0, exec: step * 10)

        # Interleave some picks/records
        {id, _b, r} = Scheduler.pick_entry(s, r)
        s = Scheduler.record(s, id, if(rem(step, 7) == 0, do: :new_coverage, else: :nothing))

        # Check invariants against full recompute
        entries_list = Scheduler.entries(s)

        expected_freq =
          Enum.reduce(entries_list, %{}, fn e, acc ->
            Enum.reduce(e.features, acc, fn ft, m -> Map.update(m, ft, 1, &(&1 + 1)) end)
          end)

        expected_bytes = Enum.sum(Enum.map(entries_list, & &1.size))
        expected_hashes = MapSet.new(entries_list, & &1.hash)

        assert s.feature_freq == expected_freq
        assert Scheduler.size(s) == length(entries_list)
        assert Scheduler.total_bytes(s) == expected_bytes
        assert s.hashes == expected_hashes

        {s, r}
      end)

    assert Scheduler.size(sched) <= 12
  end

  test "replace/4 preserves id and stats, updates total_bytes/hashes, and drops hash collisions" do
    sched = Scheduler.new(16)
    {:added, sched} = Scheduler.add(sched, <<"1234567890">>, [{Mod, 1, 1}], true, exec: 10)
    {:added, sched} = Scheduler.add(sched, <<"short">>, [{Mod, 2, 1}], true, exec: 20)

    [e0, e1] = Scheduler.entries(sched)
    sched = Scheduler.record(sched, e0.id, :new_coverage)
    sched = Scheduler.record(sched, e0.id, :nothing)

    assert Scheduler.needs_trim?(sched, e0.id)

    # Replace e0 with smaller unique binary
    assert {:replaced, sched} = Scheduler.replace(sched, e0.id, <<"123">>, trimmed?: true)
    refute Scheduler.needs_trim?(sched, e0.id)
    assert Scheduler.size(sched) == 2
    assert Scheduler.total_bytes(sched) == 3 + 5
    assert Scheduler.member?(sched, :crypto.hash(:sha256, <<"123">>))
    refute Scheduler.member?(sched, :crypto.hash(:sha256, <<"1234567890">>))

    [e0_after, _] = Scheduler.entries(sched)
    assert e0_after.id == e0.id
    assert e0_after.picks == 2
    assert e0_after.finds == 1

    # Replacing e0 with e1's binary collides -> drops e0 as duplicate
    assert {:dropped_duplicate, sched} = Scheduler.replace(sched, e0.id, <<"short">>)
    assert Scheduler.size(sched) == 1
    assert Scheduler.total_bytes(sched) == 5
    assert [%{id: id}] = Scheduler.entries(sched)
    assert id == e1.id
  end

  test "reduction-aware scheduling prefers fast entries in favored set and penalizes slow entries" do
    sched = Scheduler.new(16)

    # Small but very slow entry (5 bytes * 5000 reductions = 25000)
    {:added, sched} =
      Scheduler.add(sched, <<"slow!">>, [{Mod, 1, 1}], true, exec: 1, reductions: 5_000)

    # Slightly larger but 100x faster entry (10 bytes * 50 reductions = 500)
    {:added, sched} =
      Scheduler.add(sched, <<"fast_input">>, [{Mod, 1, 1}], true, exec: 2, reductions: 50)

    # Another normal fast entry on a different feature so average reductions stay moderate
    {:added, sched} =
      Scheduler.add(sched, <<"other">>, [{Mod, 2, 1}], true, exec: 3, reductions: 50)

    [slow_e, fast_e, _other_e] = Scheduler.entries(sched)
    refute slow_e.favored?
    assert fast_e.favored?
    assert slow_e.reductions == 5_000
    assert fast_e.reductions == 50

    w_slow = Scheduler.entry_weight(slow_e, sched.feature_freq, 10, true, 100)
    w_fast = Scheduler.entry_weight(fast_e, sched.feature_freq, 10, true, 100)
    assert w_fast > w_slow
  end
end
