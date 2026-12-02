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

    # Add 1 compact entry hitting a unique rare probe with new_line?: true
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
    bins = Enum.map(sched.entries, & &1.bin)
    assert <<1>> in bins
    assert <<4>> in bins
    refute :binary.copy(<<2>>, 2_000) in bins
  end
end
