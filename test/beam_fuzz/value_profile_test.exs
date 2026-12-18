defmodule BeamFuzz.ValueProfileTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{CmpLog, Engine}
  alias BeamFuzz.Test.{BenchParser, CleanTarget}

  defmodule XorDerivedTarget do
    use BeamFuzz.Target,
      name: "test_xor_derived",
      modules: [BenchParser],
      invariants: [:no_crash],
      auto_dictionary: false,
      max_input_bytes: 32

    @impl true
    def seeds, do: [<<0, 0, 0, 0>>]

    @impl true
    def run(input), do: BenchParser.decode_xor_derived(input)
  end

  test "value-profile tracks matching bit progress for integers and prefix progress for binaries" do
    CmpLog.enable_value_profile()

    try do
      vp = CmpLog.new_vp_state()

      # Integer with 0 matching bits vs target 0xFF (8 differing bits -> 56 matching bits)
      _ = CmpLog.cmp(10, :==, 0x00, 0xFF)
      {new1?, vp, added1, hits1} = CmpLog.drain_value_profile(vp)
      assert new1?
      assert added1 == 1
      assert [{:__vp__, _, 1}] = hits1

      # Repeating same distance yields no new feature
      _ = CmpLog.cmp(10, :==, 0x00, 0xFF)
      {new2?, vp, added2, _} = CmpLog.drain_value_profile(vp)
      refute new2?
      assert added2 == 0

      # Getting 1 bit closer (0x01 vs 0xFF -> 57 matching bits) yields a new VP feature!
      _ = CmpLog.cmp(10, :==, 0x01, 0xFF)
      {new3?, vp, added3, _} = CmpLog.drain_value_profile(vp)
      assert new3?
      assert added3 == 1

      # Binary prefix progress: "A___" vs "ABCD" -> "AB__" vs "ABCD" -> new VP feature
      _ = CmpLog.cmp(20, :==, "A___", "ABCD")
      {new4?, vp, _, _} = CmpLog.drain_value_profile(vp)
      assert new4?

      _ = CmpLog.cmp(20, :==, "AB__", "ABCD")
      {new5?, _vp, _, _} = CmpLog.drain_value_profile(vp)
      assert new5?
    after
      CmpLog.disable_value_profile()
    end
  end

  @tag :tmp_dir
  test "value_profile: true climbs XOR-transformed 32-bit comparison bit-by-bit", %{
    tmp_dir: tmp_dir
  } do
    # Over seeds 1..100 the climb finds the crash for ~60% of seeds within 50k
    # runs and ~95% within 150k (median ~30k runs). The run is deterministic for
    # a given seed; the budget is sized so the pinned seed isn't a coin flip
    # that any unrelated engine change can tip.
    assert {:crashes, [summary]} =
             Engine.run([XorDerivedTarget],
               value_profile: true,
               cmplog: false,
               max_runs: 150_000,
               time_ms: 0,
               seed: 42,
               corpus_dir: Path.join(tmp_dir, "c_xor"),
               crashes_dir: Path.join(tmp_dir, "cr_xor"),
               status_interval_ms: 0,
               io: false
             )

    assert [crash] = summary.crashes
    assert crash.input == <<Bitwise.bxor(0x1337_C0DE, 0x5A5A_5A5A)::big-32>>
    assert summary.vp_features > 0
  end

  @tag :tmp_dir
  test "value_profile: true stays deterministic and does not leak atoms on CleanTarget", %{
    tmp_dir: tmp_dir
  } do
    run = fn tag ->
      {:ok, [sum]} =
        Engine.run([CleanTarget],
          value_profile: true,
          check_atoms: true,
          max_runs: 500,
          time_ms: 0,
          seed: 7,
          corpus_dir: Path.join(tmp_dir, "c_#{tag}"),
          crashes_dir: Path.join(tmp_dir, "cr_#{tag}"),
          status_interval_ms: 0,
          io: false
        )

      {sum.execs, sum.features, sum.vp_features, sum.corpus_size}
    end

    r1 = run.(1)
    r2 = run.(2)
    assert r1 == r2
    assert elem(r1, 2) > 0
  end
end
