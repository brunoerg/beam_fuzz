defmodule BeamFuzz.EdgeCoverageTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Coverage, EdgeCoverage, Engine}
  alias BeamFuzz.Test.{BenchParser, CleanTarget}

  defmodule OrderSensitiveTarget do
    use BeamFuzz.Target,
      name: "test_order_sensitive",
      modules: [BenchParser],
      invariants: [:no_crash],
      auto_dictionary: false,
      max_input_bytes: 16

    @impl true
    def seeds, do: [<<2, 1, 0>>]

    @impl true
    def run(input), do: BenchParser.decode_order_sensitive(input)
  end

  test "edge coverage distinguishes A -> B from B -> A transitions even when lines match" do
    EdgeCoverage.ensure_started()
    Coverage.instrument!([BenchParser], edge_coverage: true)
    assert Coverage.edge_instrumented?(BenchParser)

    EdgeCoverage.enable()

    try do
      # Order 1: step(1) then step(2)
      EdgeCoverage.reset()
      assert {:ok, :ab} == BenchParser.decode_order_sensitive(<<1, 2, 0>>)
      {new1?, _nft1?, buckets1, _added1, _hits1} = EdgeCoverage.drain(%{})
      assert new1?
      assert map_size(buckets1) > 0

      # Repeating exact same order discovers no new edges
      EdgeCoverage.reset()
      assert {:ok, :ab} == BenchParser.decode_order_sensitive(<<1, 2, 0>>)
      {new_repeat?, _nft_r?, buckets1_again, _added_r, _} = EdgeCoverage.drain(buckets1)
      refute new_repeat?
      assert buckets1_again == buckets1

      # Order 2: step(2) then step(1) -> different transition sequence -> new edge!
      EdgeCoverage.reset()
      assert {:ok, :a} == BenchParser.decode_order_sensitive(<<2, 1, 0>>)
      {new2?, _nft2?, buckets2, _added2, _} = EdgeCoverage.drain(buckets1)
      assert new2?
      assert map_size(buckets2) > map_size(buckets1)
    after
      EdgeCoverage.disable()
      Coverage.instrument!([BenchParser], edge_coverage: false)
    end

    refute Coverage.edge_instrumented?(BenchParser)
  end

  @tag :tmp_dir
  test "Engine with edge_coverage: true tracks edges, solves order-sensitive target, and stays atom-safe",
       %{tmp_dir: tmp_dir} do
    assert {:crashes, [summary]} =
             Engine.run([OrderSensitiveTarget],
               edge_coverage: true,
               max_runs: 10_000,
               time_ms: 0,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "c_ord"),
               crashes_dir: Path.join(tmp_dir, "cr_ord"),
               status_interval_ms: 0,
               io: false
             )

    assert [crash] = summary.crashes
    assert crash.input == <<1, 2, 3>>
    assert summary.edges_hit > 0
    assert summary.edge_features > 0

    # CleanTarget with edge_coverage: true and check_atoms: true must not leak atoms
    assert {:ok, [clean_sum]} =
             Engine.run([CleanTarget],
               edge_coverage: true,
               check_atoms: true,
               max_runs: 500,
               time_ms: 0,
               seed: 7,
               corpus_dir: Path.join(tmp_dir, "c_clean"),
               crashes_dir: Path.join(tmp_dir, "cr_clean"),
               status_interval_ms: 0,
               io: false
             )

    assert clean_sum.crashes == []
    assert clean_sum.edges_hit > 0
  end
end
