defmodule BeamFuzz.PoolTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Corpus, Pool}
  alias BeamFuzz.Test.{CleanTarget, MagicCrashTarget}

  @tag :tmp_dir
  test "runs multiple OS BEAM workers in parallel and aggregates stats + saved corpus", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    assert {:ok, agg} =
             Pool.run([CleanTarget],
               jobs: 2,
               time_s: 0,
               max_runs: 1_200,
               seed: 42,
               corpus_dir: corpus_dir,
               crashes_dir: crashes_dir,
               save_corpus: true,
               status_interval_s: 0,
               sync_interval_s: 1,
               io: false
             )

    assert agg.jobs == 2
    assert agg.total_execs >= 1_200
    assert agg.crashes == []
    assert agg.worker_errors == []
    assert [target_stat] = agg.targets
    assert target_stat.target == CleanTarget
    assert target_stat.lines_hit > 0
    assert Corpus.load(corpus_dir, CleanTarget) != []
  end

  @tag :tmp_dir
  test "multi-core pool detects crash, aborts sibling workers, and saves minimized reproducer", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    assert {:crashes, agg} =
             Pool.run([MagicCrashTarget],
               jobs: 2,
               time_s: 10,
               max_runs: 100_000,
               seed: 2026,
               corpus_dir: corpus_dir,
               crashes_dir: crashes_dir,
               save_corpus: false,
               status_interval_s: 0,
               check_atoms: false,
               io: false
             )

    assert [crash | _] = agg.crashes
    assert crash.minimized_size == 4
    assert File.read!(crash.path) == "FUZZ"
  end
end
