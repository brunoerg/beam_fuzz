defmodule BeamFuzz.PoolTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Corpus, Pool}
  alias BeamFuzz.Test.{CleanTarget, MagicCrashTarget, RuntimeMagicCrashTarget}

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

  test "worker_profile assigns AFL++-style heterogeneous roles across cores" do
    assert {:uniform, []} = Pool.worker_profile(1, 1)
    assert {:uniform, []} = Pool.worker_profile(2, 4, heterogeneous: false)

    assert {:main, []} = Pool.worker_profile(1, 6)
    assert {:cmplog, [cmplog: true]} = Pool.worker_profile(2, 6)
    assert {:mopt, [adaptive_ops: true, adapt_every: 25_000]} = Pool.worker_profile(3, 6)
    assert {:deep_havoc, [mutate_depth: 8, trim_corpus: false]} = Pool.worker_profile(4, 6)
    assert {:havoc, [mutate_depth: 5]} = Pool.worker_profile(5, 6)
    assert {:havoc, [mutate_depth: 3]} = Pool.worker_profile(6, 6)
  end

  @tag :tmp_dir
  test "heterogeneous pool automatically assigns a CmpLog worker and solves runtime magic", %{
    tmp_dir: tmp_dir
  } do
    assert {:crashes, agg} =
             Pool.run([RuntimeMagicCrashTarget],
               jobs: 2,
               heterogeneous: true,
               time_s: 10,
               max_runs: 20_000,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "corpus"),
               crashes_dir: Path.join(tmp_dir, "crashes"),
               status_interval_s: 0,
               check_atoms: false,
               io: false
             )

    assert agg.worker_roles == %{1 => :main, 2 => :cmplog}
    assert [_crash | _] = agg.crashes
  end
end
