defmodule BeamFuzz.EngineTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Corpus, Coverage, Engine, Oracle, Target}
  alias BeamFuzz.Test.{CleanTarget, MagicCrashTarget, TrimLeakTarget}

  @tag :tmp_dir
  test "fuzzes clean target, discovers new coverage, and persists corpus immediately", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    assert {:ok, [summary]} =
             Engine.run([CleanTarget],
               max_runs: 1_500,
               time_ms: 0,
               seed: 42,
               corpus_dir: corpus_dir,
               crashes_dir: crashes_dir,
               save_corpus: true,
               status_interval_ms: 0,
               io: false
             )

    assert summary.target == CleanTarget
    assert summary.execs >= 1_500
    assert summary.crashes == []
    assert summary.lines_hit > 0
    assert summary.features >= summary.lines_hit
    assert summary.corpus_size > 0
    assert summary.corpus_bytes > 0
    assert is_map(summary.op_stats) and map_size(summary.op_stats) > 0
    assert is_integer(summary.persistent_dict_size)
    assert summary.saved_count > 0
    assert length(Corpus.load(corpus_dir, CleanTarget)) == summary.saved_count
  end

  @tag :tmp_dir
  test "coverage-guided loop discovers 4-byte magic FUZZ crash and minimizes it to FUZZ", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    # A blind random fuzzer has a 1 / 2^32 chance per run; OTP 28 :line_counters
    # coverage guidance climbs F -> FU -> FUZ -> FUZZ in a few thousand runs.
    assert {:crashes, [summary]} =
             Engine.run([MagicCrashTarget],
               max_runs: 100_000,
               time_ms: 10_000,
               seed: 2026,
               corpus_dir: corpus_dir,
               crashes_dir: crashes_dir,
               status_interval_ms: 0,
               check_atoms: false,
               io: false
             )

    assert [crash] = summary.crashes
    assert crash.input == "FUZZ"
    assert crash.minimized_size == 4
    assert is_integer(crash.execs_at_crash) and crash.execs_at_crash > 0
    assert crash.execs_at_crash <= summary.execs
    assert File.read!(crash.path) == "FUZZ"
  end

  @tag :tmp_dir
  test "exec_each_step: true and false both respect max_runs and stay deterministic", %{
    tmp_dir: tmp_dir
  } do
    for exec_each? <- [true, false] do
      run = fn tag ->
        {:ok, [sum]} =
          Engine.run([CleanTarget],
            max_runs: 400,
            time_ms: 0,
            seed: 99,
            exec_each_step: exec_each?,
            corpus_dir: Path.join(tmp_dir, "c_#{exec_each?}_#{tag}"),
            crashes_dir: Path.join(tmp_dir, "cr_#{exec_each?}_#{tag}"),
            status_interval_ms: 0,
            io: false
          )

        {sum.execs, sum.features, sum.lines_hit, sum.corpus_size}
      end

      r1 = run.(1)
      r2 = run.(2)
      assert r1 == r2
      assert elem(r1, 0) == 400
    end
  end

  @tag :tmp_dir
  test "corpus trimming reduces bloated corpus bytes on CleanTarget", %{tmp_dir: tmp_dir} do
    {:ok, [with_trim]} =
      Engine.run([CleanTarget],
        max_runs: 5_000,
        time_ms: 0,
        seed: 7,
        trim_corpus: true,
        reduce_inputs: true,
        corpus_dir: Path.join(tmp_dir, "c_trim"),
        crashes_dir: Path.join(tmp_dir, "cr_trim"),
        status_interval_ms: 0,
        io: false
      )

    {:ok, [no_trim]} =
      Engine.run([CleanTarget],
        max_runs: 5_000,
        time_ms: 0,
        seed: 7,
        trim_corpus: false,
        reduce_inputs: false,
        corpus_dir: Path.join(tmp_dir, "c_notrim"),
        crashes_dir: Path.join(tmp_dir, "cr_notrim"),
        status_interval_ms: 0,
        io: false
      )

    assert with_trim.features >= no_trim.features
    assert with_trim.corpus_bytes <= no_trim.corpus_bytes
  end

  @tag :tmp_dir
  test "adaptive_ops: true runs deterministically and updates weights periodically", %{
    tmp_dir: tmp_dir
  } do
    run = fn tag ->
      {:ok, [sum]} =
        Engine.run([CleanTarget],
          max_runs: 1_024,
          time_ms: 0,
          seed: 31,
          adaptive_ops: true,
          adapt_every: 256,
          corpus_dir: Path.join(tmp_dir, "c_adapt_#{tag}"),
          crashes_dir: Path.join(tmp_dir, "cr_adapt_#{tag}"),
          status_interval_ms: 0,
          io: false
        )

      {sum.execs, sum.features, sum.op_stats}
    end

    assert run.(1) == run.(2)
  end

  @tag :tmp_dir
  test "len_control ramps effective_max_bytes upward deterministically from 64B toward max_input_bytes",
       %{tmp_dir: tmp_dir} do
    {:ok, [short_run]} =
      Engine.run([CleanTarget],
        max_runs: 100,
        time_ms: 0,
        seed: 11,
        len_control: 100,
        corpus_dir: Path.join(tmp_dir, "c_s"),
        crashes_dir: Path.join(tmp_dir, "cr_s"),
        status_interval_ms: 0,
        io: false
      )

    {:ok, [long_run]} =
      Engine.run([CleanTarget],
        max_runs: 3_000,
        time_ms: 0,
        seed: 11,
        len_control: 20,
        corpus_dir: Path.join(tmp_dir, "c_l"),
        crashes_dir: Path.join(tmp_dir, "cr_l"),
        status_interval_ms: 0,
        io: false
      )

    assert short_run.effective_max_bytes == 64
    assert long_run.effective_max_bytes > 64
    assert long_run.effective_max_bytes <= 1_024
  end

  # Trim candidates that reach new coverage used to update the global line and
  # feature sets and then be discarded (they didn't keep the trimmed entry's
  # unique features). Those lines were reported as covered, but no corpus
  # input reproduced them and no later input was admitted for them.
  # TrimLeakTarget lost coverage this way on every seed.
  @tag :tmp_dir
  test "every line and feature the engine reports is reproduced by seeds + saved corpus",
       %{tmp_dir: tmp_dir} do
    for seed <- 1..5 do
      corpus_dir = Path.join(tmp_dir, "c_#{seed}")

      {:ok, [summary]} =
        Engine.run([TrimLeakTarget],
          max_runs: 3_000,
          time_ms: 0,
          seed: seed,
          trim_corpus: true,
          corpus_dir: corpus_dir,
          crashes_dir: Path.join(tmp_dir, "cr_#{seed}"),
          save_corpus: true,
          check_atoms: false,
          status_interval_ms: 0,
          io: false
        )

      {lines, features} = replay_coverage(TrimLeakTarget, corpus_dir)

      assert {summary.lines_hit, summary.features} == {MapSet.size(lines), features},
             "seed #{seed}: engine coverage is not reproduced by its saved corpus"
    end
  end

  defp replay_coverage(target, corpus_dir) do
    mods = Target.modules(target)
    inputs = Target.seeds(target) ++ Corpus.load(corpus_dir, target)

    {lines, _buckets, features} =
      Enum.reduce(inputs, {MapSet.new(), %{}, 0}, fn input, {lines, buckets, ft} ->
        Coverage.reset(mods)
        assert :ok == Oracle.check(target, input, check_atoms: false)
        {_, _, lines, buckets, ft} = Coverage.update_features(mods, lines, buckets, ft)
        {lines, buckets, ft}
      end)

    {lines, features}
  end
end
