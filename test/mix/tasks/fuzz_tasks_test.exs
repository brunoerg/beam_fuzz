defmodule Mix.Tasks.FuzzTasksTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  @tag :tmp_dir
  test "mix fuzz, mix fuzz.cov, and mix fuzz.cmin work end-to-end", %{tmp_dir: tmp_dir} do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    fuzz_out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.run([
          "demo_clean",
          "--time",
          "0",
          "--max-runs",
          "800",
          "--seed",
          "7",
          "--corpus",
          corpus_dir,
          "--crashes",
          crashes_dir,
          "--save-corpus",
          "--status-interval",
          "0"
        ])
      end)

    assert fuzz_out =~ "BeamFuzz"
    assert fuzz_out =~ "[demo_clean]"
    assert fuzz_out =~ "cov="
    assert fuzz_out =~ "ft="
    assert fuzz_out =~ "pdict="
    assert fuzz_out =~ "0 failures"

    cov_out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Cov.run([
          "BeamFuzz.Test.CleanTarget",
          "--corpus",
          corpus_dir,
          "--uncovered"
        ])
      end)

    assert cov_out =~ "Coverage report for demo_clean"
    assert cov_out =~ "BeamFuzz.Test.DemoParser"

    lcov_path = Path.join(tmp_dir, "lcov.info")
    html_path = Path.join(tmp_dir, "cov.html")

    lcov_msg =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Cov.run([
          "demo_clean",
          "--corpus",
          corpus_dir,
          "--format",
          "lcov",
          "--output",
          lcov_path
        ])
      end)

    assert lcov_msg =~ "Wrote lcov coverage report"
    assert File.read!(lcov_path) =~ "end_of_record"

    html_msg =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Cov.run([
          "demo_clean",
          "--corpus",
          corpus_dir,
          "--format",
          "html",
          "--output",
          html_path
        ])
      end)

    assert html_msg =~ "Wrote html coverage report"
    assert File.read!(html_path) =~ "<!DOCTYPE html>"

    cmin_out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Cmin.run([
          "demo_clean",
          "--corpus",
          corpus_dir,
          "--dry-run"
        ])
      end)

    assert cmin_out =~ "[demo_clean] [dry-run]"
    assert cmin_out =~ "files="

    # Replay a passing file and a failing crash file via mix fuzz.repro
    repro_pass = Path.join(tmp_dir, "ok.bin")
    File.write!(repro_pass, <<4, 1, 2, 3>>)

    repro_out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Repro.run(["demo_clean", repro_pass])
      end)

    assert repro_out =~ "[PASS]"
    assert repro_out =~ "OK: 1/1 input(s) passed"

    repro_fail = Path.join(tmp_dir, "boom.bin")
    File.write!(repro_fail, "FUZZ123456")

    assert_raise Mix.Error, ~r/BeamFuzz repro failed/, fn ->
      capture_io(fn ->
        Mix.Tasks.Fuzz.Repro.run([
          "demo_magic_crash",
          repro_fail,
          "--minimize",
          "--no-atom-check"
        ])
      end)
    end

    assert File.read!(repro_fail) == "FUZZ"
  end

  @tag :tmp_dir
  test "mix fuzz --jobs 2 runs multi-core worker pool end-to-end", %{tmp_dir: tmp_dir} do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    pool_out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.run([
          "demo_clean",
          "--jobs",
          "2",
          "--time",
          "0",
          "--max-runs",
          "800",
          "--seed",
          "19",
          "--corpus",
          corpus_dir,
          "--crashes",
          crashes_dir,
          "--status-interval",
          "0"
        ])
      end)

    assert pool_out =~ "BeamFuzz Pool"
    assert pool_out =~ "OK (2 workers):"
    assert pool_out =~ "0 failures"
  end

  test "mix fuzz raises Mix.Error on unknown target, bad --jobs, or invalid option" do
    assert_raise Mix.Error, ~r/Invalid options/, fn ->
      Mix.Tasks.Fuzz.run(["--not-a-real-flag"])
    end

    assert_raise Mix.Error, ~r/Invalid --jobs/, fn ->
      Mix.Tasks.Fuzz.run(["--jobs", "0"])
    end

    assert_raise Mix.Error, ~r/Unknown fuzz target/, fn ->
      Mix.Tasks.Fuzz.run(["does_not_exist_target"])
    end
  end

  @tag :tmp_dir
  test "mix fuzz --cmplog accepts the flag and runs cleanly", %{tmp_dir: tmp_dir} do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.run([
          "demo_clean",
          "--cmplog",
          "--adaptive-ops",
          "--time",
          "0",
          "--max-runs",
          "300",
          "--seed",
          "3",
          "--corpus",
          corpus_dir,
          "--crashes",
          crashes_dir,
          "--status-interval",
          "0"
        ])
      end)

    assert out =~ "[demo_clean]"
    assert out =~ "0 failures"
  end

  @tag :tmp_dir
  test "mix fuzz.merge merges source corpora into destination corpus", %{tmp_dir: tmp_dir} do
    dest = Path.join(tmp_dir, "dest")
    src = Path.join(tmp_dir, "src")
    BeamFuzz.Corpus.save_all(src, BeamFuzz.Test.CleanTarget, [<<4, 1>>, <<2, 0xAA, 0x55, 1>>])

    out =
      capture_io(fn ->
        Mix.Tasks.Fuzz.Merge.run(["demo_clean", "--to", dest, "--from", src])
      end)

    assert out =~ "[demo_clean]"
    assert out =~ "added="
    assert BeamFuzz.Corpus.load(dest, BeamFuzz.Test.CleanTarget) != []
  end
end
