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
  end

  test "mix fuzz raises Mix.Error on unknown target or invalid option" do
    assert_raise Mix.Error, ~r/Invalid options/, fn ->
      Mix.Tasks.Fuzz.run(["--not-a-real-flag"])
    end

    assert_raise Mix.Error, ~r/Unknown fuzz target/, fn ->
      Mix.Tasks.Fuzz.run(["does_not_exist_target"])
    end
  end
end
