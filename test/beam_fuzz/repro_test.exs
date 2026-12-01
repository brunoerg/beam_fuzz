defmodule BeamFuzz.ReproTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Repro
  alias BeamFuzz.Test.{CleanTarget, MagicCrashTarget}

  @tag :tmp_dir
  test "replays passing and failing files with formatted stacktraces", %{tmp_dir: tmp_dir} do
    pass_file = Path.join(tmp_dir, "pass.bin")
    File.write!(pass_file, <<1, 0, 2, 10, 20>>)

    pass_report = Repro.replay(CleanTarget, [pass_file])
    assert pass_report.files_checked == 1
    assert pass_report.passed == 1
    assert pass_report.failed == 0
    assert Repro.format(pass_report) =~ "[PASS]"
    assert Repro.format(pass_report) =~ "OK: 1/1 input(s) passed"

    crash_file = Path.join(tmp_dir, "crash.bin")
    File.write!(crash_file, "FUZZ_extra_padding_bytes")

    fail_report = Repro.replay(MagicCrashTarget, [crash_file], check_atoms: false)
    assert fail_report.files_checked == 1
    assert fail_report.passed == 0
    assert fail_report.failed == 1

    formatted = Repro.format(fail_report)
    assert formatted =~ "[FAIL]"
    assert formatted =~ "magic FUZZ crash"
    assert formatted =~ "DemoParser.decode_buggy"
    assert formatted =~ "FAILED: 1/1 input(s) failed"
  end

  @tag :tmp_dir
  test "minimize: true shrinks failing reproducer file in place", %{tmp_dir: tmp_dir} do
    crash_file = Path.join(tmp_dir, "bloated.bin")
    File.write!(crash_file, "FUZZ" <> :binary.copy(<<0x41>>, 40))

    report = Repro.replay(MagicCrashTarget, [crash_file], minimize: true, check_atoms: false)
    assert report.failed == 1
    assert [%{byte_size: 44, minimized_size: 4}] = report.results
    assert File.read!(crash_file) == "FUZZ"
    assert Repro.format(report) =~ "44B -> minimized 4B"
  end

  @tag :tmp_dir
  test "replays all .bin files in a directory and handles empty directories", %{tmp_dir: tmp_dir} do
    empty = Repro.replay(CleanTarget, [tmp_dir])
    assert empty.files_checked == 0
    assert Repro.format(empty) =~ "No crash/input files found"

    File.write!(Path.join(tmp_dir, "a.bin"), <<>>)
    File.write!(Path.join(tmp_dir, "b.bin"), <<4, 1, 2>>)
    File.write!(Path.join(tmp_dir, "ignore.txt"), "not a bin")

    report = Repro.replay(CleanTarget, [tmp_dir])
    assert report.files_checked == 2
    assert report.passed == 2
  end
end
