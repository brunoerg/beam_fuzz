defmodule BeamFuzz.ReportTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Report
  alias BeamFuzz.Test.CleanTarget

  @tag :tmp_dir
  test "collects per-module coverage and formats table + uncovered source lines", %{
    tmp_dir: tmp_dir
  } do
    report =
      Report.collect(CleanTarget,
        corpus_dir: Path.join(tmp_dir, "empty_corpus")
      )

    assert report.target == CleanTarget
    assert report.target_name == "demo_clean"
    assert report.seed_count == 2
    assert report.corpus_count == 0
    assert report.failures == []
    assert report.total_hit > 0
    assert report.total_hit < report.total_lines

    table = Report.format(report)
    assert table =~ "BeamFuzz.Test.DemoParser"
    assert table =~ "TOTAL"
    refute table =~ "Uncovered lines in"

    detailed = Report.format(report, uncovered: true)
    assert detailed =~ "Uncovered lines in BeamFuzz.Test.DemoParser"
    assert detailed =~ "test/support/demo_parser.ex"
    assert detailed =~ "def decode(<<4, _::binary>>) do"

    lcov = Report.format_lcov(report)
    assert lcov =~ "TN:demo_clean"
    assert lcov =~ "SF:test/support/demo_parser.ex"
    assert lcov =~ "DA:"
    assert lcov =~ "LF:#{report.total_lines}"
    assert lcov =~ "LH:#{report.total_hit}"
    assert lcov =~ "end_of_record"

    html = Report.format_html(report)
    assert html =~ "<!DOCTYPE html>"
    assert html =~ "BeamFuzz Coverage"
    assert html =~ "BeamFuzz.Test.DemoParser"
    assert html =~ "class=\"line hit\""
    assert html =~ "class=\"line miss\""
  end
end
