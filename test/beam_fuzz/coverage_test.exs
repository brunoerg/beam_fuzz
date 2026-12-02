defmodule BeamFuzz.CoverageTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Coverage
  alias BeamFuzz.Test.DemoParser

  test "OTP native coverage is supported and instruments modules in memory" do
    assert Coverage.supported?()
    assert :ok == Coverage.instrument!([DemoParser])
    assert Coverage.instrumented?(DemoParser)
    assert Coverage.total_lines([DemoParser]) > 0
  end

  test "reset and update track newly discovered lines and log2 hit buckets" do
    Coverage.instrument!([DemoParser])

    Coverage.reset([DemoParser])
    assert MapSet.size(Coverage.hit_set([DemoParser])) == 0

    _ = DemoParser.decode(<<>>)
    {new_line1?, new_bucket1?, hit1, buckets1} = Coverage.update([DemoParser], MapSet.new(), %{})
    assert new_line1?
    assert new_bucket1?
    assert MapSet.size(hit1) > 0

    # Re-running the same input discovers no new lines or buckets
    Coverage.reset([DemoParser])
    _ = DemoParser.decode(<<>>)
    {new_line2?, new_bucket2?, hit2, buckets2} = Coverage.update([DemoParser], hit1, buckets1)
    refute new_line2?
    refute new_bucket2?
    assert hit2 == hit1

    # Exercising a new branch discovers new lines
    Coverage.reset([DemoParser])
    _ = DemoParser.decode(<<2, 0xAA, 0x55, 1, 2, 3>>)
    {new_line3?, new_bucket3?, hit3, _buckets3} = Coverage.update([DemoParser], hit2, buckets2)
    assert new_line3?
    assert new_bucket3?
    assert MapSet.size(hit3) > MapSet.size(hit2)
  end

  test "hit_bucket maps counts to AFL/libFuzzer 8-bucket classes" do
    assert Coverage.hit_bucket(1) == 1
    assert Coverage.hit_bucket(2) == 2
    assert Coverage.hit_bucket(3) == 3
    assert Coverage.hit_bucket(4) == 4
    assert Coverage.hit_bucket(7) == 4
    assert Coverage.hit_bucket(8) == 5
    assert Coverage.hit_bucket(15) == 5
    assert Coverage.hit_bucket(16) == 6
    assert Coverage.hit_bucket(31) == 6
    assert Coverage.hit_bucket(32) == 7
    assert Coverage.hit_bucket(127) == 7
    assert Coverage.hit_bucket(128) == 8
    assert Coverage.hit_bucket(1_000) == 8
    assert Coverage.feature_count(%{{DemoParser, 0} => 0xFF}) == 8
  end

  test "hit_features returns {mod, probe_idx, bucket} tuples for hit counters" do
    Coverage.instrument!([DemoParser])
    Coverage.reset([DemoParser])
    _ = DemoParser.decode(<<>>)
    _ = DemoParser.decode(<<>>)
    _ = DemoParser.decode(<<>>)

    features = Coverage.hit_features([DemoParser])
    assert features != []

    assert Enum.all?(features, fn {mod, idx, b} ->
             mod == DemoParser and is_integer(idx) and b in 1..8
           end)

    assert Enum.any?(features, fn {_mod, _idx, b} -> b == 3 end)
  end

  test "update_features tracks distinct {probe, bucket} feature count via bitmasks" do
    Coverage.instrument!([DemoParser])

    Coverage.reset([DemoParser])
    _ = DemoParser.decode(<<>>)
    {nl1?, nf1?, h1, b1, ft1} = Coverage.update_features([DemoParser], MapSet.new(), %{}, 0)
    assert nl1?
    assert nf1?
    assert ft1 > 0
    assert ft1 == Coverage.feature_count(b1)

    # Calling decode twice in one reset hits a higher bucket (count=2) -> new feature without new line!
    Coverage.reset([DemoParser])
    _ = DemoParser.decode(<<>>)
    _ = DemoParser.decode(<<>>)
    {nl2?, nf2?, _h2, b2, ft2} = Coverage.update_features([DemoParser], h1, b1, ft1)
    refute nl2?
    assert nf2?
    assert ft2 > ft1
    assert ft2 == Coverage.feature_count(b2)
  end
end
