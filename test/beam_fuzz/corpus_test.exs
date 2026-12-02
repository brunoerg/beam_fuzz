defmodule BeamFuzz.CorpusTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Corpus
  alias BeamFuzz.Test.{CleanTarget, MagicCrashTarget}

  @tag :tmp_dir
  test "saves, deduplicates, loads, and writes crash files", %{tmp_dir: tmp_dir} do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    {:ok, p1} = Corpus.save_one(corpus_dir, CleanTarget, <<1, 2, 3>>)
    {:ok, p2} = Corpus.save_one(corpus_dir, CleanTarget, <<1, 2, 3>>)
    {:ok, p3} = Corpus.save_one(corpus_dir, CleanTarget, <<4, 5>>)

    assert p1 == p2
    assert p1 != p3
    assert Enum.sort(Corpus.load(corpus_dir, CleanTarget)) == [<<1, 2, 3>>, <<4, 5>>]

    crash_path = Corpus.save_crash(crashes_dir, CleanTarget, <<"BOOM">>)
    assert File.read!(crash_path) == <<"BOOM">>
    assert String.contains?(Path.basename(crash_path), "crash-")
  end

  @tag :tmp_dir
  test "minimize (cmin) removes redundant files while preserving 100% line coverage", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")

    # Multiple redundant inputs hitting the exact same branch + unique branches
    inputs = [
      <<>>,
      <<4, 1>>,
      <<4, 1, 2, 3, 4, 5, 6, 7>>,
      <<4, 9, 9, 9>>,
      <<2, 0xAA, 0x55, 1>>,
      <<2, 0xAA, 0x55, 1, 2, 3, 4, 5>>,
      <<3, 2, 10, 20>>
    ]

    Corpus.save_all(corpus_dir, CleanTarget, inputs)
    assert length(Corpus.load(corpus_dir, CleanTarget)) == length(inputs)

    dry = Corpus.minimize(CleanTarget, corpus_dir, dry_run: true)
    assert dry.dry_run
    assert dry.before_count == length(inputs)
    assert dry.after_count < dry.before_count
    assert length(Corpus.load(corpus_dir, CleanTarget)) == length(inputs)

    res = Corpus.minimize(CleanTarget, corpus_dir)
    refute res.dry_run
    assert res.after_count == dry.after_count
    assert res.after_bytes < res.before_bytes
    assert length(Corpus.load(corpus_dir, CleanTarget)) == res.after_count
  end

  @tag :tmp_dir
  test "merge imports minimal new-feature inputs from multiple dirs and skips crashes", %{
    tmp_dir: tmp_dir
  } do
    dest = Path.join(tmp_dir, "dest")
    src1 = Path.join(tmp_dir, "src1")
    src2 = Path.join(tmp_dir, "src2")

    # Seed dest with empty input only
    Corpus.save_all(dest, CleanTarget, [<<>>])

    # src1 has redundant inputs + unique branches
    Corpus.save_all(src1, CleanTarget, [
      <<>>,
      <<4, 1>>,
      <<4, 1, 2, 3, 4, 5, 6>>,
      <<2, 0xAA, 0x55, 1>>
    ])

    # src2 is a flat directory with another unique branch
    File.mkdir_p!(src2)
    File.write!(Path.join(src2, "a.bin"), <<3, 2, 10, 20>>)

    dry = Corpus.merge(CleanTarget, dest, [src1, src2], dry_run: true)
    assert dry.dry_run
    assert dry.added_count > 0
    assert dry.features_after > dry.features_before
    assert length(Corpus.load(dest, CleanTarget)) == 1

    res = Corpus.merge(CleanTarget, dest, [src1, src2])
    refute res.dry_run
    assert res.added_count == dry.added_count
    assert res.added_count < res.candidates_scanned
    assert length(Corpus.load(dest, CleanTarget)) == 1 + res.added_count

    # Verify crashing inputs are skipped on MagicCrashTarget
    m_dest = Path.join(tmp_dir, "m_dest")
    m_src = Path.join(tmp_dir, "m_src")
    Corpus.save_all(m_src, MagicCrashTarget, [<<0, 0, 0, 0>>, "FUZZ", "FUZZ123", "FU"])

    m_res = Corpus.merge(MagicCrashTarget, m_dest, [m_src])
    assert m_res.skipped_crashes == 2
    refute "FUZZ" in Corpus.load(m_dest, MagicCrashTarget)
    assert "FU" in Corpus.load(m_dest, MagicCrashTarget)
  end
end
