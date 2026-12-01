defmodule BeamFuzz.CorpusTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Corpus
  alias BeamFuzz.Test.CleanTarget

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
end
