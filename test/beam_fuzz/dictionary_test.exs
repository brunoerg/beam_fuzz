defmodule BeamFuzz.DictionaryTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Dictionary, Engine}
  alias BeamFuzz.Test.{AutoDictCrashTarget, DemoParser}

  test "extracts binary magic strings and integer constants from BEAM modules (including structs)" do
    tokens = Dictionary.extract([DemoParser, BeamFuzz.Report])

    assert "BEAMFUZZ" in tokens
    assert <<0xAA>> in tokens
    assert <<0x55>> in tokens
    assert Enum.uniq(tokens) == tokens
  end

  @tag :tmp_dir
  test "auto-dictionary cracks an 8-byte single-shot magic header without manual dictionary", %{
    tmp_dir: tmp_dir
  } do
    corpus_dir = Path.join(tmp_dir, "corpus")
    crashes_dir = Path.join(tmp_dir, "crashes")

    assert {:crashes, [summary]} =
             Engine.run([AutoDictCrashTarget],
               max_runs: 20_000,
               time_ms: 5_000,
               seed: 77,
               corpus_dir: corpus_dir,
               crashes_dir: crashes_dir,
               status_interval_ms: 0,
               check_atoms: false,
               io: false
             )

    assert summary.dict_size > 0
    assert [crash] = summary.crashes
    assert crash.input == "BEAMFUZZ"
    assert File.read!(crash.path) == "BEAMFUZZ"
  end
end
