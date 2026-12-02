defmodule BeamFuzz.Test.CleanTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_clean",
    modules: [BeamFuzz.Test.DemoParser],
    invariants: [
      :no_crash,
      :no_atom_leak,
      {:reductions, floor: 50_000, per_byte: 500}
    ],
    dictionary: [<<2, 0xAA, 0x55>>],
    max_input_bytes: 1_024

  alias BeamFuzz.Oracle
  alias BeamFuzz.Test.DemoParser

  @impl true
  def seeds do
    [<<>>, <<1, 0, 2, 10, 20>>]
  end

  @impl true
  def run(input) do
    sliced = Oracle.pad_slice(input)

    case DemoParser.decode(sliced) do
      {:ok, {:blob, payload}} -> Oracle.check_detached(payload, :demo_blob)
      {:ok, _} -> :ok
      {:error, _} -> :ok
    end
  end
end

defmodule BeamFuzz.Test.MagicCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_magic_crash",
    modules: [BeamFuzz.Test.DemoParser],
    invariants: [:no_crash],
    max_input_bytes: 64

  alias BeamFuzz.Test.DemoParser

  @impl true
  def seeds, do: [<<0, 0, 0, 0>>]

  @impl true
  def run(input) do
    DemoParser.decode_buggy(input)
  end
end

defmodule BeamFuzz.Test.AutoDictCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_auto_dict_crash",
    modules: [BeamFuzz.Test.DemoParser],
    invariants: [:no_crash],
    max_input_bytes: 64

  alias BeamFuzz.Test.DemoParser

  @impl true
  def seeds, do: [<<0, 0, 0, 0>>]

  @impl true
  def run(input) do
    DemoParser.decode_magic_header(input)
  end
end
