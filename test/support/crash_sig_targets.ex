defmodule BeamFuzz.Test.CrashSigBugs do
  @moduledoc false
  # Three distinct bugs whose raw failure reasons embed input-derived values.

  def run(<<?A, rest::binary>>) do
    {:ok, _} = classify(rest)
    :ok
  end

  def run(<<?B, rest::binary>>), do: strict(rest)
  def run(<<?C, rest::binary>>), do: raise("bad payload #{inspect(rest)}")
  def run(_), do: :ok

  def only_b(<<?B, rest::binary>>), do: strict(rest)
  def only_b(_), do: :ok

  defp classify("never-matches-anything" <> _ = rest), do: {:ok, rest}
  defp classify(rest), do: {:rejected, rest}

  defp strict("zzzz-only"), do: :ok

  # Bug A (>= 4 bytes containing "XY") shrinks into Bug B (contains "X") if the
  # minimizer accepts any failure instead of the same signature.
  def slippery(input) do
    cond do
      byte_size(input) >= 4 and :binary.match(input, "XY") != :nomatch ->
        raise ArgumentError, "bug A"

      :binary.match(input, "X") != :nomatch ->
        raise KeyError, "bug B"

      true ->
        :ok
    end
  end
end

defmodule BeamFuzz.Test.MultiValueCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_multi_value_crash",
    modules: [BeamFuzz.Test.CrashSigBugs],
    invariants: [:no_crash],
    max_input_bytes: 32

  @impl true
  def seeds, do: ["A1", "B1", "C1", "ok"]

  @impl true
  def run(input), do: BeamFuzz.Test.CrashSigBugs.run(input)
end

defmodule BeamFuzz.Test.SingleBugCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_single_bug_crash",
    modules: [BeamFuzz.Test.CrashSigBugs],
    invariants: [:no_crash],
    max_input_bytes: 32

  @impl true
  def seeds, do: ["B1", "Bxyz"]

  @impl true
  def run(input), do: BeamFuzz.Test.CrashSigBugs.only_b(input)
end

defmodule BeamFuzz.Test.SlipperyCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "demo_slippery_crash",
    modules: [BeamFuzz.Test.CrashSigBugs],
    invariants: [:no_crash],
    max_input_bytes: 32

  @impl true
  def seeds, do: ["..XY.."]

  @impl true
  def run(input), do: BeamFuzz.Test.CrashSigBugs.slippery(input)
end
