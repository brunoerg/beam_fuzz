defmodule BeamFuzz.ExUnitHelperTest do
  use ExUnit.Case, async: true

  use BeamFuzz.ExUnit,
    target: BeamFuzz.Test.CleanTarget,
    mutations: 30,
    seed: 101
end

defmodule BeamFuzz.ExUnitEtfTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "ex_unit_etf_clean",
    modules: [],
    invariants: [:no_crash, :no_atom_leak],
    input_format: :etf,
    custom_mutate_rate: 1.0,
    max_input_bytes: 1_024

  @impl true
  def seeds do
    [
      :erlang.term_to_binary(%{cmd: :ping, seq: 1}),
      :erlang.term_to_binary(%{cmd: :pong, seq: 2})
    ]
  end

  @impl true
  def run(input) do
    try do
      _ = :erlang.binary_to_term(input, [:safe])
      :ok
    rescue
      ArgumentError -> :ok
    end
  end
end

defmodule BeamFuzz.ExUnitEtfHelperTest do
  use ExUnit.Case, async: false

  use BeamFuzz.ExUnit,
    target: BeamFuzz.ExUnitEtfTarget,
    mutations: 40,
    seed: 202,
    check_atoms: true
end
