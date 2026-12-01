defmodule BeamFuzz.ExUnitHelperTest do
  use ExUnit.Case, async: true

  use BeamFuzz.ExUnit,
    target: BeamFuzz.Test.CleanTarget,
    mutations: 30,
    seed: 101
end
