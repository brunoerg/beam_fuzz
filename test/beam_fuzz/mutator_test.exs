defmodule BeamFuzz.MutatorTest do
  use ExUnit.Case, async: true

  alias BeamFuzz.Mutator

  test "mutation sequence is completely deterministic for a fixed seed" do
    run = fn ->
      rng = Mutator.seed_rng(12345)

      {outputs, _} =
        Enum.map_reduce(1..40, rng, fn _, r ->
          Mutator.mutate(<<"hello world">>, r,
            corpus: {<<"hello world">>, <<1, 2, 3, 4, 5>>},
            dictionary: {<<"MAGIC">>, <<0xFF, 0xFE>>},
            max_bytes: 128
          )
        end)

      outputs
    end

    assert run.() == run.()
  end

  test "respects max_bytes cap and mutates empty binaries" do
    rng = Mutator.seed_rng(77)

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        Mutator.mutate(<<>>, r, dictionary: [<<1, 2, 3, 4>>], max_bytes: 16)
      end)

    assert Enum.all?(outputs, &(byte_size(&1) <= 16))
    assert Enum.any?(outputs, &(byte_size(&1) > 0))
  end

  test "invokes repair hook when configured" do
    rng = Mutator.seed_rng(99)
    repair = fn bin -> <<"HDR", bin::binary>> end

    {out, _} =
      Mutator.mutate(<<1, 2, 3>>, rng,
        repair: repair,
        repair_rate: 1.0,
        max_bytes: 64
      )

    assert <<"HDR", _::binary>> = out
  end
end
