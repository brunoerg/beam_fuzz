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

  test "mutate_one returns {bin, op, rng}, respects max_bytes, and handles empty input" do
    rng = Mutator.seed_rng(2026)

    {out_empty, op_empty, rng} = Mutator.mutate_one(<<>>, rng, max_bytes: 16)
    assert op_empty == :seed_empty
    assert byte_size(out_empty) <= 16

    {out, op, _rng} =
      Mutator.mutate_one(<<"abcdef123456">>, rng,
        corpus: {<<"abcdef123456">>, <<"abcXXX123456">>},
        max_bytes: 8
      )

    assert is_atom(op)
    assert byte_size(out) <= 8
  end

  test "op-table distribution matches configured weights over 100k draws" do
    weights = [bit_flip: 10, arith8: 5, truncate: 2, swap_bytes: 3]
    total_w = 20
    draws = 100_000
    rng = Mutator.seed_rng(54_321)

    {counts, _rng} =
      Enum.reduce(1..draws, {%{}, rng}, fn _, {acc, r} ->
        {_out, op, r2} = Mutator.mutate_one(<<"0123456789">>, r, op_weights: weights)
        {Map.update(acc, op, 1, &(&1 + 1)), r2}
      end)

    for {op, w} <- weights do
      expected = draws * (w / total_w)
      observed = Map.get(counts, op, 0)
      # Within 4 standard deviations (~0.6% relative at 100k draws)
      assert abs(observed - expected) < 4 * :math.sqrt(expected),
             "op #{op}: observed #{observed}, expected #{expected}"
    end
  end

  test "choose_block_len always stays within 1..limit and biases toward small lengths" do
    rng = Mutator.seed_rng(1111)

    for limit <- [1, 2, 16, 64, 500, 5_000] do
      {vals, _} =
        Enum.map_reduce(1..500, rng, fn _, r ->
          Mutator.choose_block_len(r, limit)
        end)

      assert Enum.all?(vals, &(&1 >= 1 and &1 <= limit))
    end

    {large_vals, _} =
      Enum.map_reduce(1..10_000, rng, fn _, r ->
        Mutator.choose_block_len(r, 2_000)
      end)

    small_share = Enum.count(large_vals, &(&1 <= 32)) / 10_000
    assert small_share > 0.45 and small_share < 0.55
  end

  test "truncate keeps at least div(len, 2) bytes" do
    rng = Mutator.seed_rng(333)
    bin = :binary.copy(<<"A">>, 20)

    {outputs, _} =
      Enum.map_reduce(1..200, rng, fn _, r ->
        {out, :truncate, r2} = Mutator.mutate_one(bin, r, op_weights: [truncate: 1])
        {out, r2}
      end)

    assert Enum.all?(outputs, fn out ->
             byte_size(out) >= 10 and byte_size(out) <= 19
           end)
  end

  test "splice_aligned preserves common prefix and suffix" do
    rng = Mutator.seed_rng(777)
    a = <<"PRE__111111__SUF">>
    b = <<"PRE__222222__SUF">>

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        {out, :splice_aligned, r2} =
          Mutator.mutate_one(a, r, corpus: {b}, op_weights: [splice_aligned: 1])

        {out, r2}
      end)

    for out <- outputs do
      assert byte_size(out) == byte_size(a)
      assert binary_part(out, 0, 5) == "PRE__"
      assert binary_part(out, byte_size(out) - 5, 5) == "__SUF"
      assert out != a
      assert out != b
    end
  end
end
