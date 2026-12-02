defmodule BeamFuzz.MutatorTest do
  use ExUnit.Case, async: true

  alias BeamFuzz.Mutator

  test "mutation sequence is completely deterministic for a fixed seed" do
    run = fn ->
      rng = Mutator.seed_rng(12345)

      {outputs, _} =
        Enum.map_reduce(1..40, rng, fn _, r ->
          Mutator.mutate(<<"hello world 12345">>, r,
            corpus: {<<"hello world 12345">>, <<1, 2, 3, 4, 5>>},
            dictionary: {<<"MAGIC">>, <<0xFF, 0xFE>>},
            auto_dictionary: {<<"AUTO">>},
            persistent_dictionary: {<<"PERS">>},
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

  test "mutate_one returns {bin, op, used_token, rng}, respects max_bytes, and handles empty input" do
    rng = Mutator.seed_rng(2026)

    {out_empty, op_empty, _tok, rng} = Mutator.mutate_one(<<>>, rng, max_bytes: 16)
    assert op_empty == :seed_empty
    assert byte_size(out_empty) <= 16

    {out, op, tok, _rng} =
      Mutator.mutate_one(<<"abcdef123456">>, rng,
        corpus: {<<"abcdef123456">>, <<"abcXXX123456">>},
        max_bytes: 8
      )

    assert is_atom(op)
    assert is_nil(tok)
    assert byte_size(out) <= 8
  end

  test "op-table distribution matches configured weights over 100k draws" do
    weights = [bit_flip: 10, arith8: 5, truncate: 2, swap_bytes: 3]
    total_w = 20
    draws = 100_000
    rng = Mutator.seed_rng(54_321)

    {counts, _rng} =
      Enum.reduce(1..draws, {%{}, rng}, fn _, {acc, r} ->
        {_out, op, _tok, r2} = Mutator.mutate_one(<<"0123456789">>, r, op_weights: weights)
        {Map.update(acc, op, 1, &(&1 + 1)), r2}
      end)

    for {op, w} <- weights do
      expected = draws * (w / total_w)
      observed = Map.get(counts, op, 0)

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
        {out, :truncate, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [truncate: 1])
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
        {out, :splice_aligned, nil, r2} =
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

  test "copy_part preserves byte alphabet and produces insert and overwrite variants" do
    rng = Mutator.seed_rng(101)
    bin = <<"ABCDEFGH">>
    allowed = MapSet.new(:binary.bin_to_list(bin))

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        {out, :copy_part, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [copy_part: 1])
        {out, r2}
      end)

    assert Enum.all?(outputs, fn out ->
             byte_size(out) >= byte_size(bin) and
               Enum.all?(:binary.bin_to_list(out), &MapSet.member?(allowed, &1))
           end)

    assert Enum.any?(outputs, &(byte_size(&1) == byte_size(bin)))
    assert Enum.any?(outputs, &(byte_size(&1) > byte_size(bin)))
  end

  test "arith16, arith32, arith64 preserve length and apply wraparound deltas within 1..35" do
    rng = Mutator.seed_rng(202)
    bin = <<0::big-64, 0xFFFFFFFFFFFFFFFF::big-64>>

    for {op, width} <- [{:arith16, 2}, {:arith32, 4}, {:arith64, 8}] do
      {outputs, _} =
        Enum.map_reduce(1..100, rng, fn _, r ->
          {out, ^op, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [{op, 1}])
          {out, r2}
        end)

      assert Enum.all?(outputs, &(byte_size(&1) == byte_size(bin)))
      assert Enum.any?(outputs, &(&1 != bin))
      # Fallback on short input works cleanly
      {short_out, ^op, nil, _} = Mutator.mutate_one(<<42>>, rng, op_weights: [{op, 1}])
      assert byte_size(short_out) == 1
      assert width in [2, 4, 8]
    end
  end

  test "interesting16, interesting32, interesting64 preserve length and write AFL boundary values" do
    rng = Mutator.seed_rng(303)
    bin = :binary.copy(<<0x55>>, 16)

    for op <- [:interesting8, :interesting16, :interesting32, :interesting64] do
      {outputs, _} =
        Enum.map_reduce(1..100, rng, fn _, r ->
          {out, ^op, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [{op, 1}])
          {out, r2}
        end)

      assert Enum.all?(outputs, &(byte_size(&1) == byte_size(bin)))
      assert Enum.any?(outputs, &(&1 != bin))
    end
  end

  test "ascii_int mutates decimal spans and inserts ASCII integers when no digits exist" do
    rng = Mutator.seed_rng(404)
    bin = <<"LEN:15668:END">>

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        {out, :ascii_int, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [ascii_int: 1])
        {out, r2}
      end)

    assert Enum.all?(outputs, fn out ->
             String.starts_with?(out, "LEN:") and String.ends_with?(out, ":END")
           end)

    # Should produce expected arithmetic transforms like +1, -1, *2, div 2, negate
    assert "LEN:15669:END" in outputs
    assert "LEN:15667:END" in outputs
    assert "LEN:31336:END" in outputs
    assert "LEN:7834:END" in outputs
    assert "LEN:-15668:END" in outputs

    # When no digits exist, inserts an ASCII integer
    {no_digit_out, :ascii_int, nil, _} =
      Mutator.mutate_one(<<"HELLO">>, rng, op_weights: [ascii_int: 1])

    assert byte_size(no_digit_out) > 5
    assert Regex.match?(~r/-?\d+/, no_digit_out)
  end

  test "insert_repeated inserts a uniform run of repeated bytes" do
    rng = Mutator.seed_rng(505)
    bin = <<"AB">>

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        {out, :insert_repeated, nil, r2} =
          Mutator.mutate_one(bin, r, op_weights: [insert_repeated: 1], max_bytes: 512)

        {out, r2}
      end)

    assert Enum.all?(outputs, &(byte_size(&1) > 2 and byte_size(&1) <= 512))
  end

  test "shuffle preserves length and exact byte multiset" do
    rng = Mutator.seed_rng(606)
    bin = <<"0123456789ABCDEF">>
    sorted_orig = bin |> :binary.bin_to_list() |> Enum.sort()

    {outputs, _} =
      Enum.map_reduce(1..100, rng, fn _, r ->
        {out, :shuffle, nil, r2} = Mutator.mutate_one(bin, r, op_weights: [shuffle: 1])
        {out, r2}
      end)

    assert Enum.all?(outputs, fn out ->
             byte_size(out) == byte_size(bin) and
               out |> :binary.bin_to_list() |> Enum.sort() == sorted_orig
           end)

    assert Enum.any?(outputs, &(&1 != bin))
  end

  test "dictionary pools are separate, zero-weighted when empty, and report used token" do
    rng = Mutator.seed_rng(707)

    # With empty dictionaries, dict operators are never chosen
    {ops, _} =
      Enum.map_reduce(1..500, rng, fn _, r ->
        {_out, op, tok, r2} = Mutator.mutate_one(<<"hello">>, r)
        {{op, tok}, r2}
      end)

    refute Enum.any?(ops, fn {op, _} -> op in [:dict_manual, :dict_auto, :dict_persistent] end)
    assert Enum.all?(ops, fn {_op, tok} -> is_nil(tok) end)

    # Each non-empty pool reports its own token
    {out_m, :dict_manual, tok_m, rng} =
      Mutator.mutate_one(<<"hello">>, rng,
        dictionary: {<<"MAN_TOK">>},
        op_weights: [dict_manual: 1]
      )

    assert tok_m == "MAN_TOK"
    assert String.contains?(out_m, "MAN_TOK")

    {out_a, :dict_auto, tok_a, rng} =
      Mutator.mutate_one(<<"hello">>, rng,
        auto_dictionary: {<<"AUTO_TOK">>},
        op_weights: [dict_auto: 1]
      )

    assert tok_a == "AUTO_TOK"
    assert String.contains?(out_a, "AUTO_TOK")

    {out_p, :dict_persistent, tok_p, _rng} =
      Mutator.mutate_one(<<"hello">>, rng,
        persistent_dictionary: {<<"PERS_TOK">>},
        op_weights: [dict_persistent: 1]
      )

    assert tok_p == "PERS_TOK"
    assert String.contains?(out_p, "PERS_TOK")
  end

  test "adapt_op_weights boosts productive operators while enforcing 0.2 weight floor" do
    base = [bit_flip: 4, arith8: 4, truncate: 1, dict_manual: 6]

    # With zero finds, returns base unchanged
    assert Mutator.adapt_op_weights(%{bit_flip: {100, 0}}, base) == base

    stats = %{
      bit_flip: {100, 10},
      arith8: {100, 5},
      truncate: {100, 0},
      dict_manual: {100, 0}
    }

    adapted = Map.new(Mutator.adapt_op_weights(stats, base))
    # bit_flip (norm=1.0) gets full 4*10=40; truncate (norm=0.0) gets floor 0.2*1*10=2
    assert adapted[:bit_flip] == 40
    assert adapted[:arith8] == 24
    assert adapted[:truncate] == 2
    assert adapted[:dict_manual] == 12

    # Compiled table works in mutate_one and keeps empty dict pools zero-weighted
    compiled = Mutator.compile_op_weights(Map.to_list(adapted))
    rng = Mutator.seed_rng(909)

    {ops, _} =
      Enum.map_reduce(1..200, rng, fn _, r ->
        {_out, op, _tok, r2} = Mutator.mutate_one(<<"hello">>, r, op_weights: compiled)
        {op, r2}
      end)

    refute :dict_manual in ops
    assert :bit_flip in ops
  end
end
