defmodule BeamFuzz.Mutator do
  @moduledoc """
  Deterministic, pure-functional byte mutator for coverage-guided fuzzing.

  Uses an explicit `:rand.state()` (`:exsss`) so any fuzz run can be reproduced
  exactly from its integer seed.

  Supports 12 mutation operators:
  1. Single bit flip
  2. Replace byte with interesting 8-bit boundary value
  3. Byte arithmetic delta (`-16..+16`)
  4. Insert 1..16 random bytes
  5. Delete 1..64 byte slice
  6. Truncate to shorter prefix
  7. Inject dictionary token (insert or overwrite)
  8. Duplicate/repeat slice (`2..8`x, stresses amplification limits)
  9. Splice with another corpus entry
  10. Overwrite slice with `0x00` or `0xFF`
  11. Swap two bytes
  12. Overwrite with interesting 16-bit or 32-bit integer (little or big endian)
  """

  import Bitwise

  @interesting_bytes {0, 1, 2, 16, 32, 64, 127, 128, 129, 252, 253, 254, 255}

  @interesting_ints {
    <<0::little-16>>,
    <<1::little-16>>,
    <<0x7FFF::little-16>>,
    <<0x8000::little-16>>,
    <<0xFFFF::little-16>>,
    <<0::big-16>>,
    <<1::big-16>>,
    <<0x7FFF::big-16>>,
    <<0x8000::big-16>>,
    <<0xFFFF::big-16>>,
    <<0::little-32>>,
    <<1::little-32>>,
    <<0x7FFFFFFF::little-32>>,
    <<0x80000000::little-32>>,
    <<0xFFFFFFFF::little-32>>,
    <<0::big-32>>,
    <<1::big-32>>,
    <<0x7FFFFFFF::big-32>>,
    <<0x80000000::big-32>>,
    <<0xFFFFFFFF::big-32>>
  }

  @default_max_bytes 65_536

  @doc "Creates a deterministic `:exsss` PRNG state from an integer seed."
  @spec seed_rng(integer()) :: :rand.state()
  def seed_rng(seed) when is_integer(seed) do
    :rand.seed_s(:exsss, {seed, seed * 31 + 7, seed * 127 + 13})
  end

  @doc """
  Applies `1..max_rounds` stacked mutations to `bin` and returns `{mutated, rng2}`.

  ## Options

    * `:corpus` — tuple of corpus binaries for splicing (default `{bin}`).
    * `:dictionary` — tuple or list of binary tokens (default `{}`).
    * `:max_bytes` — hard cap on output byte size (default `65_536`).
    * `:max_rounds` — max stacked mutations per call (default `6`).
    * `:repair` — optional `(binary() -> binary())` post-mutation repair function.
    * `:repair_rate` — probability (`0.0..1.0`) of invoking `:repair` (default `0.25`).
  """
  @spec mutate(binary(), :rand.state(), keyword()) :: {binary(), :rand.state()}
  def mutate(bin, rng, opts \\ []) when is_binary(bin) do
    corpus =
      case Keyword.get(opts, :corpus) do
        t when is_tuple(t) and tuple_size(t) > 0 -> t
        list when is_list(list) and list != [] -> List.to_tuple(list)
        _ -> {bin}
      end

    dict =
      case Keyword.get(opts, :dictionary) do
        t when is_tuple(t) -> t
        list when is_list(list) -> List.to_tuple(list)
        _ -> {}
      end

    max_bytes = Keyword.get(opts, :max_bytes, @default_max_bytes)
    max_rounds = Keyword.get(opts, :max_rounds, 6)
    repair = Keyword.get(opts, :repair)
    repair_rate = Keyword.get(opts, :repair_rate, 0.25)

    {rounds, rng} = rand_range(rng, 1, max_rounds)

    {out, rng} =
      Enum.reduce(1..rounds, {bin, rng}, fn _, {cur, r} ->
        apply_one(cur, corpus, dict, r)
      end)

    out =
      if byte_size(out) > max_bytes,
        do: binary_part(out, 0, max_bytes),
        else: out

    if is_function(repair, 1) and repair_rate > 0.0 do
      {roll, rng} = :rand.uniform_s(rng)

      if roll <= repair_rate do
        repaired = repair.(out)

        repaired =
          if byte_size(repaired) > max_bytes,
            do: binary_part(repaired, 0, max_bytes),
            else: repaired

        {repaired, rng}
      else
        {out, rng}
      end
    else
      {out, rng}
    end
  end

  defp apply_one(<<>>, corpus, dict, rng) do
    {choice, rng} = rand_range(rng, 1, 3)

    case choice do
      1 when tuple_size(dict) > 0 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(dict) - 1)
        {elem(dict, idx), rng}

      1 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
        {elem(@interesting_ints, idx), rng}

      2 ->
        {len, rng} = rand_range(rng, 1, 32)
        rand_bytes(len, rng)

      3 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
        {elem(corpus, idx), rng}
    end
  end

  defp apply_one(bin, corpus, dict, rng) do
    len = byte_size(bin)
    {op, rng} = rand_range(rng, 1, 12)

    case op do
      # 1. Single bit flip
      1 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {bit, rng} = rand_range(rng, 0, 7)
        <<pre::binary-size(^pos), byte, post::binary>> = bin
        {<<pre::binary, bxor(byte, 1 <<< bit), post::binary>>, rng}

      # 2. Replace byte with interesting 8-bit value
      2 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_bytes) - 1)
        <<pre::binary-size(^pos), _, post::binary>> = bin
        {<<pre::binary, elem(@interesting_bytes, idx), post::binary>>, rng}

      # 3. Byte arithmetic delta (-16..+16)
      3 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {delta, rng} = rand_range(rng, -16, 16)
        <<pre::binary-size(^pos), byte, post::binary>> = bin
        {<<pre::binary, band(byte + delta, 0xFF), post::binary>>, rng}

      # 4. Insert random bytes (1..16)
      4 ->
        {pos, rng} = rand_range(rng, 0, len)
        {n, rng} = rand_range(rng, 1, 16)
        {ins, rng} = rand_bytes(n, rng)
        <<pre::binary-size(^pos), post::binary>> = bin
        {<<pre::binary, ins::binary, post::binary>>, rng}

      # 5. Delete a slice (1..64)
      5 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {del, rng} = rand_range(rng, 1, min(len - pos, 64))
        <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
        {<<pre::binary, post::binary>>, rng}

      # 6. Truncate
      6 ->
        {new_len, rng} = rand_range(rng, 0, len - 1)
        {binary_part(bin, 0, new_len), rng}

      # 7. Inject dictionary token (insert or overwrite)
      7 ->
        tokens = if tuple_size(dict) > 0, do: dict, else: @interesting_ints
        {idx, rng} = rand_range(rng, 0, tuple_size(tokens) - 1)
        tok = elem(tokens, idx)
        {pos, rng} = rand_range(rng, 0, len)
        {overwrite?, rng} = rand_range(rng, 0, 1)

        if overwrite? == 1 and pos + byte_size(tok) <= len do
          tlen = byte_size(tok)
          <<pre::binary-size(^pos), _::binary-size(^tlen), post::binary>> = bin
          {<<pre::binary, tok::binary, post::binary>>, rng}
        else
          <<pre::binary-size(^pos), post::binary>> = bin
          {<<pre::binary, tok::binary, post::binary>>, rng}
        end

      # 8. Duplicate / repeat a slice (amplification / vector growth)
      8 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {slen, rng} = rand_range(rng, 1, min(len - pos, 64))
        {reps, rng} = rand_range(rng, 2, 8)
        slice = binary_part(bin, pos, slen)
        repeated = :binary.copy(slice, reps)
        <<pre::binary-size(^pos), post::binary>> = bin
        {<<pre::binary, repeated::binary, post::binary>>, rng}

      # 9. Splice with another corpus entry
      9 ->
        {cidx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
        other = elem(corpus, cidx)

        if byte_size(other) == 0 do
          {bin, rng}
        else
          {cut1, rng} = rand_range(rng, 0, len)
          {cut2, rng} = rand_range(rng, 0, byte_size(other))

          {<<binary_part(bin, 0, cut1)::binary,
             binary_part(other, cut2, byte_size(other) - cut2)::binary>>, rng}
        end

      # 10. Overwrite slice with 0x00 or 0xFF
      10 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {slen, rng} = rand_range(rng, 1, min(len - pos, 32))
        {fill_b, rng} = rand_range(rng, 0, 1)
        fill = :binary.copy(if(fill_b == 0, do: <<0>>, else: <<0xFF>>), slen)
        <<pre::binary-size(^pos), _::binary-size(^slen), post::binary>> = bin
        {<<pre::binary, fill::binary, post::binary>>, rng}

      # 11. Swap two bytes
      11 when len >= 2 ->
        {p1, rng} = rand_range(rng, 0, len - 1)
        {p2, rng} = rand_range(rng, 0, len - 1)

        if p1 == p2 do
          {bin, rng}
        else
          {lo, hi} = if p1 < p2, do: {p1, p2}, else: {p2, p1}
          mid_len = hi - lo - 1

          <<a::binary-size(^lo), b1, mid::binary-size(^mid_len), b2, rest::binary>> = bin
          {<<a::binary, b2, mid::binary, b1, rest::binary>>, rng}
        end

      # 12. Overwrite with interesting 16/32-bit integer (or fallback to bit flip if too short)
      _ ->
        {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
        tok = elem(@interesting_ints, idx)
        tlen = byte_size(tok)

        if len >= tlen do
          {pos, rng} = rand_range(rng, 0, len - tlen)
          <<pre::binary-size(^pos), _::binary-size(^tlen), post::binary>> = bin
          {<<pre::binary, tok::binary, post::binary>>, rng}
        else
          {pos, rng} = rand_range(rng, 0, len - 1)
          {bit, rng} = rand_range(rng, 0, 7)
          <<pre::binary-size(^pos), byte, post::binary>> = bin
          {<<pre::binary, bxor(byte, 1 <<< bit), post::binary>>, rng}
        end
    end
  end

  @doc false
  @spec rand_range(:rand.state(), integer(), integer()) :: {integer(), :rand.state()}
  def rand_range(rng, lo, hi) when lo >= hi, do: {lo, rng}

  def rand_range(rng, lo, hi) do
    {v, rng2} = :rand.uniform_s(hi - lo + 1, rng)
    {lo + v - 1, rng2}
  end

  defp rand_bytes(n, rng), do: do_rand_bytes(n, rng, [])

  defp do_rand_bytes(0, rng, acc), do: {:erlang.list_to_binary(acc), rng}

  defp do_rand_bytes(n, rng, acc) do
    {b, rng2} = :rand.uniform_s(256, rng)
    do_rand_bytes(n - 1, rng2, [b - 1 | acc])
  end
end
