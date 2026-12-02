defmodule BeamFuzz.Mutator do
  @moduledoc """
  Deterministic, pure-functional byte mutator for coverage-guided fuzzing.

  Uses an explicit `:rand.state()` (`:exsss`) so any fuzz run can be reproduced
  exactly from its integer seed.

  Supports weighted mutation operators (configured via `:op_weights`):
    * `:bit_flip` — flip a single bit
    * `:interesting8` — replace a byte with an interesting 8-bit boundary value
    * `:arith8` — byte arithmetic delta (`-16..+16`)
    * `:insert_bytes` — insert `1..16` random bytes
    * `:erase_bytes` — delete an AFL-distributed block slice
    * `:truncate` — low-weight prefix truncation keeping at least `div(len, 2)` bytes
    * `:dict` — inject dictionary token (insert or overwrite)
    * `:duplicate` — duplicate/repeat an AFL-distributed slice (`2..8`x)
    * `:splice_aligned` — AFL-style splice inside the differing byte range of two corpus entries
    * `:splice` — low-weight unaligned splice with another corpus entry
    * `:fill` — overwrite an AFL-distributed slice with `0x00` or `0xFF`
    * `:swap_bytes` — swap two bytes
    * `:interesting_int` — overwrite with an interesting 16-bit or 32-bit integer (LE or BE)
  """

  import Bitwise

  @type op ::
          :bit_flip
          | :interesting8
          | :arith8
          | :insert_bytes
          | :erase_bytes
          | :truncate
          | :dict
          | :duplicate
          | :splice_aligned
          | :splice
          | :fill
          | :swap_bytes
          | :interesting_int
          | :seed_empty

  @default_op_weights [
    {:bit_flip, 4},
    {:interesting8, 4},
    {:arith8, 4},
    {:insert_bytes, 4},
    {:erase_bytes, 4},
    {:truncate, 1},
    {:dict, 4},
    {:duplicate, 3},
    {:splice_aligned, 4},
    {:splice, 1},
    {:fill, 3},
    {:swap_bytes, 3},
    {:interesting_int, 4}
  ]

  {default_cum_rev, default_total} =
    Enum.reduce(@default_op_weights, {[], 0}, fn {op, w}, {acc, sum} ->
      next = sum + w
      {[{next, op} | acc], next}
    end)

  @default_cum_table default_cum_rev |> Enum.reverse() |> List.to_tuple()
  @default_total_weight default_total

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

  @doc "Returns the default `{operator, weight}` table."
  @spec default_op_weights() :: [{op(), pos_integer()}]
  def default_op_weights, do: @default_op_weights

  @doc "Creates a deterministic `:exsss` PRNG state from an integer seed."
  @spec seed_rng(integer()) :: :rand.state()
  def seed_rng(seed) when is_integer(seed) do
    :rand.seed_s(:exsss, {seed, seed * 31 + 7, seed * 127 + 13})
  end

  @doc """
  Applies `1..max_rounds` stacked mutations to `bin` and returns `{mutated, rng2}`.

  ## Options

    * `:corpus` — tuple or list of corpus binaries for splicing (default `{bin}`).
    * `:dictionary` — tuple or list of binary tokens (default `{}`).
    * `:max_bytes` — hard cap on output byte size (default `65_536`).
    * `:max_rounds` — max stacked mutations per call (default `6`).
    * `:op_weights` — optional `[{op, weight}]` or `%{op => weight}` override.
    * `:repair` — optional `(binary() -> binary())` post-mutation repair function.
    * `:repair_rate` — probability (`0.0..1.0`) of invoking `:repair` (default `0.25`).
  """
  @spec mutate(binary(), :rand.state(), keyword()) :: {binary(), :rand.state()}
  def mutate(bin, rng, opts \\ []) when is_binary(bin) do
    max_bytes = Keyword.get(opts, :max_bytes, @default_max_bytes)
    max_rounds = Keyword.get(opts, :max_rounds, 6)
    repair = Keyword.get(opts, :repair)
    repair_rate = Keyword.get(opts, :repair_rate, 0.25)

    {rounds, rng} = rand_range(rng, 1, max_rounds)

    {out, rng} =
      Enum.reduce(1..rounds, {bin, rng}, fn _, {cur, r} ->
        {next, _op, r2} = mutate_one(cur, r, opts)
        {next, r2}
      end)

    out = clamp_bytes(out, max_bytes)
    maybe_repair(out, repair, repair_rate, max_bytes, rng)
  end

  @doc """
  Applies a single weighted mutation operator to `bin` and returns
  `{mutated, op_atom, rng2}`.

  Respects `:corpus`, `:dictionary`, `:max_bytes`, and `:op_weights`.
  Does not invoke `:repair` (call `maybe_repair/5` or `mutate/3` for repair).
  """
  @spec mutate_one(binary(), :rand.state(), keyword()) :: {binary(), op(), :rand.state()}
  def mutate_one(bin, rng, opts \\ []) when is_binary(bin) do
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
    op_weights = Keyword.get(opts, :op_weights)

    {out, op, rng2} =
      if bin == <<>> do
        {res, r} = mutate_empty(corpus, dict, rng)
        {res, :seed_empty, r}
      else
        {op, rng1} = pick_op(op_weights, rng)
        {res, r} = apply_op(op, bin, corpus, dict, rng1)
        {res, op, r}
      end

    {clamp_bytes(out, max_bytes), op, rng2}
  end

  @doc """
  Applies `repair.(bin)` with probability `repair_rate` and clamps the result
  to `max_bytes`. Returns `{bin2, rng2}`.
  """
  @spec maybe_repair(
          binary(),
          (binary() -> binary()) | nil,
          float(),
          pos_integer(),
          :rand.state()
        ) :: {binary(), :rand.state()}
  def maybe_repair(bin, repair, repair_rate, max_bytes, rng)
      when is_function(repair, 1) and repair_rate > 0.0 do
    {roll, rng2} = :rand.uniform_s(rng)

    if roll <= repair_rate do
      {clamp_bytes(repair.(bin), max_bytes), rng2}
    else
      {bin, rng2}
    end
  end

  def maybe_repair(bin, _repair, _repair_rate, _max_bytes, rng), do: {bin, rng}

  @doc """
  AFL-style block length selection biased toward small values (`1..limit`).

  With probability 1/2 picks from `1..32`, with 1/4 from `32..128`, and with
  1/4 from `128..1500` (and rarely up to `32_768` when `limit > 1500`), always
  clamped to `1..limit`.
  """
  @spec choose_block_len(:rand.state(), pos_integer()) :: {pos_integer(), :rand.state()}
  def choose_block_len(rng, limit) when is_integer(limit) and limit <= 1, do: {1, rng}

  def choose_block_len(rng, limit) when is_integer(limit) and limit > 1 do
    {tier, rng} = :rand.uniform_s(4, rng)

    case tier do
      t when t <= 2 ->
        rand_range(rng, 1, min(32, limit))

      3 ->
        if limit > 32 do
          rand_range(rng, 32, min(128, limit))
        else
          rand_range(rng, 1, limit)
        end

      4 ->
        cond do
          limit > 1_500 ->
            {rare, rng} = :rand.uniform_s(10, rng)

            if rare == 1 do
              rand_range(rng, 1_500, min(32_768, limit))
            else
              rand_range(rng, 128, 1_500)
            end

          limit > 128 ->
            rand_range(rng, 128, limit)

          true ->
            rand_range(rng, 1, limit)
        end
    end
  end

  # --- Operator selection ----------------------------------------------------

  defp pick_op(nil, rng) do
    {roll, rng2} = :rand.uniform_s(@default_total_weight, rng)
    {lookup_cum(@default_cum_table, 0, roll), rng2}
  end

  defp pick_op({cum_table, total}, rng) when is_tuple(cum_table) and total > 0 do
    {roll, rng2} = :rand.uniform_s(total, rng)
    {lookup_cum(cum_table, 0, roll), rng2}
  end

  defp pick_op(weights, rng) when is_map(weights) do
    weights
    |> Map.to_list()
    |> Enum.sort_by(&elem(&1, 0))
    |> pick_op(rng)
  end

  defp pick_op(weights, rng) when is_list(weights) do
    {cum_rev, total} =
      Enum.reduce(weights, {[], 0}, fn
        {op, w}, {acc, sum} when is_integer(w) and w > 0 ->
          next = sum + w
          {[{next, op} | acc], next}

        _, acc ->
          acc
      end)

    if total > 0 do
      cum_table = cum_rev |> Enum.reverse() |> List.to_tuple()
      {roll, rng2} = :rand.uniform_s(total, rng)
      {lookup_cum(cum_table, 0, roll), rng2}
    else
      pick_op(nil, rng)
    end
  end

  defp lookup_cum(table, idx, roll) do
    {bound, op} = elem(table, idx)

    if roll <= bound do
      op
    else
      lookup_cum(table, idx + 1, roll)
    end
  end

  # --- Empty input seeding ---------------------------------------------------

  defp mutate_empty(corpus, dict, rng) do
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

  # --- Operators -------------------------------------------------------------

  defp apply_op(:bit_flip, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {bit, rng} = rand_range(rng, 0, 7)
    <<pre::binary-size(^pos), byte, post::binary>> = bin
    {<<pre::binary, bxor(byte, 1 <<< bit), post::binary>>, rng}
  end

  defp apply_op(:interesting8, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_bytes) - 1)
    <<pre::binary-size(^pos), _, post::binary>> = bin
    {<<pre::binary, elem(@interesting_bytes, idx), post::binary>>, rng}
  end

  defp apply_op(:arith8, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {delta, rng} = rand_range(rng, -16, 16)
    <<pre::binary-size(^pos), byte, post::binary>> = bin
    {<<pre::binary, band(byte + delta, 0xFF), post::binary>>, rng}
  end

  defp apply_op(:insert_bytes, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len)
    {n, rng} = rand_range(rng, 1, 16)
    {ins, rng} = rand_bytes(n, rng)
    <<pre::binary-size(^pos), post::binary>> = bin
    {<<pre::binary, ins::binary, post::binary>>, rng}
  end

  defp apply_op(:erase_bytes, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {del, rng} = choose_block_len(rng, len - pos)
    <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
    {<<pre::binary, post::binary>>, rng}
  end

  defp apply_op(:truncate, bin, _corpus, _dict, rng) do
    len = byte_size(bin)

    if len <= 1 do
      {<<>>, rng}
    else
      min_len = div(len, 2)
      {new_len, rng} = rand_range(rng, min_len, len - 1)
      {binary_part(bin, 0, new_len), rng}
    end
  end

  defp apply_op(:dict, bin, _corpus, dict, rng) do
    len = byte_size(bin)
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
  end

  defp apply_op(:duplicate, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {slen, rng} = choose_block_len(rng, len - pos)
    {reps, rng} = rand_range(rng, 2, 8)
    slice = binary_part(bin, pos, slen)
    repeated = :binary.copy(slice, reps)
    <<pre::binary-size(^pos), post::binary>> = bin
    {<<pre::binary, repeated::binary, post::binary>>, rng}
  end

  defp apply_op(:splice_aligned, bin, corpus, _dict, rng) do
    {cidx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
    other = elem(corpus, cidx)
    min_len = min(byte_size(bin), byte_size(other))

    case diff_bounds(bin, other, min_len) do
      {f, l} when l - f >= 2 ->
        {cut, rng} = rand_range(rng, f + 1, l - 1)

        {<<binary_part(bin, 0, cut)::binary,
           binary_part(other, cut, byte_size(other) - cut)::binary>>, rng}

      _ ->
        unaligned_splice(bin, other, rng)
    end
  end

  defp apply_op(:splice, bin, corpus, _dict, rng) do
    {cidx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
    other = elem(corpus, cidx)
    unaligned_splice(bin, other, rng)
  end

  defp apply_op(:fill, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {slen, rng} = choose_block_len(rng, len - pos)
    {fill_b, rng} = rand_range(rng, 0, 1)
    fill = :binary.copy(if(fill_b == 0, do: <<0>>, else: <<0xFF>>), slen)
    <<pre::binary-size(^pos), _::binary-size(^slen), post::binary>> = bin
    {<<pre::binary, fill::binary, post::binary>>, rng}
  end

  defp apply_op(:swap_bytes, bin, _corpus, _dict, rng) do
    len = byte_size(bin)

    if len < 2 do
      apply_op(:bit_flip, bin, {}, {}, rng)
    else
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
    end
  end

  defp apply_op(:interesting_int, bin, _corpus, _dict, rng) do
    len = byte_size(bin)
    {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
    tok = elem(@interesting_ints, idx)
    tlen = byte_size(tok)

    if len >= tlen do
      {pos, rng} = rand_range(rng, 0, len - tlen)
      <<pre::binary-size(^pos), _::binary-size(^tlen), post::binary>> = bin
      {<<pre::binary, tok::binary, post::binary>>, rng}
    else
      apply_op(:bit_flip, bin, {}, {}, rng)
    end
  end

  # --- Helpers ---------------------------------------------------------------

  defp unaligned_splice(bin, <<>>, rng), do: {bin, rng}

  defp unaligned_splice(bin, other, rng) do
    {cut1, rng} = rand_range(rng, 0, byte_size(bin))
    {cut2, rng} = rand_range(rng, 0, byte_size(other))

    {<<binary_part(bin, 0, cut1)::binary,
       binary_part(other, cut2, byte_size(other) - cut2)::binary>>, rng}
  end

  defp diff_bounds(_bin, _other, min_len) when min_len < 3, do: :none

  defp diff_bounds(bin, other, min_len) do
    f = :binary.longest_common_prefix([bin, other])

    if f >= min_len do
      :none
    else
      l = last_diff_offset(bin, other, min_len - 1, f)
      {f, l}
    end
  end

  defp last_diff_offset(_bin, _other, idx, f) when idx <= f, do: f

  defp last_diff_offset(bin, other, idx, f) do
    if :binary.at(bin, idx) != :binary.at(other, idx) do
      idx
    else
      last_diff_offset(bin, other, idx - 1, f)
    end
  end

  defp clamp_bytes(bin, max_bytes) do
    if byte_size(bin) > max_bytes, do: binary_part(bin, 0, max_bytes), else: bin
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
