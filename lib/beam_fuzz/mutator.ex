defmodule BeamFuzz.Mutator do
  @moduledoc """
  Deterministic, pure-functional byte mutator for coverage-guided fuzzing.

  Uses an explicit `:rand.state()` (`:exsss`) so any fuzz run can be reproduced
  exactly from its integer seed.

  Supports weighted mutation operators (configured via `:op_weights`):
    * `:bit_flip` — flip a single bit
    * `:interesting8` — replace a byte with an AFL interesting 8-bit value
    * `:interesting16` — overwrite with an AFL interesting 16-bit integer (LE or BE)
    * `:interesting32` — overwrite with an AFL interesting 32-bit integer (LE or BE)
    * `:interesting64` — overwrite with an AFL interesting 64-bit integer (LE or BE)
    * `:arith8` — byte arithmetic delta (`±1..35`) with wraparound
    * `:arith16` — 16-bit LE/BE arithmetic delta (`±1..35`) with wraparound
    * `:arith32` — 32-bit LE/BE arithmetic delta (`±1..35`) with wraparound
    * `:arith64` — 64-bit LE/BE arithmetic delta (`±1..35`) with wraparound
    * `:ascii_int` — mutate an ASCII decimal integer (`+1, -1, ×2, ÷2, rand, negate`)
    * `:insert_bytes` — insert `1..16` random bytes
    * `:insert_repeated` — insert `choose_block_len` copies of a byte (`0x00`, `0xFF`, or random)
    * `:erase_bytes` — delete an AFL-distributed block slice
    * `:truncate` — low-weight prefix truncation keeping at least `div(len, 2)` bytes
    * `:copy_part` — copy a random block to a random destination (insert or overwrite)
    * `:duplicate` — duplicate/repeat an AFL-distributed slice (`2..8`x)
    * `:fill` — overwrite an AFL-distributed slice with `0x00` or `0xFF`
    * `:swap_bytes` — swap two bytes
    * `:shuffle` — shuffle a small window (`2..8` bytes)
    * `:splice_aligned` — AFL-style splice inside the differing byte range of two corpus entries
    * `:splice` — low-weight unaligned splice with another corpus entry
    * `:dict_manual` — inject token from `:dictionary` pool (zero-weighted when empty)
    * `:dict_auto` — inject token from `:auto_dictionary` pool (zero-weighted when empty)
    * `:dict_persistent` — inject token from `:persistent_dictionary` pool (zero-weighted when empty)
    * `:dict_torc` — inject token from `:torc_dictionary` CmpLog/TORC pool (zero-weighted when empty)
  """

  import Bitwise

  @type op ::
          :bit_flip
          | :interesting8
          | :interesting16
          | :interesting32
          | :interesting64
          | :arith8
          | :arith16
          | :arith32
          | :arith64
          | :ascii_int
          | :insert_bytes
          | :insert_repeated
          | :erase_bytes
          | :truncate
          | :copy_part
          | :duplicate
          | :fill
          | :swap_bytes
          | :shuffle
          | :splice_aligned
          | :splice
          | :dict_manual
          | :dict_auto
          | :dict_persistent
          | :dict_torc
          | :seed_empty

  @arith_max 35
  @default_max_bytes 65_536

  @default_op_weights [
    {:bit_flip, 4},
    {:interesting8, 3},
    {:interesting16, 3},
    {:interesting32, 3},
    {:interesting64, 2},
    {:arith8, 4},
    {:arith16, 4},
    {:arith32, 4},
    {:arith64, 2},
    {:ascii_int, 4},
    {:insert_bytes, 3},
    {:insert_repeated, 2},
    {:erase_bytes, 3},
    {:truncate, 1},
    {:copy_part, 3},
    {:duplicate, 2},
    {:fill, 2},
    {:swap_bytes, 2},
    {:shuffle, 2},
    {:splice_aligned, 4},
    {:splice, 1},
    {:dict_manual, 6},
    {:dict_auto, 6},
    {:dict_persistent, 6},
    {:dict_torc, 6}
  ]

  # Precompute cumulative tables for all 16 combinations of {manual?, auto?, persistent?, torc?}.
  @default_cum_tables (for m? <- [false, true],
                           a? <- [false, true],
                           p? <- [false, true],
                           t? <- [false, true],
                           into: %{} do
                         {cum_rev, total} =
                           Enum.reduce(@default_op_weights, {[], 0}, fn {op, w}, {acc, sum} ->
                             enabled? =
                               case op do
                                 :dict_manual -> m?
                                 :dict_auto -> a?
                                 :dict_persistent -> p?
                                 :dict_torc -> t?
                                 _ -> true
                               end

                             if enabled? and w > 0 do
                               next = sum + w
                               {[{next, op} | acc], next}
                             else
                               {acc, sum}
                             end
                           end)

                         {{m?, a?, p?, t?}, {cum_rev |> Enum.reverse() |> List.to_tuple(), total}}
                       end)

  # AFL interesting values (merged with BeamFuzz boundary bytes).
  @interesting_8_vals Enum.uniq([
                        -128,
                        -1,
                        0,
                        1,
                        2,
                        16,
                        32,
                        64,
                        100,
                        127,
                        128,
                        129,
                        252,
                        253,
                        254,
                        255
                      ])

  @interesting_bytes @interesting_8_vals
                     |> Enum.map(&band(&1, 0xFF))
                     |> Enum.uniq()
                     |> List.to_tuple()

  @interesting_16_vals Enum.uniq(
                         @interesting_8_vals ++
                           [-32_768, -129, 128, 255, 256, 512, 1_000, 1_024, 4_096, 32_767]
                       )

  @interesting_16_bins (for v <- @interesting_16_vals,
                            bin <- [
                              <<band(v, 0xFFFF)::little-16>>,
                              <<band(v, 0xFFFF)::big-16>>
                            ] do
                          bin
                        end)
                       |> Enum.uniq()
                       |> List.to_tuple()

  @interesting_32_vals Enum.uniq(
                         @interesting_16_vals ++
                           [
                             -2_147_483_648,
                             -100_663_046,
                             -32_769,
                             32_768,
                             65_535,
                             65_536,
                             100_663_045,
                             2_147_483_647
                           ]
                       )

  @interesting_32_bins (for v <- @interesting_32_vals,
                            bin <- [
                              <<band(v, 0xFFFFFFFF)::little-32>>,
                              <<band(v, 0xFFFFFFFF)::big-32>>
                            ] do
                          bin
                        end)
                       |> Enum.uniq()
                       |> List.to_tuple()

  @interesting_64_vals Enum.uniq(
                         @interesting_32_vals ++
                           [
                             -9_223_372_036_854_775_808,
                             9_223_372_036_854_775_807,
                             0x100000000
                           ]
                       )

  @interesting_64_bins (for v <- @interesting_64_vals,
                            bin <- [
                              <<band(v, 0xFFFFFFFFFFFFFFFF)::little-64>>,
                              <<band(v, 0xFFFFFFFFFFFFFFFF)::big-64>>
                            ] do
                          bin
                        end)
                       |> Enum.uniq()
                       |> List.to_tuple()

  @interesting_ascii_ints @interesting_32_vals
                          |> Enum.map(&Integer.to_string/1)
                          |> List.to_tuple()

  @doc "Returns the default `{operator, weight}` table."
  @spec default_op_weights() :: [{op(), pos_integer()}]
  def default_op_weights, do: @default_op_weights

  @doc """
  Computes adapted operator weights (MOpt-lite) from `op_stats` (`%{op => {uses, finds}}`).

  Each operator weight is computed as:

      w_i = floor_i + (default_i - floor_i) * normalized(finds_i / uses_i)

  where `floor_i = floor_ratio * default_i` (default `floor_ratio: 0.2`) so no
  operator is ever starved. Returns integer weights scaled by `scale` (default
  `10`) to preserve fractional precision. If no operator has recorded any finds,
  returns `base_weights` unchanged.
  """
  @spec adapt_op_weights(
          %{optional(op()) => {non_neg_integer(), non_neg_integer()}},
          [{op(), pos_integer()}],
          keyword()
        ) :: [{op(), pos_integer()}]
  def adapt_op_weights(op_stats, base_weights \\ @default_op_weights, opts \\ [])
      when is_map(op_stats) and is_list(base_weights) do
    floor_ratio = Keyword.get(opts, :floor, 0.2)
    scale = Keyword.get(opts, :scale, 10)

    rates =
      Enum.map(base_weights, fn {op, default_w} ->
        rate =
          case Map.fetch(op_stats, op) do
            {:ok, {uses, finds}} when uses > 0 and finds > 0 -> finds / uses
            _ -> 0.0
          end

        {op, default_w, rate}
      end)

    max_rate =
      rates
      |> Enum.map(&elem(&1, 2))
      |> Enum.max(fn -> 0.0 end)

    if max_rate <= 0.0 do
      base_weights
    else
      Enum.map(rates, fn {op, default_w, rate} ->
        norm = rate / max_rate
        floor_w = floor_ratio * default_w
        adapted = floor_w + (default_w - floor_w) * norm
        {op, max(round(adapted * scale), 1)}
      end)
    end
  end

  @doc """
  Precompiles a `[{op, weight}]` table into an O(1) lookup map across all 16
  combinations of empty/non-empty dictionary pools. Pass the returned value as
  `op_weights:` to `mutate_one/3` or `mutate/3` to avoid per-call table builds.
  """
  @spec compile_op_weights([{op(), non_neg_integer()}]) :: {:compiled, map()}
  def compile_op_weights(weights) when is_list(weights) do
    tables =
      for m? <- [false, true],
          a? <- [false, true],
          p? <- [false, true],
          t? <- [false, true],
          into: %{} do
        {cum_rev, total} =
          Enum.reduce(weights, {[], 0}, fn
            {op, w}, {acc, sum} when is_integer(w) and w > 0 ->
              enabled? =
                case op do
                  :dict_manual -> m?
                  :dict -> m?
                  :dict_auto -> a?
                  :dict_persistent -> p?
                  :dict_torc -> t?
                  _ -> true
                end

              if enabled? do
                next = sum + w
                {[{next, op} | acc], next}
              else
                {acc, sum}
              end

            _, acc ->
              acc
          end)

        if total > 0 do
          {{m?, a?, p?, t?}, {cum_rev |> Enum.reverse() |> List.to_tuple(), total}}
        else
          {{m?, a?, p?, t?}, Map.fetch!(@default_cum_tables, {m?, a?, p?, t?})}
        end
      end

    {:compiled, tables}
  end

  @doc "Creates a deterministic `:exsss` PRNG state from an integer seed."
  @spec seed_rng(integer()) :: :rand.state()
  def seed_rng(seed) when is_integer(seed) do
    :rand.seed_s(:exsss, {seed, seed * 31 + 7, seed * 127 + 13})
  end

  @doc """
  Applies `1..max_rounds` stacked mutations to `bin` and returns `{mutated, rng2}`.

  ## Options

    * `:corpus` — tuple or list of corpus binaries for splicing (default `{bin}`).
    * `:dictionary` — tuple or list of manual dictionary tokens (default `{}`).
    * `:auto_dictionary` — tuple or list of auto-extracted dictionary tokens (default `{}`).
    * `:persistent_dictionary` — tuple or list of promoted persistent tokens (default `{}`).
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
        {next, _op, _tok, r2} = mutate_one(cur, r, opts)
        {next, r2}
      end)

    out = clamp_bytes(out, max_bytes)
    maybe_repair(out, repair, repair_rate, max_bytes, rng)
  end

  @doc """
  Applies a single weighted mutation operator to `bin` and returns
  `{mutated, op_atom, used_token_or_nil, rng2}`.

  Empty dictionary pools (`:dictionary`, `:auto_dictionary`, `:persistent_dictionary`)
  are automatically zero-weighted for the call rather than falling back silently.
  Respects `:corpus`, `:max_bytes`, and `:op_weights`. Does not invoke `:repair`.
  """
  @spec mutate_one(binary(), :rand.state(), keyword()) ::
          {binary(), op(), binary() | nil, :rand.state()}
  def mutate_one(bin, rng, opts \\ []) when is_binary(bin) do
    {corpus, dict_manual, dict_auto, dict_persistent, dict_torc, max_bytes, op_weights} =
      parse_mutate_one_opts(opts, bin)

    pools = {dict_manual, dict_auto, dict_persistent, dict_torc}

    {out, op, used_tok, rng2} =
      if bin == <<>> do
        {res, tok, r} = mutate_empty(corpus, pools, rng)
        {res, :seed_empty, tok, r}
      else
        {op, rng1} = pick_op(op_weights, pools, rng)
        {res, tok, r} = apply_op(op, bin, corpus, pools, max_bytes, rng1)
        {res, op, tok, r}
      end

    {clamp_bytes(out, max_bytes), op, used_tok, rng2}
  end

  defp parse_mutate_one_opts(opts, bin) do
    do_parse_opts(opts, nil, {}, {}, {}, {}, @default_max_bytes, nil, bin)
  end

  defp do_parse_opts([], corpus, dm, da, dp, dt, max_b, op_w, bin) do
    {normalize_corpus(corpus, bin), dm, da, dp, dt, max_b, op_w}
  end

  defp do_parse_opts([{:corpus, v} | rest], _c, dm, da, dp, dt, max_b, op_w, bin),
    do: do_parse_opts(rest, v, dm, da, dp, dt, max_b, op_w, bin)

  defp do_parse_opts([{:dictionary, v} | rest], c, _dm, da, dp, dt, max_b, op_w, bin),
    do: do_parse_opts(rest, c, normalize_dict(v), da, dp, dt, max_b, op_w, bin)

  defp do_parse_opts([{:auto_dictionary, v} | rest], c, dm, _da, dp, dt, max_b, op_w, bin),
    do: do_parse_opts(rest, c, dm, normalize_dict(v), dp, dt, max_b, op_w, bin)

  defp do_parse_opts([{:persistent_dictionary, v} | rest], c, dm, da, _dp, dt, max_b, op_w, bin),
    do: do_parse_opts(rest, c, dm, da, normalize_dict(v), dt, max_b, op_w, bin)

  defp do_parse_opts([{:torc_dictionary, v} | rest], c, dm, da, dp, _dt, max_b, op_w, bin),
    do: do_parse_opts(rest, c, dm, da, dp, normalize_dict(v), max_b, op_w, bin)

  defp do_parse_opts([{:max_bytes, v} | rest], c, dm, da, dp, dt, _max_b, op_w, bin),
    do: do_parse_opts(rest, c, dm, da, dp, dt, v, op_w, bin)

  defp do_parse_opts([{:op_weights, v} | rest], c, dm, da, dp, dt, max_b, _op_w, bin),
    do: do_parse_opts(rest, c, dm, da, dp, dt, max_b, v, bin)

  defp do_parse_opts([_ | rest], c, dm, da, dp, dt, max_b, op_w, bin),
    do: do_parse_opts(rest, c, dm, da, dp, dt, max_b, op_w, bin)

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

  # --- Pool normalization & operator selection -------------------------------

  defp normalize_corpus(t, _bin) when is_tuple(t) and tuple_size(t) > 0, do: t
  defp normalize_corpus(list, _bin) when is_list(list) and list != [], do: List.to_tuple(list)
  defp normalize_corpus(_, bin), do: {bin}

  defp normalize_dict(t) when is_tuple(t), do: t
  defp normalize_dict(list) when is_list(list), do: List.to_tuple(list)
  defp normalize_dict(_), do: {}

  defp pick_op(nil, {dm, da, dp, dt}, rng) do
    key = {tuple_size(dm) > 0, tuple_size(da) > 0, tuple_size(dp) > 0, tuple_size(dt) > 0}
    {cum_table, total} = Map.fetch!(@default_cum_tables, key)
    {roll, rng2} = :rand.uniform_s(total, rng)
    {lookup_cum(cum_table, 0, roll), rng2}
  end

  defp pick_op({:compiled, tables}, {dm, da, dp, dt}, rng) do
    key = {tuple_size(dm) > 0, tuple_size(da) > 0, tuple_size(dp) > 0, tuple_size(dt) > 0}
    {cum_table, total} = Map.fetch!(tables, key)
    {roll, rng2} = :rand.uniform_s(total, rng)
    {lookup_cum(cum_table, 0, roll), rng2}
  end

  defp pick_op(weights, pools, rng) when is_map(weights) do
    weights
    |> Map.to_list()
    |> Enum.sort_by(&elem(&1, 0))
    |> pick_op(pools, rng)
  end

  defp pick_op(weights, {dm, da, dp, dt} = pools, rng) when is_list(weights) do
    {cum_rev, total} =
      Enum.reduce(weights, {[], 0}, fn
        {op, w}, {acc, sum} when is_integer(w) and w > 0 ->
          enabled? =
            case op do
              :dict_manual -> tuple_size(dm) > 0
              :dict -> tuple_size(dm) > 0
              :dict_auto -> tuple_size(da) > 0
              :dict_persistent -> tuple_size(dp) > 0
              :dict_torc -> tuple_size(dt) > 0
              _ -> true
            end

          if enabled? do
            next = sum + w
            {[{next, op} | acc], next}
          else
            {acc, sum}
          end

        _, acc ->
          acc
      end)

    if total > 0 do
      cum_table = cum_rev |> Enum.reverse() |> List.to_tuple()
      {roll, rng2} = :rand.uniform_s(total, rng)
      {lookup_cum(cum_table, 0, roll), rng2}
    else
      pick_op(nil, pools, rng)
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

  defp mutate_empty(corpus, {dm, da, dp, dt}, rng) do
    {choice, rng} = rand_range(rng, 1, 3)

    case choice do
      1 ->
        non_empty =
          [dm, da, dp, dt]
          |> Enum.filter(&(tuple_size(&1) > 0))

        case non_empty do
          [] ->
            {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_32_bins) - 1)
            {elem(@interesting_32_bins, idx), nil, rng}

          pools ->
            {pidx, rng} = rand_range(rng, 0, length(pools) - 1)
            pool = Enum.at(pools, pidx)
            {idx, rng} = rand_range(rng, 0, tuple_size(pool) - 1)
            tok = elem(pool, idx)
            {tok, tok, rng}
        end

      2 ->
        {len, rng} = rand_range(rng, 1, 32)
        {bytes, rng} = rand_bytes(len, rng)
        {bytes, nil, rng}

      3 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
        {elem(corpus, idx), nil, rng}
    end
  end

  # --- Operators -------------------------------------------------------------

  defp apply_op(:bit_flip, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_bit_flip(bin, rng)
    {res, nil, rng}
  end

  defp apply_op(:interesting8, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_bytes) - 1)
    <<pre::binary-size(^pos), _, post::binary>> = bin
    {<<pre::binary, elem(@interesting_bytes, idx), post::binary>>, nil, rng}
  end

  defp apply_op(:interesting16, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = overwrite_interesting(bin, 2, @interesting_16_bins, rng)
    {res, nil, rng}
  end

  defp apply_op(:interesting32, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = overwrite_interesting(bin, 4, @interesting_32_bins, rng)
    {res, nil, rng}
  end

  defp apply_op(:interesting64, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = overwrite_interesting(bin, 8, @interesting_64_bins, rng)
    {res, nil, rng}
  end

  defp apply_op(:arith8, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_arith8(bin, rng)
    {res, nil, rng}
  end

  defp apply_op(:arith16, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_arith_word(bin, 2, rng)
    {res, nil, rng}
  end

  defp apply_op(:arith32, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_arith_word(bin, 4, rng)
    {res, nil, rng}
  end

  defp apply_op(:arith64, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_arith_word(bin, 8, rng)
    {res, nil, rng}
  end

  defp apply_op(:ascii_int, bin, _corpus, _pools, _max_bytes, rng) do
    {res, rng} = op_ascii_int(bin, rng)
    {res, nil, rng}
  end

  defp apply_op(:insert_bytes, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len)
    {n, rng} = rand_range(rng, 1, 16)
    {ins, rng} = rand_bytes(n, rng)
    <<pre::binary-size(^pos), post::binary>> = bin
    {<<pre::binary, ins::binary, post::binary>>, nil, rng}
  end

  defp apply_op(:insert_repeated, bin, _corpus, _pools, max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len)
    limit = min(max(len * 2, 32), min(max_bytes, 1_500))
    {count, rng} = choose_block_len(rng, max(limit, 1))
    {choice, rng} = rand_range(rng, 0, 2)

    {byte, rng} =
      case choice do
        0 -> {0x00, rng}
        1 -> {0xFF, rng}
        2 -> rand_range(rng, 0, 255)
      end

    rep = :binary.copy(<<byte>>, count)
    <<pre::binary-size(^pos), post::binary>> = bin
    {<<pre::binary, rep::binary, post::binary>>, nil, rng}
  end

  defp apply_op(:erase_bytes, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {del, rng} = choose_block_len(rng, len - pos)
    <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
    {<<pre::binary, post::binary>>, nil, rng}
  end

  defp apply_op(:truncate, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)

    if len <= 1 do
      {<<>>, nil, rng}
    else
      min_len = div(len, 2)
      {new_len, rng} = rand_range(rng, min_len, len - 1)
      {binary_part(bin, 0, new_len), nil, rng}
    end
  end

  defp apply_op(:copy_part, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {src, rng} = rand_range(rng, 0, len - 1)
    {slen, rng} = choose_block_len(rng, len - src)
    slice = binary_part(bin, src, slen)
    {overwrite?, rng} = rand_range(rng, 0, 1)

    if overwrite? == 1 and len >= slen do
      {dst, rng} = rand_range(rng, 0, len - slen)
      <<pre::binary-size(^dst), _::binary-size(^slen), post::binary>> = bin
      {<<pre::binary, slice::binary, post::binary>>, nil, rng}
    else
      {dst, rng} = rand_range(rng, 0, len)
      <<pre::binary-size(^dst), post::binary>> = bin
      {<<pre::binary, slice::binary, post::binary>>, nil, rng}
    end
  end

  defp apply_op(:duplicate, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {slen, rng} = choose_block_len(rng, len - pos)
    {reps, rng} = rand_range(rng, 2, 8)
    slice = binary_part(bin, pos, slen)
    repeated = :binary.copy(slice, reps)
    <<pre::binary-size(^pos), post::binary>> = bin
    {<<pre::binary, repeated::binary, post::binary>>, nil, rng}
  end

  defp apply_op(:fill, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {slen, rng} = choose_block_len(rng, len - pos)
    {fill_b, rng} = rand_range(rng, 0, 1)
    fill = :binary.copy(if(fill_b == 0, do: <<0>>, else: <<0xFF>>), slen)
    <<pre::binary-size(^pos), _::binary-size(^slen), post::binary>> = bin
    {<<pre::binary, fill::binary, post::binary>>, nil, rng}
  end

  defp apply_op(:swap_bytes, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)

    if len < 2 do
      {res, rng} = op_bit_flip(bin, rng)
      {res, nil, rng}
    else
      {p1, rng} = rand_range(rng, 0, len - 1)
      {p2, rng} = rand_range(rng, 0, len - 1)

      if p1 == p2 do
        {bin, nil, rng}
      else
        {lo, hi} = if p1 < p2, do: {p1, p2}, else: {p2, p1}
        mid_len = hi - lo - 1
        <<a::binary-size(^lo), b1, mid::binary-size(^mid_len), b2, rest::binary>> = bin
        {<<a::binary, b2, mid::binary, b1, rest::binary>>, nil, rng}
      end
    end
  end

  defp apply_op(:shuffle, bin, _corpus, _pools, _max_bytes, rng) do
    len = byte_size(bin)

    if len < 2 do
      {res, rng} = op_bit_flip(bin, rng)
      {res, nil, rng}
    else
      {wlen, rng} = rand_range(rng, 2, min(8, len))
      {pos, rng} = rand_range(rng, 0, len - wlen)
      <<pre::binary-size(^pos), win::binary-size(^wlen), post::binary>> = bin
      {shuffled, rng} = shuffle_bytes(win, rng)
      {<<pre::binary, shuffled::binary, post::binary>>, nil, rng}
    end
  end

  defp apply_op(:splice_aligned, bin, corpus, _pools, _max_bytes, rng) do
    {cidx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
    other = elem(corpus, cidx)
    min_len = min(byte_size(bin), byte_size(other))

    {res, rng} =
      case diff_bounds(bin, other, min_len) do
        {f, l} when l - f >= 2 ->
          {cut, rng} = rand_range(rng, f + 1, l - 1)

          {<<binary_part(bin, 0, cut)::binary,
             binary_part(other, cut, byte_size(other) - cut)::binary>>, rng}

        _ ->
          unaligned_splice(bin, other, rng)
      end

    {res, nil, rng}
  end

  defp apply_op(:splice, bin, corpus, _pools, _max_bytes, rng) do
    {cidx, rng} = rand_range(rng, 0, tuple_size(corpus) - 1)
    other = elem(corpus, cidx)
    {res, rng} = unaligned_splice(bin, other, rng)
    {res, nil, rng}
  end

  defp apply_op(dict_op, bin, _corpus, {dm, _da, _dp, _dt}, _max_bytes, rng)
       when dict_op in [:dict_manual, :dict] do
    inject_dict_token(bin, dm, rng)
  end

  defp apply_op(:dict_auto, bin, _corpus, {_dm, da, _dp, _dt}, _max_bytes, rng) do
    inject_dict_token(bin, da, rng)
  end

  defp apply_op(:dict_persistent, bin, _corpus, {_dm, _da, dp, _dt}, _max_bytes, rng) do
    inject_dict_token(bin, dp, rng)
  end

  defp apply_op(:dict_torc, bin, _corpus, {_dm, _da, _dp, dt}, _max_bytes, rng) do
    inject_dict_token(bin, dt, rng)
  end

  # --- Operator implementations ----------------------------------------------

  defp op_bit_flip(bin, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {bit, rng} = rand_range(rng, 0, 7)
    <<pre::binary-size(^pos), byte, post::binary>> = bin
    {<<pre::binary, bxor(byte, 1 <<< bit), post::binary>>, rng}
  end

  defp op_arith8(bin, rng) do
    len = byte_size(bin)
    {pos, rng} = rand_range(rng, 0, len - 1)
    {delta, rng} = rand_arith_delta(rng)
    <<pre::binary-size(^pos), byte, post::binary>> = bin
    {<<pre::binary, band(byte + delta, 0xFF), post::binary>>, rng}
  end

  defp op_arith_word(bin, width, rng) do
    len = byte_size(bin)

    cond do
      len >= width ->
        {pos, rng} = rand_range(rng, 0, len - width)
        {delta, rng} = rand_arith_delta(rng)
        {endian, rng} = rand_range(rng, 0, 1)

        case {width, endian} do
          {2, 0} ->
            <<pre::binary-size(^pos), val::little-16, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFF)::little-16, post::binary>>, rng}

          {2, 1} ->
            <<pre::binary-size(^pos), val::big-16, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFF)::big-16, post::binary>>, rng}

          {4, 0} ->
            <<pre::binary-size(^pos), val::little-32, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFFFFFF)::little-32, post::binary>>, rng}

          {4, 1} ->
            <<pre::binary-size(^pos), val::big-32, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFFFFFF)::big-32, post::binary>>, rng}

          {8, 0} ->
            <<pre::binary-size(^pos), val::little-64, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFFFFFFFFFFFFFF)::little-64, post::binary>>, rng}

          {8, 1} ->
            <<pre::binary-size(^pos), val::big-64, post::binary>> = bin
            {<<pre::binary, band(val + delta, 0xFFFFFFFFFFFFFFFF)::big-64, post::binary>>, rng}
        end

      width > 2 ->
        op_arith_word(bin, div(width, 2), rng)

      true ->
        op_arith8(bin, rng)
    end
  end

  defp rand_arith_delta(rng) do
    {mag, rng} = rand_range(rng, 1, @arith_max)
    {sign, rng} = rand_range(rng, 0, 1)
    {if(sign == 0, do: mag, else: -mag), rng}
  end

  defp overwrite_interesting(bin, width, table, rng) do
    len = byte_size(bin)

    cond do
      len >= width ->
        {idx, rng} = rand_range(rng, 0, tuple_size(table) - 1)
        tok = elem(table, idx)
        {pos, rng} = rand_range(rng, 0, len - width)
        <<pre::binary-size(^pos), _::binary-size(^width), post::binary>> = bin
        {<<pre::binary, tok::binary, post::binary>>, rng}

      width == 8 ->
        overwrite_interesting(bin, 4, @interesting_32_bins, rng)

      width == 4 ->
        overwrite_interesting(bin, 2, @interesting_16_bins, rng)

      true ->
        op_bit_flip(bin, rng)
    end
  end

  defp op_ascii_int(bin, rng) do
    case find_ascii_int_spans(bin, 0, byte_size(bin), []) do
      [] ->
        # Insert a random interesting integer as ASCII
        {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_ascii_ints) - 1)
        ascii = elem(@interesting_ascii_ints, idx)
        {pos, rng} = rand_range(rng, 0, byte_size(bin))
        <<pre::binary-size(^pos), post::binary>> = bin
        {<<pre::binary, ascii::binary, post::binary>>, rng}

      spans ->
        {sidx, rng} = rand_range(rng, 0, length(spans) - 1)
        {start, slen} = Enum.at(spans, sidx)
        num_str = binary_part(bin, start, slen)

        # Cap parsed integer length to 20 chars to avoid giant bignum allocations.
        {start, slen, num_str} =
          if slen > 20 do
            {start, 20, binary_part(num_str, 0, 20)}
          else
            {start, slen, num_str}
          end

        n = String.to_integer(num_str)
        {action, rng} = rand_range(rng, 1, 6)

        {n2, rng} =
          case action do
            1 ->
              {n + 1, rng}

            2 ->
              {n - 1, rng}

            3 ->
              {n * 2, rng}

            4 ->
              {div(n, 2), rng}

            5 ->
              hi = min(abs(n) * abs(n), 0xFFFFFFFFFFFFFFFF)
              rand_range(rng, 0, hi)

            6 ->
              {-n, rng}
          end

        replacement = Integer.to_string(n2)
        <<pre::binary-size(^start), _::binary-size(^slen), post::binary>> = bin
        {<<pre::binary, replacement::binary, post::binary>>, rng}
    end
  end

  defp find_ascii_int_spans(_bin, idx, len, acc) when idx >= len, do: Enum.reverse(acc)

  defp find_ascii_int_spans(bin, idx, len, acc) do
    b = :binary.at(bin, idx)

    cond do
      b in ?0..?9 ->
        end_idx = scan_digits(bin, idx + 1, len)
        find_ascii_int_spans(bin, end_idx, len, [{idx, end_idx - idx} | acc])

      b == ?- and idx + 1 < len and :binary.at(bin, idx + 1) in ?0..?9 ->
        end_idx = scan_digits(bin, idx + 2, len)
        find_ascii_int_spans(bin, end_idx, len, [{idx, end_idx - idx} | acc])

      true ->
        find_ascii_int_spans(bin, idx + 1, len, acc)
    end
  end

  defp scan_digits(_bin, idx, len) when idx >= len, do: len

  defp scan_digits(bin, idx, len) do
    if :binary.at(bin, idx) in ?0..?9 do
      scan_digits(bin, idx + 1, len)
    else
      idx
    end
  end

  defp shuffle_bytes(win, rng) do
    bytes = :binary.bin_to_list(win) |> List.to_tuple()
    {shuffled_tuple, rng} = fisher_yates(bytes, tuple_size(bytes) - 1, rng)
    {shuffled_tuple |> Tuple.to_list() |> :erlang.list_to_binary(), rng}
  end

  defp fisher_yates(tuple, i, rng) when i <= 0, do: {tuple, rng}

  defp fisher_yates(tuple, i, rng) do
    {j, rng} = rand_range(rng, 0, i)

    tuple =
      if i == j do
        tuple
      else
        vi = elem(tuple, i)
        vj = elem(tuple, j)
        tuple |> put_elem(i, vj) |> put_elem(j, vi)
      end

    fisher_yates(tuple, i - 1, rng)
  end

  defp inject_dict_token(bin, {}, rng), do: {bin, nil, rng}

  defp inject_dict_token(bin, pool, rng) do
    len = byte_size(bin)
    {idx, rng} = rand_range(rng, 0, tuple_size(pool) - 1)
    tok = elem(pool, idx)
    {pos, rng} = rand_range(rng, 0, len)
    {overwrite?, rng} = rand_range(rng, 0, 1)

    out =
      if overwrite? == 1 and pos + byte_size(tok) <= len do
        tlen = byte_size(tok)
        <<pre::binary-size(^pos), _::binary-size(^tlen), post::binary>> = bin
        <<pre::binary, tok::binary, post::binary>>
      else
        <<pre::binary-size(^pos), post::binary>> = bin
        <<pre::binary, tok::binary, post::binary>>
      end

    {out, tok, rng}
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
