defmodule BeamFuzz.CmpLog do
  @moduledoc """
  Runtime comparison feedback log and RedQueen-lite input-to-state candidate
  generator (AFL++ CmpLog / libFuzzer TORC inspired).

  Instrumented code checks a `:persistent_term` flag (`enabled?/0`) so the
  overhead when disabled is a single cheap constant read. When enabled around a
  single execution (`with_enabled/2`), logged comparison pairs are stored in a
  bounded public ETS `:duplicate_bag` table (accessible across spawned target
  processes) and converted into input-to-state replacement candidates plus a
  short-lived TORC dictionary pool.
  """

  import Bitwise

  @table :beam_fuzz_cmplog
  @owner_name :beam_fuzz_cmplog_owner
  @enabled_key {__MODULE__, :enabled?}
  @vp_enabled_key {__MODULE__, :vp_enabled?}
  @vp_bitmap_key {__MODULE__, :vp_bitmap}
  @counter_key {__MODULE__, :counter}
  @max_entries_key {__MODULE__, :max_entries}

  @vp_words 128
  @vp_bits @vp_words * 64
  @default_max_entries 256
  @default_max_candidates 128
  @default_max_torc 64
  @max_binary_len 64

  @doc "Ensures the public CmpLog ETS table and counter exist."
  @spec ensure_started() :: :ok
  def ensure_started do
    if :ets.whereis(@table) == :undefined do
      parent = self()
      ref = make_ref()

      pid =
        spawn(fn ->
          try do
            Process.register(self(), @owner_name)
            :ets.new(@table, [:named_table, :public, :duplicate_bag, {:write_concurrency, true}])
            send(parent, {ref, :ok})
            table_owner_loop()
          rescue
            ArgumentError ->
              send(parent, {ref, :already_started})
          end
        end)

      receive do
        {^ref, _} -> :ok
      after
        5_000 ->
          Process.exit(pid, :kill)
          :ok
      end
    end

    case :persistent_term.get(@counter_key, nil) do
      nil ->
        :persistent_term.put(@counter_key, :counters.new(1, [:write_concurrency]))

      _ ->
        :ok
    end

    if :persistent_term.get(@enabled_key, :unset) == :unset do
      :persistent_term.put(@enabled_key, false)
    end

    if :persistent_term.get(@vp_enabled_key, :unset) == :unset do
      :persistent_term.put(@vp_enabled_key, false)
    end

    case :persistent_term.get(@vp_bitmap_key, nil) do
      nil ->
        :persistent_term.put(@vp_bitmap_key, :atomics.new(@vp_words, signed: false))

      _ ->
        :ok
    end

    if :persistent_term.get(@max_entries_key, :unset) == :unset do
      :persistent_term.put(@max_entries_key, @default_max_entries)
    end

    :ok
  end

  defp table_owner_loop do
    receive do
      :stop -> :ok
    end
  end

  @doc "Returns `true` if CmpLog recording is currently active."
  @spec enabled?() :: boolean()
  def enabled? do
    :persistent_term.get(@enabled_key, false)
  end

  @doc "Enables CmpLog recording."
  @spec enable() :: :ok
  def enable do
    ensure_started()
    :persistent_term.put(@enabled_key, true)
    :ok
  end

  @doc "Disables CmpLog recording."
  @spec disable() :: :ok
  def disable do
    :persistent_term.put(@enabled_key, false)
    :ok
  end

  @doc "Returns `true` if value-profile feedback recording is active."
  @spec value_profile_enabled?() :: boolean()
  def value_profile_enabled? do
    :persistent_term.get(@vp_enabled_key, false)
  end

  @doc "Enables value-profile comparison-progress recording."
  @spec enable_value_profile() :: :ok
  def enable_value_profile do
    ensure_started()
    reset_value_profile()
    :persistent_term.put(@vp_enabled_key, true)
    :ok
  end

  @doc "Disables value-profile comparison-progress recording."
  @spec disable_value_profile() :: :ok
  def disable_value_profile do
    :persistent_term.put(@vp_enabled_key, false)
    :ok
  end

  @doc "Returns an empty global value-profile bitmap tuple (`128` 64-bit words)."
  @spec new_vp_state() :: tuple()
  def new_vp_state do
    Tuple.duplicate(0, @vp_words)
  end

  @doc "Clears the per-execution value-profile atomic bitmap."
  @spec reset_value_profile() :: :ok
  def reset_value_profile do
    case :persistent_term.get(@vp_bitmap_key, nil) do
      nil ->
        :ok

      ref ->
        clear_vp_words(ref, @vp_words)
        :ok
    end
  end

  @doc """
  Drains the per-execution value-profile bitmap (resetting non-zero words to `0`)
  and merges newly discovered bits into `global_vp`.

  Returns `{new_vp?, updated_global_vp, added_count, hit_vp_features}`.
  """
  @spec drain_value_profile(tuple()) :: {boolean(), tuple(), non_neg_integer(), [tuple()]}
  def drain_value_profile(global_vp) when is_tuple(global_vp) do
    case :persistent_term.get(@vp_bitmap_key, nil) do
      nil ->
        {false, global_vp, 0, []}

      ref ->
        drain_vp_words(ref, 1, global_vp, false, 0, [])
    end
  end

  defp clear_vp_words(_ref, 0), do: :ok

  defp clear_vp_words(ref, idx) do
    if :atomics.get(ref, idx) != 0 do
      :atomics.put(ref, idx, 0)
    end

    clear_vp_words(ref, idx - 1)
  end

  defp drain_vp_words(_ref, idx, global_vp, new?, added, hits) when idx > @vp_words do
    {new?, global_vp, added, hits}
  end

  defp drain_vp_words(ref, idx, global_vp, new?, added, hits) do
    w = :atomics.get(ref, idx)

    if w == 0 do
      drain_vp_words(ref, idx + 1, global_vp, new?, added, hits)
    else
      :atomics.put(ref, idx, 0)
      prev = elem(global_vp, idx - 1)
      diff = w &&& bnot(prev)

      if diff == 0 do
        drain_vp_words(ref, idx + 1, global_vp, new?, added, hits)
      else
        global_vp2 = put_elem(global_vp, idx - 1, prev ||| diff)
        {cnt, hits2} = collect_set_bits(diff, (idx - 1) * 64, 0, hits)
        drain_vp_words(ref, idx + 1, global_vp2, true, added + cnt, hits2)
      end
    end
  end

  defp collect_set_bits(0, _base, cnt, acc), do: {cnt, acc}

  defp collect_set_bits(mask, base, cnt, acc) do
    # Extract lowest set bit via mask &&& -mask
    lsb = mask &&& -mask
    bit_pos = trailing_zeros(lsb)
    collect_set_bits(bxor(mask, lsb), base, cnt + 1, [{:__vp__, base + bit_pos, 1} | acc])
  end

  defp trailing_zeros(1), do: 0
  defp trailing_zeros(n), do: do_tz(n, 0)

  defp do_tz(n, acc) when (n &&& 1) == 1, do: acc
  defp do_tz(n, acc), do: do_tz(n >>> 1, acc + 1)

  @doc "Clears the CmpLog ETS table and resets the per-execution entry counter."
  @spec reset(pos_integer()) :: :ok
  def reset(max_entries \\ @default_max_entries)
      when is_integer(max_entries) and max_entries > 0 do
    ensure_started()
    :ets.delete_all_objects(@table)
    counter = :persistent_term.get(@counter_key)
    :counters.put(counter, 1, 0)
    :persistent_term.put(@max_entries_key, max_entries)
    :ok
  end

  @doc "Takes and clears all logged `{left, right}` comparison pairs from the table."
  @spec take() :: [{term(), term()}]
  def take do
    if :ets.whereis(@table) == :undefined do
      []
    else
      rows = :ets.tab2list(@table)
      :ets.delete_all_objects(@table)

      rows
      |> Enum.map(fn {:cmp, a, b} -> {a, b} end)
      |> Enum.uniq()
    end
  end

  @doc """
  Runs `fun.()` with CmpLog reset and enabled for that single execution,
  always disabling CmpLog afterwards. Returns `{result, pairs}`.
  """
  @spec with_enabled(pos_integer(), (-> res)) :: {res, [{term(), term()}]} when res: var
  def with_enabled(max_entries \\ @default_max_entries, fun) when is_function(fun, 0) do
    reset(max_entries)
    enable()

    try do
      res = fun.()
      {res, take()}
    after
      disable()
    end
  end

  # --- Instrumented runtime hooks --------------------------------------------

  @doc "Instrumented comparison hook called by transformed BEAM modules."
  @spec cmp(atom(), term(), term()) :: boolean()
  def cmp(op, a, b), do: cmp(0, op, a, b)

  @doc "Instrumented comparison hook with compile-time site ID."
  @spec cmp(non_neg_integer(), atom(), term(), term()) :: boolean()
  def cmp(site_id, op, a, b) do
    if :persistent_term.get(@enabled_key, false) do
      record_pair(a, b)
    end

    if :persistent_term.get(@vp_enabled_key, false) do
      record_value_profile(site_id, a, b)
    end

    eval_cmp(op, a, b)
  end

  @doc "Instrumented `case` and function-head literal hook called by transformed BEAM modules."
  @spec log_case(term(), [binary() | integer()]) :: :ok
  def log_case(subject, literals), do: log_case(0, subject, literals)

  @doc "Instrumented `case` and function-head literal hook with compile-time site ID."
  @spec log_case(non_neg_integer(), term(), [binary() | integer()]) :: :ok
  def log_case(site_id, subject, literals) when is_list(literals) do
    cmplog? = :persistent_term.get(@enabled_key, false)
    vp? = :persistent_term.get(@vp_enabled_key, false)

    if cmplog? or vp? do
      cond do
        is_binary(subject) ->
          subj_len = byte_size(subject)

          Enum.each(literals, fn
            lit when is_binary(lit) ->
              lit_len = byte_size(lit)

              if cmplog? and lit_len in 1..@max_binary_len do
                if subj_len > lit_len do
                  record_pair(binary_part(subject, 0, lit_len), lit)
                end

                if subj_len in 0..@max_binary_len do
                  record_pair(subject, lit)
                end
              end

              if vp? and subj_len > 0 and lit_len > 0 do
                record_value_profile(site_id, subject, lit)
              end

            _ ->
              :ok
          end)

        is_integer(subject) ->
          Enum.each(literals, fn
            lit when is_integer(lit) ->
              if cmplog?, do: record_pair(subject, lit)
              if vp?, do: record_value_profile(site_id, subject, lit)

            _ ->
              :ok
          end)

        true ->
          :ok
      end
    end

    :ok
  end

  defp record_value_profile(_site_id, a, b) when a === b, do: :ok

  defp record_value_profile(site_id, a, b) when is_integer(a) and is_integer(b) do
    diff = band(bxor(a, b), 0xFFFFFFFFFFFFFFFF)
    matching_bits = 64 - popcount64(diff)
    mark_vp_bit(site_id, matching_bits)
  end

  defp record_value_profile(site_id, a, b)
       when is_binary(a) and is_binary(b) and byte_size(a) > 0 and byte_size(b) > 0 do
    lcp = :binary.longest_common_prefix([a, b])

    sub_bits =
      if lcp < byte_size(a) and lcp < byte_size(b) do
        8 - popcount8(bxor(:binary.at(a, lcp), :binary.at(b, lcp)))
      else
        0
      end

    progress = min(lcp, 64) * 9 + sub_bits
    mark_vp_bit(site_id, progress)
  end

  defp record_value_profile(_site_id, _a, _b), do: :ok

  defp mark_vp_bit(site_id, progress) do
    case :persistent_term.get(@vp_bitmap_key, nil) do
      nil ->
        :ok

      ref ->
        bit_idx = band(site_id * 131 + progress, @vp_bits - 1)
        word_idx = (bit_idx >>> 6) + 1
        bit_mask = 1 <<< band(bit_idx, 63)
        set_atomic_bit(ref, word_idx, bit_mask)
    end
  end

  defp set_atomic_bit(ref, word_idx, bit_mask) do
    cur = :atomics.get(ref, word_idx)

    if (cur &&& bit_mask) == 0 do
      case :atomics.compare_exchange(ref, word_idx, cur, cur ||| bit_mask) do
        :ok -> :ok
        _ -> set_atomic_bit(ref, word_idx, bit_mask)
      end
    else
      :ok
    end
  end

  defp popcount8(x) do
    (x &&& 1) +
      (x >>> 1 &&& 1) +
      (x >>> 2 &&& 1) +
      (x >>> 3 &&& 1) +
      (x >>> 4 &&& 1) +
      (x >>> 5 &&& 1) +
      (x >>> 6 &&& 1) +
      (x >>> 7 &&& 1)
  end

  defp popcount64(0), do: 0

  defp popcount64(x) do
    x = x - (x >>> 1 &&& 0x5555555555555555)
    x = (x &&& 0x3333333333333333) + (x >>> 2 &&& 0x3333333333333333)
    x = x + (x >>> 4) &&& 0x0F0F0F0F0F0F0F0F
    band(x * 0x0101010101010101, 0xFFFFFFFFFFFFFFFF) >>> 56
  end

  @doc "Instrumented remote-call hook called by transformed BEAM modules."
  @spec log_call(module(), atom(), list()) :: :ok
  def log_call(mod, fun, args) do
    if :persistent_term.get(@enabled_key, false) do
      record_call(mod, fun, args)
    end

    :ok
  end

  defp eval_cmp(:==, a, b), do: a == b
  defp eval_cmp(:"=:=", a, b), do: a === b
  defp eval_cmp(:"/=", a, b), do: a != b
  defp eval_cmp(:"=/=", a, b), do: a !== b
  defp eval_cmp(:<, a, b), do: a < b
  defp eval_cmp(:>, a, b), do: a > b
  defp eval_cmp(:"=<", a, b), do: a <= b
  defp eval_cmp(:>=, a, b), do: a >= b

  defp record_call(:binary, fun, [subj, pattern | _]) when fun in [:match, :matches] do
    log_binary_needles(subj, pattern)
  end

  defp record_call(:string, :prefix, [subj, prefix]) do
    log_binary_needles(subj, prefix)
  end

  defp record_call(String, fun, [subj, pattern])
       when fun in [:starts_with?, :ends_with?, :contains?] do
    log_binary_needles(subj, pattern)
  end

  defp record_call(:lists, :member, [elem, list]) when is_list(list) do
    if interesting_operand?(elem) do
      list
      |> Enum.take(16)
      |> Enum.each(fn item -> record_pair(elem, item) end)
    end
  end

  defp record_call(:maps, fun, [key, map | _]) when fun in [:get, :find] and is_map(map) do
    if interesting_operand?(key) do
      map
      |> Map.keys()
      |> Enum.sort()
      |> Enum.take(16)
      |> Enum.each(fn k -> record_pair(key, k) end)
    end
  end

  defp record_call(:erlang, fun, [bin | _])
       when fun in [:binary_to_integer, :binary_to_atom, :binary_to_existing_atom] and
              is_binary(bin) do
    if byte_size(bin) in 1..@max_binary_len do
      record_pair(bin, <<"0">>)
    end
  end

  defp record_call(_mod, _fun, _args), do: :ok

  defp log_binary_needles(subj, needle) when is_binary(subj) and is_binary(needle) do
    nlen = byte_size(needle)

    if nlen in 1..@max_binary_len do
      if byte_size(subj) in 1..@max_binary_len do
        record_pair(subj, needle)
      else
        if byte_size(subj) >= nlen do
          record_pair(binary_part(subj, 0, nlen), needle)
        else
          record_pair(subj, needle)
        end
      end
    end
  end

  defp log_binary_needles(subj, needles) when is_binary(subj) and is_list(needles) do
    needles
    |> Enum.take(16)
    |> Enum.each(&log_binary_needles(subj, &1))
  end

  defp log_binary_needles(_subj, _other), do: :ok

  defp record_pair(a, b) when a === b, do: :ok

  defp record_pair(<<>>, b) when is_binary(b) and byte_size(b) in 1..@max_binary_len do
    insert_pair(<<>>, b)
  end

  defp record_pair(a, b) do
    if interesting_operand?(a) or interesting_operand?(b) do
      if valid_side?(a) and valid_side?(b) do
        insert_pair(a, b)
      end
    end

    :ok
  end

  defp insert_pair(a, b) do
    counter = :persistent_term.get(@counter_key, nil)
    max_entries = :persistent_term.get(@max_entries_key, @default_max_entries)

    if counter != nil and :counters.get(counter, 1) < max_entries do
      :counters.add(counter, 1, 1)
      :ets.insert(@table, {:cmp, a, b})
    end

    :ok
  end

  defp interesting_operand?(x) when is_binary(x), do: byte_size(x) in 1..@max_binary_len
  defp interesting_operand?(x) when is_integer(x), do: true
  defp interesting_operand?(_), do: false

  defp valid_side?(x) when is_binary(x), do: byte_size(x) in 1..@max_binary_len
  defp valid_side?(x) when is_integer(x), do: true
  defp valid_side?(_), do: false

  # --- RedQueen-lite input-to-state candidate & TORC generation --------------

  @doc """
  Generates deterministic input-to-state replacement candidates and TORC
  dictionary tokens from logged `{a, b}` comparison pairs.

  ## Options

    * `:max_candidates` — maximum candidate inputs to return (default `128`).
    * `:max_torc` — maximum TORC dictionary tokens to return (default `64`).
    * `:max_bytes` — maximum candidate byte length (default `65_536`).

  Returns `{candidates, torc_tokens}`.
  """
  @spec generate_candidates(binary(), [{term(), term()}], keyword()) :: {[binary()], [binary()]}
  def generate_candidates(input, pairs, opts \\ [])
      when is_binary(input) and is_list(pairs) do
    max_candidates = Keyword.get(opts, :max_candidates, @default_max_candidates)
    max_torc = Keyword.get(opts, :max_torc, @default_max_torc)
    max_bytes = Keyword.get(opts, :max_bytes, 65_536)

    {cands_rev, _seen, torc_rev, _torc_seen} =
      Enum.reduce(pairs, {[], MapSet.new([input]), [], MapSet.new()}, fn {a, b}, acc ->
        process_pair(input, a, b, max_candidates, max_torc, max_bytes, acc)
      end)

    {Enum.reverse(cands_rev), Enum.reverse(torc_rev)}
  end

  defp process_pair(
         input,
         <<>>,
         b,
         max_cands,
         max_torc,
         max_bytes,
         {cands, seen, torc, torc_seen}
       )
       when is_binary(b) and byte_size(b) > 0 do
    {torc, torc_seen} = add_torc(torc, torc_seen, b, max_torc)

    {cands, seen} =
      if length(cands) < max_cands do
        cand = <<input::binary, b::binary>>
        cand = if byte_size(cand) > max_bytes, do: binary_part(cand, 0, max_bytes), else: cand

        if MapSet.member?(seen, cand) do
          {cands, seen}
        else
          {[cand | cands], MapSet.put(seen, cand)}
        end
      else
        {cands, seen}
      end

    {cands, seen, torc, torc_seen}
  end

  defp process_pair(
         input,
         a,
         b,
         max_cands,
         max_torc,
         max_bytes,
         {cands, seen, torc, torc_seen}
       )
       when is_binary(a) and is_binary(b) do
    {torc, torc_seen} = add_torc(torc, torc_seen, b, max_torc)
    {torc, torc_seen} = add_torc(torc, torc_seen, a, max_torc)

    {cands, seen} =
      add_replacements(input, a, b, max_cands, max_bytes, cands, seen)

    {cands, seen} =
      add_replacements(input, b, a, max_cands, max_bytes, cands, seen)

    {cands, seen, torc, torc_seen}
  end

  defp process_pair(
         input,
         a,
         b,
         max_cands,
         max_torc,
         max_bytes,
         {cands, seen, torc, torc_seen}
       )
       when is_integer(a) and is_integer(b) do
    enc_pairs = integer_encoding_pairs(a, b)

    {torc, torc_seen} =
      Enum.reduce(enc_pairs, {torc, torc_seen}, fn {_ea, eb}, {t, ts} ->
        add_torc(t, ts, eb, max_torc)
      end)

    {cands, seen} =
      Enum.reduce(enc_pairs, {cands, seen}, fn {ea, eb}, {c, s} ->
        {c, s} = add_replacements(input, ea, eb, max_cands, max_bytes, c, s)
        add_replacements(input, eb, ea, max_cands, max_bytes, c, s)
      end)

    {cands, seen, torc, torc_seen}
  end

  defp process_pair(
         _input,
         a,
         b,
         _max_cands,
         max_torc,
         _max_bytes,
         {cands, seen, torc, torc_seen}
       ) do
    {torc, torc_seen} =
      if is_binary(b), do: add_torc(torc, torc_seen, b, max_torc), else: {torc, torc_seen}

    {torc, torc_seen} =
      if is_binary(a), do: add_torc(torc, torc_seen, a, max_torc), else: {torc, torc_seen}

    {cands, seen, torc, torc_seen}
  end

  defp add_replacements(_input, _needle, _repl, max_cands, _max_bytes, cands, seen)
       when length(cands) >= max_cands do
    {cands, seen}
  end

  defp add_replacements(_input, <<>>, _repl, _max_cands, _max_bytes, cands, seen) do
    {cands, seen}
  end

  defp add_replacements(input, needle, repl, max_cands, max_bytes, cands, seen) do
    nlen = byte_size(needle)

    if nlen > byte_size(input) do
      {cands, seen}
    else
      matches = :binary.matches(input, needle)

      Enum.reduce_while(matches, {cands, seen}, fn {pos, len}, {c, s} ->
        if length(c) >= max_cands do
          {:halt, {c, s}}
        else
          <<pre::binary-size(^pos), _::binary-size(^len), post::binary>> = input
          cand = <<pre::binary, repl::binary, post::binary>>

          cand =
            if byte_size(cand) > max_bytes, do: binary_part(cand, 0, max_bytes), else: cand

          if MapSet.member?(s, cand) do
            {:cont, {c, s}}
          else
            {:cont, {[cand | c], MapSet.put(s, cand)}}
          end
        end
      end)
    end
  end

  defp add_torc(torc, torc_seen, bin, max_torc)
       when is_binary(bin) and byte_size(bin) in 1..@max_binary_len do
    if length(torc) < max_torc and not MapSet.member?(torc_seen, bin) do
      {[bin | torc], MapSet.put(torc_seen, bin)}
    else
      {torc, torc_seen}
    end
  end

  defp add_torc(torc, torc_seen, _other, _max_torc), do: {torc, torc_seen}

  # Ordered widest/most-specific first (ASCII, 64, 32, 16, 8) so specific matches
  # are emitted before noisy single-byte matches.
  defp integer_encoding_pairs(a, b) do
    pairs = [{Integer.to_string(a), Integer.to_string(b)}]

    pairs =
      if fits_64?(a) and fits_64?(b) do
        pairs ++
          [
            {<<band(a, 0xFFFFFFFFFFFFFFFF)::big-64>>, <<band(b, 0xFFFFFFFFFFFFFFFF)::big-64>>},
            {<<band(a, 0xFFFFFFFFFFFFFFFF)::little-64>>,
             <<band(b, 0xFFFFFFFFFFFFFFFF)::little-64>>}
          ]
      else
        pairs
      end

    pairs =
      if fits_32?(a) and fits_32?(b) do
        pairs ++
          [
            {<<band(a, 0xFFFFFFFF)::big-32>>, <<band(b, 0xFFFFFFFF)::big-32>>},
            {<<band(a, 0xFFFFFFFF)::little-32>>, <<band(b, 0xFFFFFFFF)::little-32>>}
          ]
      else
        pairs
      end

    pairs =
      if fits_16?(a) and fits_16?(b) do
        pairs ++
          [
            {<<band(a, 0xFFFF)::big-16>>, <<band(b, 0xFFFF)::big-16>>},
            {<<band(a, 0xFFFF)::little-16>>, <<band(b, 0xFFFF)::little-16>>}
          ]
      else
        pairs
      end

    if fits_8?(a) and fits_8?(b) do
      pairs ++ [{<<band(a, 0xFF)>>, <<band(b, 0xFF)>>}]
    else
      pairs
    end
  end

  defp fits_8?(n), do: n >= -128 and n <= 0xFF
  defp fits_16?(n), do: n >= -32_768 and n <= 0xFFFF
  defp fits_32?(n), do: n >= -2_147_483_648 and n <= 0xFFFFFFFF
  defp fits_64?(n), do: n >= -9_223_372_036_854_775_808 and n <= 0xFFFFFFFFFFFFFFFF

  # --- RedQueen colorization -------------------------------------------------

  @default_colorize_steps 32

  @doc """
  RedQueen-style binary-split colorization.

  Replaces unconstrained byte ranges of `input` with high-entropy deterministic
  random bytes (each byte guaranteed to differ from the original) while
  preserving the execution path as checked by `eval_fun.(candidate, acc)`.

  `eval_fun.(candidate, acc)` must return:
    * `{:same_path, acc2}` — candidate stayed on the same coverage path; accept it.
    * `{:different_path, acc2}` — candidate diverged; split the range and retry halves.
    * `{:halt, acc2}` — stop colorization immediately (e.g. crash or budget hit).

  Returns `{colored_bin, rng2, acc2}`.
  """
  @spec colorize(
          binary(),
          :rand.state(),
          acc,
          (binary(), acc -> {:same_path | :different_path | :halt, acc}),
          keyword()
        ) :: {binary(), :rand.state(), acc}
        when acc: var
  def colorize(input, rng, acc, eval_fun, opts \\ [])
      when is_binary(input) and is_function(eval_fun, 2) do
    max_steps = Keyword.get(opts, :max_steps, @default_colorize_steps)
    len = byte_size(input)

    if len == 0 or max_steps <= 0 do
      {input, rng, acc}
    else
      {noise, rng2} = xor_noise_binary(input, rng)
      queue = :queue.from_list([{0, len}])
      {colored, acc2} = colorize_loop(queue, input, noise, acc, eval_fun, max_steps)
      {colored, rng2, acc2}
    end
  end

  defp colorize_loop(_queue, cur, _noise, acc, _eval_fun, steps) when steps <= 0 do
    {cur, acc}
  end

  defp colorize_loop(queue, cur, noise, acc, eval_fun, steps) do
    case :queue.out(queue) do
      {:empty, _} ->
        {cur, acc}

      {{:value, {offset, len}}, rest_q} ->
        <<pre::binary-size(^offset), _::binary-size(^len), post::binary>> = cur
        patch = binary_part(noise, offset, len)
        cand = <<pre::binary, patch::binary, post::binary>>

        case eval_fun.(cand, acc) do
          {:halt, acc2} ->
            {cur, acc2}

          {:same_path, acc2} ->
            colorize_loop(rest_q, cand, noise, acc2, eval_fun, steps - 1)

          {:different_path, acc2} ->
            next_q =
              if len > 1 do
                mid = div(len, 2)
                rest_q = :queue.in({offset, mid}, rest_q)
                :queue.in({offset + mid, len - mid}, rest_q)
              else
                rest_q
              end

            colorize_loop(next_q, cur, noise, acc2, eval_fun, steps - 1)
        end
    end
  end

  defp xor_noise_binary(input, rng) do
    do_xor_noise(input, rng, [])
  end

  defp do_xor_noise(<<>>, rng, acc) do
    {:erlang.list_to_binary(Enum.reverse(acc)), rng}
  end

  defp do_xor_noise(<<b, rest::binary>>, rng, acc) do
    # 1..255 guarantees bxor(b, delta) != b while spanning all other 255 byte values.
    {delta, rng2} = :rand.uniform_s(255, rng)
    do_xor_noise(rest, rng2, [bxor(b, delta) | acc])
  end
end
