defmodule BeamFuzz.EdgeCoverage do
  @moduledoc """
  Opt-in AFL++-style `prev XOR cur` branch-transition (edge) coverage runtime.

  Complements OTP's native `:line_counters` by capturing control-flow
  **execution order** (`A -> B` vs `B -> A`) using a 4,096-entry `:counters`
  edge table paired with a 64-word `:atomics` dirty bitmap so per-execution
  draining and resetting only touch edges actually traversed during that run.
  """

  import Bitwise

  alias BeamFuzz.Coverage

  @map_size 4_096
  @dirty_words 64
  @counters_key {__MODULE__, :counters}
  @dirty_key {__MODULE__, :dirty_bitmap}
  @enabled_key {__MODULE__, :enabled?}
  @prev_loc_pdict_key :__bf_edge_prev_loc__

  @doc "Ensures the persistent edge-counter array and dirty bitmap exist."
  @spec ensure_started() :: :ok
  def ensure_started do
    case :persistent_term.get(@counters_key, nil) do
      nil ->
        :persistent_term.put(@counters_key, :counters.new(@map_size, [:write_concurrency]))

      _ ->
        :ok
    end

    case :persistent_term.get(@dirty_key, nil) do
      nil ->
        :persistent_term.put(@dirty_key, :atomics.new(@dirty_words, signed: false))

      _ ->
        :ok
    end

    if :persistent_term.get(@enabled_key, :unset) == :unset do
      :persistent_term.put(@enabled_key, false)
    end

    :ok
  end

  @doc "Enables edge transition recording."
  @spec enable() :: :ok
  def enable do
    ensure_started()
    reset()
    :persistent_term.put(@enabled_key, true)
    :ok
  end

  @doc "Disables edge transition recording."
  @spec disable() :: :ok
  def disable do
    :persistent_term.put(@enabled_key, false)
    :ok
  end

  @doc "Returns `true` if edge transition recording is active."
  @spec enabled?() :: boolean()
  def enabled? do
    :persistent_term.get(@enabled_key, false)
  end

  @doc "Resets `prev_loc` and clears any non-zero edge counters."
  @spec reset() :: :ok
  def reset do
    Process.put(@prev_loc_pdict_key, 0)

    case {:persistent_term.get(@counters_key, nil), :persistent_term.get(@dirty_key, nil)} do
      {cref, dref} when cref != nil and dref != nil ->
        clear_dirty_words(cref, dref, @dirty_words)
        :ok

      _ ->
        :ok
    end
  end

  @doc """
  Records a branch transition into `cur_loc` using AFL's classic
  `edge = (prev_loc XOR cur_loc) & 4095; prev_loc = cur_loc >> 1`.
  """
  @spec hit(non_neg_integer()) :: :ok
  def hit(cur_loc) when is_integer(cur_loc) do
    if :persistent_term.get(@enabled_key, false) do
      prev_loc = Process.get(@prev_loc_pdict_key, 0)
      edge_idx = band(bxor(prev_loc, cur_loc), @map_size - 1)
      Process.put(@prev_loc_pdict_key, cur_loc >>> 1)

      cref = :persistent_term.get(@counters_key, nil)
      dref = :persistent_term.get(@dirty_key, nil)

      if cref != nil and dref != nil do
        :counters.add(cref, edge_idx + 1, 1)
        word_idx = (edge_idx >>> 6) + 1
        bit_mask = 1 <<< band(edge_idx, 63)
        set_atomic_bit(dref, word_idx, bit_mask)
      end
    end

    :ok
  end

  @doc """
  Drains all edges hit during the last execution (resetting them to `0`),
  updates `edge_buckets` (`%{edge_idx => 8-bit bucket mask}`), and returns
  `{new_edge?, new_edge_ft?, updated_edge_buckets, added_ft_count, hit_edge_features}`.
  """
  @spec drain(%{optional(non_neg_integer()) => non_neg_integer()}) ::
          {boolean(), boolean(), %{optional(non_neg_integer()) => non_neg_integer()},
           non_neg_integer(), [tuple()]}
  def drain(edge_buckets) when is_map(edge_buckets) do
    Process.put(@prev_loc_pdict_key, 0)

    case {:persistent_term.get(@counters_key, nil), :persistent_term.get(@dirty_key, nil)} do
      {cref, dref} when cref != nil and dref != nil ->
        drain_words(cref, dref, 1, edge_buckets, false, false, 0, [])

      _ ->
        {false, false, edge_buckets, 0, []}
    end
  end

  defp clear_dirty_words(_cref, _dref, 0), do: :ok

  defp clear_dirty_words(cref, dref, word_idx) do
    w = :atomics.get(dref, word_idx)

    if w != 0 do
      :atomics.put(dref, word_idx, 0)
      clear_word_counters(cref, w, (word_idx - 1) * 64)
    end

    clear_dirty_words(cref, dref, word_idx - 1)
  end

  defp clear_word_counters(_cref, 0, _base), do: :ok

  defp clear_word_counters(cref, mask, base) do
    lsb = mask &&& -mask
    pos = trailing_zeros(lsb)
    :counters.put(cref, base + pos + 1, 0)
    clear_word_counters(cref, bxor(mask, lsb), base)
  end

  defp drain_words(_cref, _dref, word_idx, buckets, ne?, nft?, added, hits)
       when word_idx > @dirty_words do
    {ne?, nft?, buckets, added, hits}
  end

  defp drain_words(cref, dref, word_idx, buckets, ne?, nft?, added, hits) do
    w = :atomics.get(dref, word_idx)

    if w == 0 do
      drain_words(cref, dref, word_idx + 1, buckets, ne?, nft?, added, hits)
    else
      :atomics.put(dref, word_idx, 0)

      {ne2?, nft2?, buckets2, added2, hits2} =
        drain_word_bits(cref, w, (word_idx - 1) * 64, buckets, ne?, nft?, added, hits)

      drain_words(cref, dref, word_idx + 1, buckets2, ne2?, nft2?, added2, hits2)
    end
  end

  defp drain_word_bits(_cref, 0, _base, buckets, ne?, nft?, added, hits) do
    {ne?, nft?, buckets, added, hits}
  end

  defp drain_word_bits(cref, mask, base, buckets, ne?, nft?, added, hits) do
    lsb = mask &&& -mask
    pos = trailing_zeros(lsb)
    edge_idx = base + pos
    count = :counters.get(cref, edge_idx + 1)
    :counters.put(cref, edge_idx + 1, 0)

    {ne2?, nft2?, buckets2, added2, hits2} =
      if count > 0 do
        bucket = Coverage.hit_bucket(count)
        bit = 1 <<< (bucket - 1)
        prev = Map.get(buckets, edge_idx, 0)
        feat = {:__edge__, edge_idx, bucket}

        cond do
          prev == 0 ->
            {true, true, Map.put(buckets, edge_idx, bit), added + 1, [feat | hits]}

          (prev &&& bit) == 0 ->
            {ne?, true, Map.put(buckets, edge_idx, prev ||| bit), added + 1, [feat | hits]}

          true ->
            {ne?, nft?, buckets, added, [feat | hits]}
        end
      else
        {ne?, nft?, buckets, added, hits}
      end

    drain_word_bits(cref, bxor(mask, lsb), base, buckets2, ne2?, nft2?, added2, hits2)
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

  defp trailing_zeros(1), do: 0
  defp trailing_zeros(n), do: do_tz(n, 0)

  defp do_tz(n, acc) when (n &&& 1) == 1, do: acc
  defp do_tz(n, acc), do: do_tz(n >>> 1, acc + 1)
end
