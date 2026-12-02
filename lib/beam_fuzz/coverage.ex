defmodule BeamFuzz.Coverage do
  @moduledoc """
  OTP 27/28 native JIT `:line_counters` instrumentation and coverage tracking.

  Recompiles target BEAM modules in memory from their existing `:debug_info`
  chunk with `[:binary, :line_coverage]` and reloads them under
  `:code.set_coverage_mode(:line_counters)`. Requires zero changes to `mix.exs`
  or compiled `.beam` files on disk, while running at near-native JIT speed.
  """

  import Bitwise

  @type line_key :: {module(), non_neg_integer()}
  @type bucket :: 1..8
  @type bucket_mask :: non_neg_integer()
  @type feature_key :: {module(), non_neg_integer(), bucket()}

  @doc "Returns `true` if the current Erlang VM supports native coverage."
  @spec supported?() :: boolean()
  def supported? do
    function_exported?(:code, :coverage_support, 0) and :code.coverage_support()
  end

  @doc "Returns `true` if `mod` is currently loaded with line coverage enabled."
  @spec instrumented?(module()) :: boolean()
  def instrumented?(mod) when is_atom(mod) do
    if Code.ensure_loaded?(mod) do
      try do
        _ = :code.get_coverage(:line, mod)
        true
      rescue
        ArgumentError -> false
      end
    else
      false
    end
  end

  @doc """
  Instruments `modules` in memory with `:line_coverage` under `:line_counters`
  mode. Already-instrumented modules are left untouched unless `force: true` is
  passed.
  """
  @spec instrument([module()], keyword()) :: :ok | {:error, term()}
  def instrument(modules, opts \\ []) when is_list(modules) do
    force? = Keyword.get(opts, :force, false)

    if supported?() do
      _ = :code.set_coverage_mode(:line_counters)

      Enum.reduce_while(Enum.uniq(modules), :ok, fn mod, :ok ->
        if not force? and instrumented?(mod) do
          {:cont, :ok}
        else
          case instrument_module(mod) do
            :ok -> {:cont, :ok}
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end
      end)
    else
      {:error, :coverage_not_supported}
    end
  end

  @doc "Same as `instrument/2`, raising on failure."
  @spec instrument!([module()], keyword()) :: :ok
  def instrument!(modules, opts \\ []) do
    case instrument(modules, opts) do
      :ok ->
        :ok

      {:error, :coverage_not_supported} ->
        raise RuntimeError,
              "BeamFuzz requires Erlang/OTP 27+ with JIT native coverage support " <>
                "(:code.coverage_support/0 returned false on OTP #{System.otp_release()})."

      {:error, reason} ->
        raise RuntimeError, "Failed to instrument module for coverage: #{inspect(reason)}"
    end
  end

  @doc "Resets line coverage counters for all `modules`."
  @spec reset([module()]) :: :ok
  def reset(modules) when is_list(modules) do
    Enum.each(modules, &:code.reset_coverage/1)
  end

  @doc "Returns raw `[{line, count}]` tuples for `mod`."
  @spec get_lines(module()) :: [{non_neg_integer(), non_neg_integer()}]
  def get_lines(mod) when is_atom(mod) do
    :code.get_coverage(:line, mod)
  end

  @doc "Returns the total number of unique executable source lines across `modules`."
  @spec total_lines([module()]) :: non_neg_integer()
  def total_lines(modules) when is_list(modules) do
    Enum.reduce(modules, 0, fn mod, acc ->
      unique_count =
        :code.get_coverage(:line, mod)
        |> Enum.map(&elem(&1, 0))
        |> Enum.uniq()
        |> length()

      acc + unique_count
    end)
  end

  @doc "Returns a `MapSet` of `{mod, line}` keys with non-zero hit counts."
  @spec hit_set([module()]) :: MapSet.t(line_key())
  def hit_set(modules) when is_list(modules) do
    Enum.reduce(modules, MapSet.new(), fn mod, acc ->
      Enum.reduce(:code.get_coverage(:line, mod), acc, fn
        {_line, 0}, set -> set
        {line, _count}, set -> MapSet.put(set, {mod, line})
      end)
    end)
  end

  @doc "Returns a list of `{mod, probe_idx}` keys with non-zero hit counts."
  @spec hit_probes([module()]) :: [{module(), non_neg_integer()}]
  def hit_probes(modules) when is_list(modules) do
    Enum.reduce(modules, [], fn mod, acc ->
      collect_hit_probes(:code.get_coverage(:line, mod), mod, 0, acc)
    end)
  end

  defp collect_hit_probes([], _mod, _idx, acc), do: acc

  defp collect_hit_probes([{_line, 0} | rest], mod, idx, acc) do
    collect_hit_probes(rest, mod, idx + 1, acc)
  end

  defp collect_hit_probes([{_line, _count} | rest], mod, idx, acc) do
    collect_hit_probes(rest, mod, idx + 1, [{mod, idx} | acc])
  end

  @doc "Returns a list of `{mod, probe_idx, bucket}` features with non-zero hit counts."
  @spec hit_features([module()]) :: [feature_key()]
  def hit_features(modules) when is_list(modules) do
    Enum.reduce(modules, [], fn mod, acc ->
      collect_hit_features(:code.get_coverage(:line, mod), mod, 0, acc)
    end)
  end

  defp collect_hit_features([], _mod, _idx, acc), do: acc

  defp collect_hit_features([{_line, 0} | rest], mod, idx, acc) do
    collect_hit_features(rest, mod, idx + 1, acc)
  end

  defp collect_hit_features([{_line, count} | rest], mod, idx, acc) do
    collect_hit_features(rest, mod, idx + 1, [{mod, idx, hit_bucket(count)} | acc])
  end

  @doc """
  Reads current line counters for `modules` and updates `lines_hit` (unique
  `{mod, line}` keys) and `cov_buckets` (per-probe 8-bit AFL/libFuzzer hit-count
  bucket bitmasks, preserving branch granularity when multiple probes share a line).

  Returns `{new_line?, new_feature?, lines_hit, cov_buckets}`.
  """
  @spec update([module()], MapSet.t(line_key()), %{optional(line_key()) => bucket_mask()}) ::
          {boolean(), boolean(), MapSet.t(line_key()), %{optional(line_key()) => bucket_mask()}}
  def update(modules, lines_hit, cov_buckets) do
    {nl, nf, lh, cb, _ft} = update_features(modules, lines_hit, cov_buckets, 0)
    {nl, nf, lh, cb}
  end

  @doc """
  Same as `update/3`, also maintaining the running libFuzzer-style feature count
  (`ft`, number of distinct `{probe, log2_hit_bucket}` pairs observed).

  Returns `{new_line?, new_feature?, lines_hit, cov_buckets, feature_count}`.
  """
  @spec update_features(
          [module()],
          MapSet.t(line_key()),
          %{optional(line_key()) => bucket_mask()},
          non_neg_integer()
        ) ::
          {boolean(), boolean(), MapSet.t(line_key()), %{optional(line_key()) => bucket_mask()},
           non_neg_integer()}
  def update_features(modules, lines_hit, cov_buckets, ft_count) do
    Enum.reduce(modules, {false, false, lines_hit, cov_buckets, ft_count}, fn mod, acc ->
      update_entries(:code.get_coverage(:line, mod), mod, 0, acc)
    end)
  end

  @doc "Counts total distinct `{probe, bucket}` features recorded in `cov_buckets`."
  @spec feature_count(%{optional(line_key()) => bucket_mask()}) :: non_neg_integer()
  def feature_count(cov_buckets) when is_map(cov_buckets) do
    :maps.fold(fn _k, mask, acc -> acc + popcount8(mask) end, 0, cov_buckets)
  end

  defp update_entries([], _mod, _idx, acc), do: acc

  defp update_entries([{_line, 0} | rest], mod, idx, acc) do
    update_entries(rest, mod, idx + 1, acc)
  end

  defp update_entries([{line, count} | rest], mod, idx, {nl, nf, lh, cb, ft}) do
    probe_key = {mod, idx}
    bit = 1 <<< (hit_bucket(count) - 1)
    prev = Map.get(cb, probe_key, 0)

    next_acc =
      cond do
        prev == 0 ->
          {true, true, MapSet.put(lh, {mod, line}), Map.put(cb, probe_key, bit), ft + 1}

        (prev &&& bit) == 0 ->
          {nl, true, lh, Map.put(cb, probe_key, prev ||| bit), ft + 1}

        true ->
          {nl, nf, lh, cb, ft}
      end

    update_entries(rest, mod, idx + 1, next_acc)
  end

  defp popcount8(mask) do
    (mask &&& 1) +
      (mask >>> 1 &&& 1) +
      (mask >>> 2 &&& 1) +
      (mask >>> 3 &&& 1) +
      (mask >>> 4 &&& 1) +
      (mask >>> 5 &&& 1) +
      (mask >>> 6 &&& 1) +
      (mask >>> 7 &&& 1)
  end

  @doc """
  Maps a positive execution count to an AFL/libFuzzer-style hit-count bucket (`1..8`):
  `1`, `2`, `3`, `4..7`, `8..15`, `16..31`, `32..127`, `128+`.
  """
  @spec hit_bucket(pos_integer()) :: bucket()
  def hit_bucket(1), do: 1
  def hit_bucket(2), do: 2
  def hit_bucket(3), do: 3
  def hit_bucket(c) when c <= 7, do: 4
  def hit_bucket(c) when c <= 15, do: 5
  def hit_bucket(c) when c <= 31, do: 6
  def hit_bucket(c) when c <= 127, do: 7
  def hit_bucket(_), do: 8

  defp instrument_module(mod) do
    with {:module, ^mod} <- Code.ensure_loaded(mod),
         {^mod, bin, file} <- :code.get_object_code(mod),
         {:ok, {^mod, [{:debug_info, {:debug_info_v1, backend, data}}]}} <-
           :beam_lib.chunks(bin, [:debug_info]),
         {:ok, forms} <- backend.debug_info(:erlang_v1, mod, data, []),
         compile_opts = compile_options_for(mod),
         {:ok, ^mod, cov_bin} <- :compile.forms(forms, compile_opts) do
      :code.purge(mod)
      :code.delete(mod)

      case :code.load_binary(mod, file, cov_bin) do
        {:module, ^mod} -> :ok
        {:error, reason} -> {:error, {:load_failed, mod, reason}}
      end
    else
      :error ->
        {:error, {:no_object_code, mod}}

      {:error, :beam_lib, reason} ->
        {:error, {:no_debug_info, mod, reason}}

      {:error, reason} ->
        {:error, {mod, reason}}

      other ->
        {:error, {:instrument_failed, mod, other}}
    end
  end

  defp compile_options_for(mod) do
    base = [:binary, :line_coverage]

    case Keyword.get(mod.module_info(:compile), :source) do
      source when is_list(source) -> [{:source, source} | base]
      source when is_binary(source) -> [{:source, String.to_charlist(source)} | base]
      _ -> base
    end
  end
end
