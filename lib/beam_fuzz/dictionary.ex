defmodule BeamFuzz.Dictionary do
  @moduledoc """
  Automatic dictionary extraction from compiled BEAM modules.

  Inspects each target module's BEAM `LitT` literal table chunk and `:debug_info`
  Erlang abstract forms to automatically harvest magic headers, command strings,
  pattern-matched binary prefixes, and integer boundary constants without manual
  configuration.
  """

  @default_max_tokens 256
  @default_max_token_bytes 64

  @doc """
  Extracts deduplicated binary dictionary tokens from `modules`.

  ## Options

    * `:max_tokens` — maximum number of extracted tokens to return (default `256`).
    * `:max_token_bytes` — maximum byte length of any single token (default `64`).
  """
  @spec extract([module()], keyword()) :: [binary()]
  def extract(modules, opts \\ []) when is_list(modules) do
    max_tokens = Keyword.get(opts, :max_tokens, @default_max_tokens)
    max_bytes = Keyword.get(opts, :max_token_bytes, @default_max_token_bytes)

    {bins, ints} =
      Enum.reduce(Enum.uniq(modules), {MapSet.new(), MapSet.new()}, fn mod, acc ->
        extract_module(mod, max_bytes, acc)
      end)

    # Prioritize binary/string literals over synthesized integer encodings,
    # keeping deterministic ordering for reproducible seeded runs.
    bin_list = bins |> MapSet.to_list() |> Enum.sort_by(&{byte_size(&1), &1})
    int_list = ints |> MapSet.to_list() |> Enum.sort_by(&{byte_size(&1), &1})

    (bin_list ++ int_list)
    |> Enum.uniq()
    |> Enum.take(max_tokens)
  end

  defp extract_module(mod, max_bytes, acc) do
    with {:module, ^mod} <- Code.ensure_loaded(mod),
         {^mod, beam_bin, _file} <- :code.get_object_code(mod) do
      acc = extract_litt(beam_bin, max_bytes, acc)
      extract_debug_info(mod, beam_bin, max_bytes, acc)
    else
      _ -> acc
    end
  end

  # --- BEAM LitT chunk -------------------------------------------------------

  defp extract_litt(beam_bin, max_bytes, acc) do
    case :beam_lib.chunks(beam_bin, [~c"LitT"]) do
      {:ok, {_mod, [{~c"LitT", chunk}]}} ->
        case decode_litt_chunk(chunk) do
          {:ok, terms} ->
            Enum.reduce(terms, acc, &collect_term(&1, max_bytes, 0, &2))

          :error ->
            acc
        end

      _ ->
        acc
    end
  end

  defp decode_litt_chunk(<<0::32, table::binary>>), do: parse_litt_table(table)

  defp decode_litt_chunk(<<uncomp_size::32, compressed::binary>>) when uncomp_size > 0 do
    try do
      table = :zlib.uncompress(compressed)
      parse_litt_table(table)
    catch
      _, _ -> :error
    end
  end

  defp decode_litt_chunk(_), do: :error

  defp parse_litt_table(<<count::32, rest::binary>>) do
    parse_litt_entries(count, rest, [])
  end

  defp parse_litt_table(_), do: :error

  defp parse_litt_entries(0, _rest, acc), do: {:ok, Enum.reverse(acc)}

  defp parse_litt_entries(n, <<len::32, ext::binary-size(len), rest::binary>>, acc) do
    acc2 =
      try do
        [:erlang.binary_to_term(ext, [:safe]) | acc]
      rescue
        _ -> acc
      end

    parse_litt_entries(n - 1, rest, acc2)
  end

  defp parse_litt_entries(_n, _rest, acc), do: {:ok, Enum.reverse(acc)}

  defp collect_term(_term, _max_bytes, depth, acc) when depth > 6, do: acc

  defp collect_term(bin, max_bytes, _depth, {bins, ints})
       when is_binary(bin) and byte_size(bin) >= 1 and byte_size(bin) <= max_bytes do
    {MapSet.put(bins, bin), ints}
  end

  defp collect_term(n, _max_bytes, _depth, {bins, ints}) when is_integer(n) do
    {bins, add_interesting_int(ints, n)}
  end

  defp collect_term(tuple, max_bytes, depth, acc) when is_tuple(tuple) do
    tuple
    |> Tuple.to_list()
    |> Enum.reduce(acc, &collect_term(&1, max_bytes, depth + 1, &2))
  end

  defp collect_term(list, max_bytes, depth, acc) when is_list(list) do
    # Avoid scanning giant improper lists; walk proper prefix cleanly.
    collect_list(list, max_bytes, depth + 1, 64, acc)
  end

  defp collect_term(map, max_bytes, depth, acc) when is_map(map) do
    :maps.fold(
      fn k, v, a ->
        a = collect_term(k, max_bytes, depth + 1, a)
        collect_term(v, max_bytes, depth + 1, a)
      end,
      acc,
      map
    )
  end

  defp collect_term(_other, _max_bytes, _depth, acc), do: acc

  defp collect_list([], _max_bytes, _depth, _limit, acc), do: acc
  defp collect_list(_list, _max_bytes, _depth, 0, acc), do: acc

  defp collect_list([h | t], max_bytes, depth, limit, acc) do
    acc = collect_term(h, max_bytes, depth, acc)
    collect_list(t, max_bytes, depth, limit - 1, acc)
  end

  defp collect_list(tail, max_bytes, depth, _limit, acc) do
    collect_term(tail, max_bytes, depth, acc)
  end

  # --- :debug_info Erlang abstract forms -------------------------------------

  defp extract_debug_info(mod, beam_bin, max_bytes, acc) do
    with {:ok, {^mod, [{:debug_info, {:debug_info_v1, backend, data}}]}} <-
           :beam_lib.chunks(beam_bin, [:debug_info]),
         {:ok, forms} <- backend.debug_info(:erlang_v1, mod, data, []) do
      Enum.reduce(forms, acc, fn
        # Skip module/file/compile/spec attributes so source paths don't pollute tokens.
        {:attribute, _, _, _}, a -> a
        form, a -> walk_form(form, max_bytes, a)
      end)
    else
      _ -> acc
    end
  end

  defp walk_form({:bin, _, elements}, max_bytes, acc) when is_list(elements) do
    {acc, _buf} =
      Enum.reduce(elements, {acc, <<>>}, fn elem, {a, buf} ->
        case bin_element_literal(elem) do
          {:ok, bytes} ->
            next_buf = <<buf::binary, bytes::binary>>
            {a, next_buf}

          :dynamic ->
            a = flush_bin_buf(buf, max_bytes, a)
            a = walk_form(elem, max_bytes, a)
            {a, <<>>}
        end
      end)
      |> then(fn {a, buf} -> {flush_bin_buf(buf, max_bytes, a), <<>>} end)

    acc
  end

  defp walk_form({:integer, _, n}, _max_bytes, {bins, ints}) when is_integer(n) do
    {bins, add_interesting_int(ints, n)}
  end

  defp walk_form({:string, _, chars}, max_bytes, {bins, ints}) when is_list(chars) do
    bin =
      try do
        IO.iodata_to_binary(chars)
      rescue
        _ -> <<>>
      end

    if byte_size(bin) >= 1 and byte_size(bin) <= max_bytes do
      {MapSet.put(bins, bin), ints}
    else
      {bins, ints}
    end
  end

  defp walk_form(tuple, max_bytes, acc) when is_tuple(tuple) do
    tuple
    |> Tuple.to_list()
    |> Enum.reduce(acc, &walk_form(&1, max_bytes, &2))
  end

  defp walk_form(list, max_bytes, acc) when is_list(list) do
    Enum.reduce(list, acc, &walk_form(&1, max_bytes, &2))
  end

  defp walk_form(_other, _max_bytes, acc), do: acc

  defp flush_bin_buf(buf, max_bytes, {bins, ints})
       when byte_size(buf) >= 1 and byte_size(buf) <= max_bytes do
    {MapSet.put(bins, buf), ints}
  end

  defp flush_bin_buf(_buf, _max_bytes, acc), do: acc

  defp bin_element_literal({:bin_element, _, {:string, _, chars}, :default, :default})
       when is_list(chars) do
    try do
      {:ok, IO.iodata_to_binary(chars)}
    rescue
      _ -> :dynamic
    end
  end

  defp bin_element_literal({:bin_element, _, {:integer, _, n}, :default, :default})
       when is_integer(n) and n >= 0 and n <= 255 do
    {:ok, <<n>>}
  end

  defp bin_element_literal({:bin_element, _, {:integer, _, n}, {:integer, _, bits}, types})
       when is_integer(n) and bits in [8, 16, 32, 64] do
    endian = if is_list(types) and :little in types, do: :little, else: :big

    case {bits, endian} do
      {8, _} -> {:ok, <<n::8>>}
      {16, :little} -> {:ok, <<n::little-16>>}
      {16, :big} -> {:ok, <<n::big-16>>}
      {32, :little} -> {:ok, <<n::little-32>>}
      {32, :big} -> {:ok, <<n::big-32>>}
      {64, :little} -> {:ok, <<n::little-64>>}
      {64, :big} -> {:ok, <<n::big-64>>}
    end
  end

  defp bin_element_literal(_), do: :dynamic

  # --- Integer encodings -----------------------------------------------------

  defp add_interesting_int(ints, n) when n >= 16 and n <= 0xFF do
    MapSet.put(ints, <<n>>)
  end

  defp add_interesting_int(ints, n) when n > 0xFF and n <= 0xFFFF do
    ints
    |> MapSet.put(<<n::little-16>>)
    |> MapSet.put(<<n::big-16>>)
  end

  defp add_interesting_int(ints, n) when n > 0xFFFF and n <= 0xFFFFFFFF do
    ints
    |> MapSet.put(<<n::little-32>>)
    |> MapSet.put(<<n::big-32>>)
  end

  defp add_interesting_int(ints, n) when n > 0xFFFFFFFF and n <= 0xFFFFFFFFFFFFFFFF do
    ints
    |> MapSet.put(<<n::little-64>>)
    |> MapSet.put(<<n::big-64>>)
  end

  defp add_interesting_int(ints, _n), do: ints
end
