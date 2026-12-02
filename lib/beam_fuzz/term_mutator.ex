defmodule BeamFuzz.TermMutator do
  @moduledoc """
  Structure-aware, atom-safe Erlang External Term Format (ETF) mutator.

  Used automatically for targets that declare `input_format: :etf` (and usable
  directly as a custom mutator). Decodes inputs safely with
  `:erlang.binary_to_term(bin, [:safe])`, mutates the decoded term tree using
  an explicit deterministic PRNG (`:exsss`), and re-encodes with
  `:erlang.term_to_binary/1`.

  ## Atom-leak safety

  Atoms are **never** synthesized from fuzz input. When mutating or generating
  atoms, only atoms already present in the decoded input term are ever used,
  preserving the `:no_atom_leak` invariant.

  If decoding fails or the re-encoded term exceeds `max_bytes`, falls back
  cleanly to `BeamFuzz.Mutator.mutate/3`.
  """

  alias BeamFuzz.Mutator

  @interesting_ints {
    -9_223_372_036_854_775_808,
    -2_147_483_648,
    -32_768,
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
    255,
    256,
    512,
    1_000,
    1_024,
    4_096,
    32_767,
    32_768,
    65_535,
    65_536,
    2_147_483_647,
    0x100000000,
    9_223_372_036_854_775_807
  }

  @interesting_floats {0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.0e10, -1.0e10, 1.0e300, -1.0e300}

  @max_paths 256
  @max_depth 12

  @doc """
  Decodes an ETF binary safely, applies a deterministic structure-aware term
  mutation driven by `seed`, and re-encodes within `max_bytes`.

  Falls back to byte-level `BeamFuzz.Mutator.mutate/3` if `bin` is not valid
  safe ETF or if the mutated encoding exceeds `max_bytes`.
  """
  @spec mutate(binary(), non_neg_integer(), pos_integer()) :: binary()
  def mutate(bin, seed, max_bytes \\ 65_536)
      when is_binary(bin) and is_integer(seed) and is_integer(max_bytes) and max_bytes > 0 do
    rng = Mutator.seed_rng(seed)

    case safe_decode(bin) do
      {:ok, term} ->
        atoms = collect_atoms(term)
        {mutated_term, rng2} = mutate_term(term, rng, atoms)
        encoded = :erlang.term_to_binary(mutated_term)

        if byte_size(encoded) <= max_bytes do
          encoded
        else
          fallback_byte_mutate(bin, rng2, max_bytes)
        end

      :error ->
        fallback_byte_mutate(bin, rng, max_bytes)
    end
  end

  @doc """
  Decodes two ETF binaries safely and splices a random subtree from `bin_b` into
  a random position of `bin_a`, re-encoding the result.

  Falls back to unaligned byte splicing if either binary cannot be safely
  decoded as ETF.
  """
  @spec crossover(binary(), binary(), non_neg_integer()) :: binary()
  def crossover(bin_a, bin_b, seed)
      when is_binary(bin_a) and is_binary(bin_b) and is_integer(seed) do
    rng = Mutator.seed_rng(seed)

    with {:ok, term_a} <- safe_decode(bin_a),
         {:ok, term_b} <- safe_decode(bin_b) do
      paths_a = collect_paths(term_a)
      paths_b = collect_paths(term_b)
      {pa_idx, rng} = Mutator.rand_range(rng, 0, length(paths_a) - 1)
      {pb_idx, _rng} = Mutator.rand_range(rng, 0, length(paths_b) - 1)
      target_path = Enum.at(paths_a, pa_idx)
      donor_subtree = get_at_path(term_b, Enum.at(paths_b, pb_idx))
      merged = put_at_path(term_a, target_path, donor_subtree)
      :erlang.term_to_binary(merged)
    else
      :error ->
        {out, _rng} = Mutator.mutate(bin_a, rng, corpus: {bin_b}, max_rounds: 1)
        out
    end
  end

  @doc """
  Mutates a decoded Erlang term deterministically using `rng` and `existing_atoms`
  (a tuple of atoms already present in the input). Returns `{mutated_term, rng2}`.
  """
  @spec mutate_term(term(), :rand.state(), tuple()) :: {term(), :rand.state()}
  def mutate_term(term, rng, existing_atoms \\ {}) when is_tuple(existing_atoms) do
    paths = collect_paths(term)
    {pidx, rng} = Mutator.rand_range(rng, 0, length(paths) - 1)
    path = Enum.at(paths, pidx)
    node = get_at_path(term, path)
    {mutated_node, rng} = mutate_node(node, rng, existing_atoms)
    {put_at_path(term, path, mutated_node), rng}
  end

  @doc "Collects all atoms present in `term` into a deterministic sorted tuple."
  @spec collect_atoms(term()) :: tuple()
  def collect_atoms(term) do
    term
    |> do_collect_atoms(MapSet.new(), 0)
    |> MapSet.to_list()
    |> Enum.sort()
    |> List.to_tuple()
  end

  defp do_collect_atoms(_term, set, depth) when depth > @max_depth, do: set

  defp do_collect_atoms(atom, set, _depth) when is_atom(atom), do: MapSet.put(set, atom)

  defp do_collect_atoms(list, set, depth) when is_list(list) do
    collect_list_atoms(list, set, depth + 1, 128)
  end

  defp do_collect_atoms(tuple, set, depth) when is_tuple(tuple) do
    tuple
    |> Tuple.to_list()
    |> Enum.take(128)
    |> Enum.reduce(set, &do_collect_atoms(&1, &2, depth + 1))
  end

  defp do_collect_atoms(map, set, depth) when is_map(map) do
    map
    |> Map.to_list()
    |> Enum.take(128)
    |> Enum.reduce(set, fn {k, v}, acc ->
      acc = do_collect_atoms(k, acc, depth + 1)
      do_collect_atoms(v, acc, depth + 1)
    end)
  end

  defp do_collect_atoms(_other, set, _depth), do: set

  defp collect_list_atoms([], set, _depth, _limit), do: set
  defp collect_list_atoms(_list, set, _depth, 0), do: set

  defp collect_list_atoms([h | t], set, depth, limit) do
    set = do_collect_atoms(h, set, depth)
    collect_list_atoms(t, set, depth, limit - 1)
  end

  defp collect_list_atoms(improper_tail, set, depth, _limit) do
    do_collect_atoms(improper_tail, set, depth)
  end

  # --- Node mutation ---------------------------------------------------------

  defp mutate_node(node, rng, atoms) do
    # ~15% chance to flip the node's type completely
    {flip_roll, rng} = Mutator.rand_range(rng, 1, 7)

    if flip_roll == 1 do
      random_safe_value(rng, atoms)
    else
      do_mutate_node(node, rng, atoms)
    end
  end

  defp do_mutate_node(n, rng, _atoms) when is_integer(n) do
    {choice, rng} = Mutator.rand_range(rng, 1, 5)

    case choice do
      1 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
        {elem(@interesting_ints, idx), rng}

      2 ->
        {delta, rng} = Mutator.rand_range(rng, 1, 35)
        {sign, rng} = Mutator.rand_range(rng, 0, 1)
        {if(sign == 0, do: n + delta, else: n - delta), rng}

      3 ->
        {-n, rng}

      4 ->
        {n * 2, rng}

      5 ->
        {div(n, 2), rng}
    end
  end

  defp do_mutate_node(f, rng, _atoms) when is_float(f) do
    {choice, rng} = Mutator.rand_range(rng, 1, 3)

    case choice do
      1 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(@interesting_floats) - 1)
        {elem(@interesting_floats, idx), rng}

      2 ->
        {-f, rng}

      3 ->
        {delta, rng} = Mutator.rand_range(rng, -10, 10)
        {f + delta * 1.0, rng}
    end
  end

  defp do_mutate_node(bin, rng, _atoms) when is_binary(bin) do
    {out, _op, _tok, rng} = Mutator.mutate_one(bin, rng, max_bytes: 1_024)
    {out, rng}
  end

  defp do_mutate_node(atom, rng, atoms) when is_atom(atom) do
    if tuple_size(atoms) >= 2 do
      {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(atoms) - 1)
      picked = elem(atoms, idx)

      if picked == atom do
        {elem(atoms, rem(idx + 1, tuple_size(atoms))), rng}
      else
        {picked, rng}
      end
    else
      random_safe_value(rng, atoms)
    end
  end

  defp do_mutate_node(list, rng, atoms) when is_list(list) do
    if proper_list?(list) do
      mutate_list(list, rng, atoms)
    else
      random_safe_value(rng, atoms)
    end
  end

  defp do_mutate_node(tuple, rng, atoms) when is_tuple(tuple) do
    elems = Tuple.to_list(tuple)
    {elems2, rng} = mutate_list(elems, rng, atoms)
    {List.to_tuple(elems2), rng}
  end

  defp do_mutate_node(map, rng, atoms) when is_map(map) do
    mutate_map(map, rng, atoms)
  end

  defp do_mutate_node(_other, rng, atoms) do
    random_safe_value(rng, atoms)
  end

  defp mutate_list([], rng, atoms) do
    {val, rng} = random_safe_value(rng, atoms)
    {[val], rng}
  end

  defp mutate_list(list, rng, atoms) do
    len = length(list)
    {action, rng} = Mutator.rand_range(rng, 1, 4)

    case action do
      # Grow: insert a random safe value or duplicate an existing element
      1 ->
        {val, rng} =
          if len > 0 do
            {reuse?, rng} = Mutator.rand_range(rng, 0, 1)

            if reuse? == 1 do
              {idx, rng} = Mutator.rand_range(rng, 0, len - 1)
              {Enum.at(list, idx), rng}
            else
              random_safe_value(rng, atoms)
            end
          else
            random_safe_value(rng, atoms)
          end

        {pos, rng} = Mutator.rand_range(rng, 0, len)
        {List.insert_at(list, pos, val), rng}

      # Shrink: delete a random element
      2 ->
        {pos, rng} = Mutator.rand_range(rng, 0, len - 1)
        {List.delete_at(list, pos), rng}

      # Swap two elements
      3 when len >= 2 ->
        {i, rng} = Mutator.rand_range(rng, 0, len - 1)
        {j, rng} = Mutator.rand_range(rng, 0, len - 1)

        if i == j do
          {list, rng}
        else
          vi = Enum.at(list, i)
          vj = Enum.at(list, j)
          {list |> List.replace_at(i, vj) |> List.replace_at(j, vi), rng}
        end

      # Mutate one element in place
      _ ->
        {pos, rng} = Mutator.rand_range(rng, 0, len - 1)
        {elem2, rng} = mutate_node(Enum.at(list, pos), rng, atoms)
        {List.replace_at(list, pos, elem2), rng}
    end
  end

  defp mutate_map(map, rng, atoms) do
    keys = map |> Map.keys() |> Enum.sort()
    count = length(keys)

    if count == 0 do
      {k, rng} = random_safe_key(rng, atoms)
      {v, rng} = random_safe_value(rng, atoms)
      {%{k => v}, rng}
    else
      {action, rng} = Mutator.rand_range(rng, 1, 4)

      case action do
        # Swap values between two keys
        1 when count >= 2 ->
          {i, rng} = Mutator.rand_range(rng, 0, count - 1)
          {j, rng} = Mutator.rand_range(rng, 0, count - 1)
          k1 = Enum.at(keys, i)
          k2 = Enum.at(keys, j)

          if k1 == k2 do
            {map, rng}
          else
            v1 = Map.fetch!(map, k1)
            v2 = Map.fetch!(map, k2)
            {map |> Map.put(k1, v2) |> Map.put(k2, v1), rng}
          end

        # Delete a random key
        2 ->
          {i, rng} = Mutator.rand_range(rng, 0, count - 1)
          {Map.delete(map, Enum.at(keys, i)), rng}

        # Insert a new safe key/value entry
        3 ->
          {k, rng} = random_safe_key(rng, atoms)
          {v, rng} = random_safe_value(rng, atoms)
          {Map.put(map, k, v), rng}

        # Rename a key (re-keying using a safe key)
        _ ->
          {i, rng} = Mutator.rand_range(rng, 0, count - 1)
          old_k = Enum.at(keys, i)
          {new_k, rng} = random_safe_key(rng, atoms)
          val = Map.fetch!(map, old_k)
          {map |> Map.delete(old_k) |> Map.put(new_k, val), rng}
      end
    end
  end

  defp random_safe_key(rng, atoms) do
    has_atoms? = tuple_size(atoms) > 0
    {kind, rng} = Mutator.rand_range(rng, 1, if(has_atoms?, do: 3, else: 2))

    case kind do
      1 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
        {elem(@interesting_ints, idx), rng}

      2 ->
        {len, rng} = Mutator.rand_range(rng, 0, 8)
        rand_bytes(len, rng)

      3 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(atoms) - 1)
        {elem(atoms, idx), rng}
    end
  end

  defp random_safe_value(rng, atoms) do
    has_atoms? = tuple_size(atoms) > 0
    {kind, rng} = Mutator.rand_range(rng, 1, if(has_atoms?, do: 6, else: 5))

    case kind do
      1 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(@interesting_ints) - 1)
        {elem(@interesting_ints, idx), rng}

      2 ->
        {len, rng} = Mutator.rand_range(rng, 0, 16)
        rand_bytes(len, rng)

      3 ->
        {[], rng}

      4 ->
        {{}, rng}

      5 ->
        {%{}, rng}

      6 ->
        {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(atoms) - 1)
        {elem(atoms, idx), rng}
    end
  end

  # --- Deterministic path traversal ------------------------------------------

  defp collect_paths(term) do
    {paths_rev, _count} = do_collect_paths(term, [], 0, {[], 0})
    Enum.reverse(paths_rev)
  end

  defp do_collect_paths(_term, _path, _depth, {acc, count}) when count >= @max_paths do
    {acc, count}
  end

  defp do_collect_paths(_term, path, depth, {acc, count}) when depth >= @max_depth do
    {[Enum.reverse(path) | acc], count + 1}
  end

  defp do_collect_paths(term, path, depth, {acc, count}) do
    acc_state = {[Enum.reverse(path) | acc], count + 1}

    cond do
      is_list(term) and proper_list?(term) ->
        term
        |> Enum.with_index()
        |> Enum.reduce_while(acc_state, fn {elem, idx}, {_a, c} = st ->
          if c >= @max_paths do
            {:halt, st}
          else
            {:cont, do_collect_paths(elem, [{:list, idx} | path], depth + 1, st)}
          end
        end)

      is_tuple(term) ->
        term
        |> Tuple.to_list()
        |> Enum.with_index()
        |> Enum.reduce_while(acc_state, fn {elem, idx}, {_a, c} = st ->
          if c >= @max_paths do
            {:halt, st}
          else
            {:cont, do_collect_paths(elem, [{:tuple, idx} | path], depth + 1, st)}
          end
        end)

      is_map(term) ->
        term
        |> Map.keys()
        |> Enum.sort()
        |> Enum.reduce_while(acc_state, fn key, {_a, c} = st ->
          if c >= @max_paths do
            {:halt, st}
          else
            val = Map.fetch!(term, key)
            {:cont, do_collect_paths(val, [{:map, key} | path], depth + 1, st)}
          end
        end)

      true ->
        acc_state
    end
  end

  defp get_at_path(term, []), do: term
  defp get_at_path(list, [{:list, idx} | rest]), do: get_at_path(Enum.at(list, idx), rest)
  defp get_at_path(tuple, [{:tuple, idx} | rest]), do: get_at_path(elem(tuple, idx), rest)
  defp get_at_path(map, [{:map, key} | rest]), do: get_at_path(Map.fetch!(map, key), rest)

  defp put_at_path(_term, [], val), do: val

  defp put_at_path(list, [{:list, idx} | rest], val) do
    updated = put_at_path(Enum.at(list, idx), rest, val)
    List.replace_at(list, idx, updated)
  end

  defp put_at_path(tuple, [{:tuple, idx} | rest], val) do
    updated = put_at_path(elem(tuple, idx), rest, val)
    put_elem(tuple, idx, updated)
  end

  defp put_at_path(map, [{:map, key} | rest], val) do
    updated = put_at_path(Map.fetch!(map, key), rest, val)
    Map.put(map, key, updated)
  end

  # --- Helpers ---------------------------------------------------------------

  defp safe_decode(bin) do
    try do
      {:ok, :erlang.binary_to_term(bin, [:safe])}
    rescue
      ArgumentError -> :error
    end
  end

  defp fallback_byte_mutate(bin, rng, max_bytes) do
    {out, _rng} = Mutator.mutate(bin, rng, max_bytes: max_bytes)
    out
  end

  defp proper_list?([]), do: true
  defp proper_list?([_ | t]), do: proper_list?(t)
  defp proper_list?(_), do: false

  defp rand_bytes(0, rng), do: {<<>>, rng}

  defp rand_bytes(n, rng) do
    do_rand_bytes(n, rng, [])
  end

  defp do_rand_bytes(0, rng, acc), do: {:erlang.list_to_binary(acc), rng}

  defp do_rand_bytes(n, rng, acc) do
    {b, rng2} = :rand.uniform_s(256, rng)
    do_rand_bytes(n - 1, rng2, [b - 1 | acc])
  end
end
