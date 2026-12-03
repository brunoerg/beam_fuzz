defmodule BeamFuzz.Scheduler do
  @moduledoc """
  Dynamic energy-weighted corpus scheduler for coverage-guided fuzzing.

  Prioritizes corpus entries using AFL++ / Entropic-inspired energy scheduling:
    * **Feature-level rarity** — entries covering `{mod, probe_idx, bucket}`
      features held by few corpus entries receive higher energy, and sole
      holders of any feature are protected from eviction.
    * **Favored set** — for every feature, the smallest corpus entry (ties broken
      by lowest `id`) is marked *favored*; non-favored entries receive a quarter
      of their base energy.
    * **Compactness** — smaller inputs get higher energy (`<= 64`, `<= 512`, `<= 4096`).
    * **Execution-based recency** — newly discovered coverage-increasing entries
      receive a burst for the first 10,000 executions after admission.
    * **Yield & fuzz-level decay** — entries whose mutations discover new
      coverage get a yield bonus, while heavily-fuzzed entries decay as
      `1 + floor(log2(1 + picks / 256))`.

  Precomputes flat O(1) index tuples (`corpus_tuple`, `id_tuple`, `schedule_tuple`)
  on corpus updates and periodic rebuilds (default every `1024` picks) so the hot
  fuzzing loop never scans the corpus.
  """

  alias BeamFuzz.Coverage

  @type probe_key :: {module(), non_neg_integer()}
  @type feature_key :: {module(), non_neg_integer(), Coverage.bucket()}
  @type entry_id :: non_neg_integer()
  @type outcome :: :new_coverage | :nothing

  @type entry :: %{
          id: entry_id(),
          bin: binary(),
          hash: binary(),
          size: non_neg_integer(),
          reductions: pos_integer(),
          features: [feature_key()],
          feature_hash: non_neg_integer() | nil,
          new_cov?: boolean(),
          trimmed?: boolean(),
          picks: non_neg_integer(),
          finds: non_neg_integer(),
          added_at_exec: non_neg_integer(),
          favored?: boolean()
        }

  @default_rebuild_every 1_024
  @recency_window_execs 10_000

  defstruct entries: %{},
            picks: %{},
            finds: %{},
            count: 0,
            total_bytes: 0,
            corpus_tuple: {},
            id_tuple: {},
            schedule_tuple: {},
            feature_freq: %{},
            feature_hash_index: %{},
            favored_ids: MapSet.new(),
            hashes: MapSet.new(),
            next_id: 0,
            max_corpus: 512,
            rebuild_every: @default_rebuild_every,
            picks_since_rebuild: 0,
            current_exec: 0

  @type t :: %__MODULE__{
          entries: %{optional(entry_id()) => entry()},
          picks: %{optional(entry_id()) => non_neg_integer()},
          finds: %{optional(entry_id()) => non_neg_integer()},
          count: non_neg_integer(),
          total_bytes: non_neg_integer(),
          corpus_tuple: tuple(),
          id_tuple: tuple(),
          schedule_tuple: tuple(),
          feature_freq: %{optional(feature_key()) => pos_integer()},
          feature_hash_index: %{optional(non_neg_integer()) => {entry_id(), non_neg_integer()}},
          favored_ids: MapSet.t(entry_id()),
          hashes: MapSet.t(binary()),
          next_id: non_neg_integer(),
          max_corpus: pos_integer(),
          rebuild_every: pos_integer(),
          picks_since_rebuild: non_neg_integer(),
          current_exec: non_neg_integer()
        }

  @doc """
  Creates a new empty scheduler with a `max_corpus` capacity.

  ## Options

    * `:rebuild_every` — number of `record/3` calls between schedule rebuilds
      (default `1024`).
  """
  @spec new(pos_integer(), keyword()) :: t()
  def new(max_corpus \\ 512, opts \\ [])
      when is_integer(max_corpus) and max_corpus > 0 and is_list(opts) do
    rebuild_every = Keyword.get(opts, :rebuild_every, @default_rebuild_every)

    if not is_integer(rebuild_every) or rebuild_every <= 0 do
      raise ArgumentError, ":rebuild_every must be a positive integer"
    end

    %__MODULE__{max_corpus: max_corpus, rebuild_every: rebuild_every}
  end

  @doc "Returns the number of corpus entries currently held."
  @spec size(t()) :: non_neg_integer()
  def size(%__MODULE__{count: count}), do: count

  @doc "Returns the total byte size of all corpus entries currently held."
  @spec total_bytes(t()) :: non_neg_integer()
  def total_bytes(%__MODULE__{total_bytes: total}), do: total

  @doc "Returns `true` if `hash` (SHA-256) is already in the corpus."
  @spec member?(t(), binary()) :: boolean()
  def member?(%__MODULE__{hashes: hashes}, hash), do: MapSet.member?(hashes, hash)

  @doc "Returns all corpus entries ordered deterministically by `id`."
  @spec entries(t()) :: [entry()]
  def entries(%__MODULE__{entries: entries, picks: picks, finds: finds}) do
    entries
    |> Map.values()
    |> Enum.map(fn e ->
      %{e | picks: Map.get(picks, e.id, 0), finds: Map.get(finds, e.id, 0)}
    end)
    |> Enum.sort_by(& &1.id)
  end

  @doc "Returns the set of favored entry IDs as of the last rebuild."
  @spec favored_ids(t()) :: MapSet.t(entry_id())
  def favored_ids(%__MODULE__{favored_ids: ids}), do: ids

  @doc "Updates the scheduler's current execution counter."
  @spec tick(t(), non_neg_integer()) :: t()
  def tick(%__MODULE__{} = sched, exec) when is_integer(exec) and exec >= 0 do
    %{sched | current_exec: exec}
  end

  @doc """
  Adds a new corpus binary with its hit `probes` (or features) and `new_cov?` flag.

  Probes of the form `{mod, idx}` are mapped to `{mod, idx, 1}` features.
  Returns `{:added, scheduler}` or `{:duplicate, scheduler}`.
  """
  @spec add(t(), binary(), [probe_key() | feature_key()], boolean()) ::
          {:added | :duplicate, t()}
  def add(%__MODULE__{} = sched, bin, probes_or_features, new_cov?)
      when is_binary(bin) and is_list(probes_or_features) do
    features = normalize_features(probes_or_features)
    add(sched, bin, features, new_cov?, [])
  end

  @doc """
  Adds a new corpus binary with its hit `{mod, idx, bucket}` `features`,
  `new_cov?` flag, and options.

  ## Options

    * `:exec` — engine execution count when admitted (defaults to `sched.current_exec`).

  Returns `{:added, scheduler}` or `{:duplicate, scheduler}`.
  """
  @spec add(t(), binary(), [feature_key() | probe_key()], boolean(), keyword()) ::
          {:added | :duplicate, t()}
  def add(%__MODULE__{} = sched, bin, raw_features, new_cov?, opts)
      when is_binary(bin) and is_list(raw_features) and is_list(opts) do
    h = :crypto.hash(:sha256, bin)

    if MapSet.member?(sched.hashes, h) do
      {:duplicate, sched}
    else
      exec = Keyword.get(opts, :exec, sched.current_exec)
      reductions = max(Keyword.get(opts, :reductions, 1), 1)
      feature_hash = Keyword.get(opts, :feature_hash)
      trimmed? = Keyword.get(opts, :trimmed?, not new_cov?)
      current_exec = max(sched.current_exec, exec)
      features = raw_features |> normalize_features() |> Enum.uniq()
      id = sched.next_id

      entry = %{
        id: id,
        bin: bin,
        hash: h,
        size: byte_size(bin),
        reductions: reductions,
        features: features,
        feature_hash: feature_hash,
        new_cov?: new_cov?,
        trimmed?: trimmed?,
        picks: 0,
        finds: 0,
        added_at_exec: exec,
        favored?: false
      }

      {entries, picks, finds, feature_freq, hashes, count, total_bytes} =
        if sched.count >= sched.max_corpus do
          evict_one(sched)
        else
          {sched.entries, sched.picks, sched.finds, sched.feature_freq, sched.hashes, sched.count,
           sched.total_bytes}
        end

      entries = Map.put(entries, id, entry)
      picks = Map.put(picks, id, 0)
      finds = Map.put(finds, id, 0)
      feature_freq = add_features(feature_freq, features)
      hashes = MapSet.put(hashes, h)
      count = count + 1
      total_bytes = total_bytes + entry.size

      sched2 = %{
        sched
        | entries: entries,
          picks: picks,
          finds: finds,
          count: count,
          total_bytes: total_bytes,
          feature_freq: feature_freq,
          hashes: hashes,
          next_id: id + 1,
          current_exec: current_exec,
          picks_since_rebuild: 0
      }

      {:added, rebuild(sched2)}
    end
  end

  @doc """
  Selects a corpus entry according to the precomputed energy-weighted schedule
  in O(1) time. Returns `{id, bin, rng2}`.
  """
  @spec pick_entry(t(), :rand.state()) :: {entry_id(), binary(), :rand.state()}
  def pick_entry(%__MODULE__{corpus_tuple: ct, id_tuple: it, schedule_tuple: st}, rng) do
    {slot, rng2} = :rand.uniform_s(tuple_size(st), rng)
    idx = elem(st, slot - 1)
    {elem(it, idx), elem(ct, idx), rng2}
  end

  @doc """
  Selects a corpus binary according to the precomputed energy-weighted schedule
  in O(1) time. Returns `{bin, rng2}`.
  """
  @spec pick(t(), :rand.state()) :: {binary(), :rand.state()}
  def pick(%__MODULE__{} = sched, rng) do
    {_id, bin, rng2} = pick_entry(sched, rng)
    {bin, rng2}
  end

  @doc """
  Records the outcome (`:new_coverage` or `:nothing`) of evaluating a mutation
  derived from corpus entry `id`.

  Rebuilds the schedule every `rebuild_every` recorded picks so weights adapt
  as entries are fuzzed and recency decays.
  """
  @spec record(t(), entry_id(), outcome()) :: t()
  def record(%__MODULE__{} = sched, id, :nothing) do
    picks =
      case sched.picks do
        %{^id => p} -> %{sched.picks | id => p + 1}
        _ -> sched.picks
      end

    picks_since_rebuild = sched.picks_since_rebuild + 1
    current_exec = sched.current_exec + 1

    if picks_since_rebuild >= sched.rebuild_every do
      rebuild(%{
        sched
        | picks: picks,
          picks_since_rebuild: 0,
          current_exec: current_exec
      })
    else
      %{
        sched
        | picks: picks,
          picks_since_rebuild: picks_since_rebuild,
          current_exec: current_exec
      }
    end
  end

  def record(%__MODULE__{} = sched, id, :new_coverage) do
    picks =
      case sched.picks do
        %{^id => p} -> %{sched.picks | id => p + 1}
        _ -> sched.picks
      end

    finds =
      case sched.finds do
        %{^id => f} -> %{sched.finds | id => f + 1}
        _ -> sched.finds
      end

    picks_since_rebuild = sched.picks_since_rebuild + 1
    current_exec = sched.current_exec + 1

    if picks_since_rebuild >= sched.rebuild_every do
      rebuild(%{
        sched
        | picks: picks,
          finds: finds,
          picks_since_rebuild: 0,
          current_exec: current_exec
      })
    else
      %{
        sched
        | picks: picks,
          finds: finds,
          picks_since_rebuild: picks_since_rebuild,
          current_exec: current_exec
      }
    end
  end

  @doc """
  Computes an integer energy weight (`1..64`) for an entry given feature
  frequencies, current execution count, favored status, and optional corpus
  average BEAM reductions (penalizing slow entries deterministically).
  """
  @spec entry_weight(
          entry(),
          %{optional(feature_key()) => pos_integer()},
          non_neg_integer(),
          boolean(),
          pos_integer() | nil
        ) :: pos_integer()
  def entry_weight(entry, feature_freq, current_exec, favored? \\ true, avg_reductions \\ nil) do
    min_freq = min_feature_freq(entry.features, feature_freq)

    base = 4

    rarity =
      cond do
        min_freq <= 1 -> 12
        min_freq == 2 -> 8
        min_freq <= 4 -> 4
        true -> 0
      end

    size_bonus =
      cond do
        entry.size <= 64 -> 4
        entry.size <= 512 -> 2
        entry.size <= 4_096 -> 1
        true -> 0
      end

    execs_since_added = max(current_exec - entry.added_at_exec, 0)

    recency =
      if entry.new_cov? and execs_since_added < @recency_window_execs do
        8
      else
        0
      end

    yield = min(entry.finds, 4) * 2
    decay = 1 + floor(:math.log2(1 + entry.picks / 256))
    raw = div(base + rarity + size_bonus + recency + yield, decay)
    raw = apply_reduction_speed_factor(raw, Map.get(entry, :reductions, 1), avg_reductions)
    weight = if favored?, do: raw, else: max(div(raw, 4), 1)
    min(max(weight, 1), 64)
  end

  defp apply_reduction_speed_factor(raw, _reds, nil), do: raw
  defp apply_reduction_speed_factor(raw, _reds, avg) when avg <= 0, do: raw

  defp apply_reduction_speed_factor(raw, reds, avg) do
    cond do
      reds > avg * 10 -> max(div(raw, 8), 1)
      reds > avg * 5 -> max(div(raw, 4), 1)
      reds > avg * 2 -> max(div(raw, 2), 1)
      reds * 2 <= avg -> div(raw * 5, 4)
      true -> raw
    end
  end

  @doc "Returns `true` if entry `id` has not yet been trimmed and is eligible for trimming."
  @spec needs_trim?(t(), entry_id()) :: boolean()
  def needs_trim?(%__MODULE__{entries: entries}, id) do
    case Map.fetch(entries, id) do
      {:ok, %{trimmed?: false, size: size}} when size > 1 -> true
      _ -> false
    end
  end

  @doc "Marks entry `id` as trimmed without changing its binary."
  @spec mark_trimmed(t(), entry_id()) :: t()
  def mark_trimmed(%__MODULE__{entries: entries} = sched, id) do
    case Map.fetch(entries, id) do
      {:ok, entry} ->
        %{sched | entries: Map.put(entries, id, %{entry | trimmed?: true})}

      :error ->
        sched
    end
  end

  @doc """
  Returns the features for which entry `id` is the sole holder or the best
  (smallest, lowest-id) holder. Falls back to `entry.features` if none are unique.
  """
  @spec unique_features(t(), entry_id()) :: [feature_key()]
  def unique_features(%__MODULE__{entries: entries, feature_freq: freq}, id) do
    case Map.fetch(entries, id) do
      :error ->
        []

      {:ok, entry} ->
        ordered = entries |> Map.values() |> Enum.sort_by(& &1.id)
        best_map = compute_best_by_feature(ordered)

        unique =
          Enum.filter(entry.features, fn ft ->
            Map.get(freq, ft, 0) <= 1 or
              match?({:ok, {_, ^id}}, Map.fetch(best_map, ft))
          end)

        if unique == [], do: entry.features, else: unique
    end
  end

  @doc """
  Checks whether an existing corpus entry has matching `feature_hash` and is
  strictly larger than `candidate_size`. Returns `{:ok, entry_id}` or `:none`.
  """
  @spec find_reducible(t(), non_neg_integer(), non_neg_integer()) :: {:ok, entry_id()} | :none
  def find_reducible(%__MODULE__{feature_hash_index: index}, feature_hash, candidate_size) do
    case Map.fetch(index, feature_hash) do
      {:ok, {id, existing_size}} when candidate_size < existing_size -> {:ok, id}
      _ -> :none
    end
  end

  @doc """
  Replaces the binary, size, and hash of entry `id`, preserving its `id` and
  pick/find stats.

  If `new_bin` hashes to an already-present corpus entry (other than `id`),
  entry `id` is dropped as a duplicate.

  ## Options

    * `:features` — updated feature list for `new_bin` (defaults to keeping existing).
    * `:feature_hash` — updated feature-set hash (defaults to keeping existing).
    * `:trimmed?` — mark entry trimmed (default `true`).

  Returns `{:replaced | :unchanged | :dropped_duplicate | :missing, scheduler}`.
  """
  @spec replace(t(), entry_id(), binary(), keyword()) ::
          {:replaced | :unchanged | :dropped_duplicate | :missing, t()}
  def replace(%__MODULE__{} = sched, id, new_bin, opts \\ [])
      when is_binary(new_bin) and is_list(opts) do
    case Map.fetch(sched.entries, id) do
      :error ->
        {:missing, sched}

      {:ok, entry} ->
        new_hash = :crypto.hash(:sha256, new_bin)
        trimmed? = Keyword.get(opts, :trimmed?, true)

        cond do
          new_hash == entry.hash ->
            entry2 = %{entry | trimmed?: trimmed?}
            {:unchanged, %{sched | entries: Map.put(sched.entries, id, entry2)}}

          MapSet.member?(sched.hashes, new_hash) ->
            # Duplicate of another entry already in the corpus -> drop id.
            sched2 = %{
              sched
              | entries: Map.delete(sched.entries, id),
                picks: Map.delete(sched.picks, id),
                finds: Map.delete(sched.finds, id),
                count: sched.count - 1,
                total_bytes: sched.total_bytes - entry.size,
                feature_freq: remove_features(sched.feature_freq, entry.features),
                hashes: MapSet.delete(sched.hashes, entry.hash),
                picks_since_rebuild: 0
            }

            {:dropped_duplicate, rebuild(sched2)}

          true ->
            new_size = byte_size(new_bin)

            {new_features, feature_freq} =
              case Keyword.fetch(opts, :features) do
                {:ok, raw_fts} ->
                  fts = raw_fts |> normalize_features() |> Enum.uniq()

                  freq2 =
                    sched.feature_freq
                    |> remove_features(entry.features)
                    |> add_features(fts)

                  {fts, freq2}

                :error ->
                  {entry.features, sched.feature_freq}
              end

            new_feat_hash = Keyword.get(opts, :feature_hash, entry.feature_hash)
            new_reds = max(Keyword.get(opts, :reductions, Map.get(entry, :reductions, 1)), 1)

            entry2 = %{
              entry
              | bin: new_bin,
                hash: new_hash,
                size: new_size,
                reductions: new_reds,
                features: new_features,
                feature_hash: new_feat_hash,
                trimmed?: trimmed?
            }

            hashes = sched.hashes |> MapSet.delete(entry.hash) |> MapSet.put(new_hash)

            sched2 = %{
              sched
              | entries: Map.put(sched.entries, id, entry2),
                total_bytes: sched.total_bytes - entry.size + new_size,
                feature_freq: feature_freq,
                hashes: hashes,
                picks_since_rebuild: 0
            }

            {:replaced, rebuild(sched2)}
        end
    end
  end

  @doc "Recomputes favored entries and rebuilds the O(1) schedule tuples."
  @spec rebuild(t()) :: t()
  def rebuild(
        %__MODULE__{entries: entries, picks: picks, finds: finds, feature_freq: feature_freq} =
          sched
      ) do
    ordered =
      entries
      |> Map.values()
      |> Enum.sort_by(& &1.id)

    favored_ids = compute_favored_ids(ordered)
    feature_hash_index = compute_feature_hash_index(ordered)
    avg_reductions = compute_avg_reductions(ordered)

    {updated_entries, bins_rev, ids_rev, slots_rev, _idx} =
      Enum.reduce(ordered, {entries, [], [], [], 0}, fn entry, {emap, bins, ids, slots, idx} ->
        fav? = MapSet.member?(favored_ids, entry.id)
        p = Map.get(picks, entry.id, 0)
        f = Map.get(finds, entry.id, 0)

        entry2 = %{entry | favored?: fav?, picks: p, finds: f}
        emap = Map.put(emap, entry.id, entry2)

        w = entry_weight(entry2, feature_freq, sched.current_exec, fav?, avg_reductions)
        slots = prepend_repeated(idx, w, slots)
        {emap, [entry2.bin | bins], [entry2.id | ids], slots, idx + 1}
      end)

    %{
      sched
      | entries: updated_entries,
        favored_ids: favored_ids,
        feature_hash_index: feature_hash_index,
        corpus_tuple: bins_rev |> Enum.reverse() |> List.to_tuple(),
        id_tuple: ids_rev |> Enum.reverse() |> List.to_tuple(),
        schedule_tuple: slots_rev |> Enum.reverse() |> List.to_tuple()
    }
  end

  # Single O(total features) pass: for each feature, pick smallest size, ties to lowest id.
  defp compute_favored_ids(ordered_entries) do
    best_by_feature = compute_best_by_feature(ordered_entries)

    :maps.fold(
      fn _ft, {_key, id}, set -> MapSet.put(set, id) end,
      MapSet.new(),
      best_by_feature
    )
  end

  defp compute_best_by_feature(ordered_entries) do
    Enum.reduce(ordered_entries, %{}, fn entry, acc ->
      reds = Map.get(entry, :reductions, 1)
      # Rank by size * reductions (AFL++ len * exec_us), ties to size then lowest id.
      key = {max(entry.size, 1) * reds, entry.size, entry.id}

      Enum.reduce(entry.features, acc, fn ft, m ->
        case Map.fetch(m, ft) do
          {:ok, {best_key, _best_id}} when best_key <= key -> m
          _ -> Map.put(m, ft, {key, entry.id})
        end
      end)
    end)
  end

  defp compute_avg_reductions([]), do: nil

  defp compute_avg_reductions(ordered_entries) do
    {sum, cnt} =
      Enum.reduce(ordered_entries, {0, 0}, fn e, {s, c} ->
        {s + Map.get(e, :reductions, 1), c + 1}
      end)

    max(div(sum, max(cnt, 1)), 1)
  end

  # Maps feature_hash => {largest_replaceable_id, size} among fuzz-discovered entries.
  defp compute_feature_hash_index(ordered_entries) do
    Enum.reduce(ordered_entries, %{}, fn
      %{feature_hash: nil}, acc ->
        acc

      %{new_cov?: false}, acc ->
        acc

      %{feature_hash: fh, id: id, size: size}, acc ->
        case Map.fetch(acc, fh) do
          {:ok, {_prev_id, prev_size}} when prev_size >= size -> acc
          _ -> Map.put(acc, fh, {id, size})
        end
    end)
  end

  # Evicts the lowest-priority entry when at max_corpus.
  # Never evicts the sole holder of any feature (min_freq == 1) when another
  # candidate exists, since non-sole-holders always have min_freq >= 2.
  defp evict_one(%__MODULE__{
         entries: entries,
         picks: picks,
         finds: finds,
         feature_freq: feature_freq,
         hashes: hashes,
         count: count,
         total_bytes: total_bytes
       }) do
    ordered =
      entries
      |> Map.values()
      |> Enum.sort_by(& &1.id)

    victim =
      Enum.max_by(ordered, fn entry ->
        min_freq = min_feature_freq(entry.features, feature_freq)
        {min_freq, entry.size, -entry.id}
      end)

    {
      Map.delete(entries, victim.id),
      Map.delete(picks, victim.id),
      Map.delete(finds, victim.id),
      remove_features(feature_freq, victim.features),
      MapSet.delete(hashes, victim.hash),
      count - 1,
      total_bytes - victim.size
    }
  end

  defp min_feature_freq([], _feature_freq), do: 999_999

  defp min_feature_freq([first | rest], feature_freq) do
    init = Map.get(feature_freq, first, 1)

    Enum.reduce(rest, init, fn ft, acc ->
      f = Map.get(feature_freq, ft, 1)
      if f < acc, do: f, else: acc
    end)
  end

  defp add_features(freq, features) do
    Enum.reduce(features, freq, fn ft, acc ->
      Map.update(acc, ft, 1, &(&1 + 1))
    end)
  end

  defp remove_features(freq, features) do
    Enum.reduce(features, freq, fn ft, acc ->
      case Map.fetch(acc, ft) do
        {:ok, 1} -> Map.delete(acc, ft)
        {:ok, n} when n > 1 -> Map.put(acc, ft, n - 1)
        _ -> acc
      end
    end)
  end

  defp normalize_features(list) do
    Enum.map(list, fn
      {mod, idx, bucket} -> {mod, idx, bucket}
      {mod, idx} -> {mod, idx, 1}
    end)
  end

  defp prepend_repeated(_val, 0, acc), do: acc
  defp prepend_repeated(val, n, acc), do: prepend_repeated(val, n - 1, [val | acc])
end
