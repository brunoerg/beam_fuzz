defmodule BeamFuzz.Corpus do
  @moduledoc """
  Content-addressed disk corpus storage, crash persistence, and greedy
  set-cover corpus minimization (`cmin`).

  Corpus entries are stored as `<corpus_dir>/<target_name>/<sha256_16>.bin`.
  Minimized crash reproducers are stored as
  `<crashes_dir>/<target_name>/crash-<sha256_16>.bin`.
  """

  alias BeamFuzz.{Coverage, Oracle, Target}

  @doc "Returns the default corpus directory (`$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)."
  @spec default_dir() :: Path.t()
  def default_dir do
    System.get_env("FUZZ_CORPUS_DIR") || "tmp/fuzz_corpus"
  end

  @doc "Returns the default crashes directory (`$FUZZ_CRASHES_DIR` or `tmp/fuzz_crashes`)."
  @spec default_crashes_dir() :: Path.t()
  def default_crashes_dir do
    System.get_env("FUZZ_CRASHES_DIR") || "tmp/fuzz_crashes"
  end

  @doc "Returns the default hangs directory (`$FUZZ_HANGS_DIR` or `tmp/fuzz_hangs`)."
  @spec default_hangs_dir() :: Path.t()
  def default_hangs_dir do
    System.get_env("FUZZ_HANGS_DIR") || "tmp/fuzz_hangs"
  end

  @doc "Returns the per-target subdirectory inside `base_dir`."
  @spec target_dir(Path.t(), module() | String.t()) :: Path.t()
  def target_dir(base_dir, target) when is_atom(target) do
    Path.join(base_dir, Target.name(target))
  end

  def target_dir(base_dir, name) when is_binary(name) do
    Path.join(base_dir, name)
  end

  @doc "Returns the 16-character lowercase SHA-256 hex prefix for `bin`."
  @spec hash_hex(binary()) :: String.t()
  def hash_hex(bin) when is_binary(bin) do
    :crypto.hash(:sha256, bin)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 16)
  end

  @doc "Loads all `*.bin` files for `target` from `base_dir` in deterministic order."
  @spec load(Path.t(), module() | String.t()) :: [binary()]
  def load(base_dir, target) do
    base_dir
    |> load_with_paths(target)
    |> Enum.map(&elem(&1, 1))
  end

  @doc "Loads all `*.bin` files for `target` from `base_dir` as `[{path, binary}]`."
  @spec load_with_paths(Path.t(), module() | String.t()) :: [{Path.t(), binary()}]
  def load_with_paths(base_dir, target) do
    dir = target_dir(base_dir, target)

    if File.dir?(dir) do
      dir
      |> File.ls!()
      |> Enum.filter(&String.ends_with?(&1, ".bin"))
      |> Enum.sort()
      |> Enum.map(fn file ->
        path = Path.join(dir, file)
        {path, File.read!(path)}
      end)
    else
      []
    end
  end

  @doc """
  Persists a single corpus binary under `<base_dir>/<target>/<sha256_16>.bin`.
  Uses an atomic temp-file + rename so concurrent OS worker processes never
  observe a partially written file. Idempotent if the file already exists.
  """
  @spec save_one(Path.t(), module() | String.t(), binary()) :: {:ok, Path.t()}
  def save_one(base_dir, target, bin) when is_binary(bin) do
    dir = target_dir(base_dir, target)
    File.mkdir_p!(dir)
    path = Path.join(dir, hash_hex(bin) <> ".bin")

    unless File.exists?(path) do
      tmp = "#{path}.tmp.#{System.pid()}.#{System.unique_integer([:positive])}"

      case File.write(tmp, bin) do
        :ok ->
          case File.rename(tmp, path) do
            :ok -> :ok
            {:error, _} -> File.rm(tmp)
          end

        {:error, _} ->
          File.rm(tmp)
      end
    end

    {:ok, path}
  end

  @doc "Persists a list of corpus binaries and returns their paths."
  @spec save_all(Path.t(), module() | String.t(), [binary()]) :: [Path.t()]
  def save_all(base_dir, target, entries) when is_list(entries) do
    Enum.map(entries, fn bin ->
      {:ok, path} = save_one(base_dir, target, bin)
      path
    end)
  end

  @doc """
  Writes a minimized crash reproducer to
  `<crashes_dir>/<target>/crash-<sha256_16>.bin`, or to
  `<crashes_dir>/<target>/crash-<sig>-<sha256_16>.bin` when a crash signature
  (`BeamFuzz.CrashSig.hex/1`) is given so files group by bucket on disk.
  """
  @spec save_crash(Path.t(), module() | String.t(), binary(), String.t() | nil) :: Path.t()
  def save_crash(crashes_dir, target, bin, sig_hex \\ nil) when is_binary(bin) do
    dir = target_dir(crashes_dir, target)
    File.mkdir_p!(dir)
    prefix = if is_binary(sig_hex) and sig_hex != "", do: "crash-#{sig_hex}-", else: "crash-"
    path = Path.join(dir, prefix <> hash_hex(bin) <> ".bin")
    File.write!(path, bin)
    path
  end

  @doc "Writes a hang/timeout reproducer to `<hangs_dir>/<target>/hang-<sha256_16>.bin`."
  @spec save_hang(Path.t(), module() | String.t(), binary()) :: Path.t()
  def save_hang(hangs_dir, target, bin) when is_binary(bin) do
    dir = target_dir(hangs_dir, target)
    File.mkdir_p!(dir)
    path = Path.join(dir, "hang-" <> hash_hex(bin) <> ".bin")
    File.write!(path, bin)
    path
  end

  @doc """
  Minimizes the on-disk corpus for `target` in `base_dir` via greedy set-cover
  over covered `{module, line}` keys.

  Prefers smaller inputs when two files cover the same number of new lines.
  Redundant files are deleted from disk unless `dry_run: true` is passed.
  """
  @spec minimize(module(), Path.t(), keyword()) :: map()
  def minimize(target, base_dir \\ default_dir(), opts \\ []) when is_atom(target) do
    dry_run? = Keyword.get(opts, :dry_run, false)
    mods = Target.modules(target)
    Coverage.instrument!(mods)
    Target.warmup(target)

    files = load_with_paths(base_dir, target)
    total_lines = Coverage.total_lines(mods)

    scored =
      Enum.map(files, fn {path, bin} ->
        Coverage.reset(mods)
        _ = Oracle.check(target, bin, check_atoms: false)
        hits = Coverage.hit_set(mods)
        %{path: path, size: byte_size(bin), hits: hits}
      end)

    universe =
      Enum.reduce(scored, MapSet.new(), fn entry, acc ->
        MapSet.union(acc, entry.hits)
      end)

    kept_entries = greedy_set_cover(scored, universe, [])
    kept_paths = MapSet.new(kept_entries, & &1.path)
    removed_entries = Enum.reject(scored, &MapSet.member?(kept_paths, &1.path))

    unless dry_run? do
      Enum.each(removed_entries, fn entry -> File.rm(entry.path) end)
    end

    %{
      target: target,
      target_name: Target.name(target),
      before_count: length(scored),
      after_count: length(kept_entries),
      before_bytes: Enum.sum(Enum.map(scored, & &1.size)),
      after_bytes: Enum.sum(Enum.map(kept_entries, & &1.size)),
      lines_covered: MapSet.size(universe),
      total_lines: total_lines,
      kept_files: Enum.map(kept_entries, & &1.path),
      removed_files: Enum.map(removed_entries, & &1.path),
      dry_run: dry_run?
    }
  end

  @doc """
  Merges one or more `source_dirs` into `dest_dir` for `target` (libFuzzer
  `-merge=1` style).

  Evaluates every unseen `.bin` candidate across `source_dirs`, automatically
  skipping any crashing/invariant-failing input, and imports only the minimal
  greedy set-cover of passing inputs that contribute new `{module, probe, bucket}`
  coverage features beyond what `dest_dir` already covers.

  Each entry in `source_dirs` may be either a corpus root containing
  `<target_name>/*.bin` or a flat directory containing `*.bin` files directly.

  ## Options

    * `:dry_run` — compute merge results without writing files (default `false`).
  """
  @spec merge(module(), Path.t(), [Path.t()], keyword()) :: map()
  def merge(target, dest_dir, source_dirs, opts \\ [])
      when is_atom(target) and is_binary(dest_dir) and is_list(source_dirs) do
    dry_run? = Keyword.get(opts, :dry_run, false)
    mods = Target.modules(target)
    Coverage.instrument!(mods)
    Target.warmup(target)

    total_lines = Coverage.total_lines(mods)
    existing = load_with_paths(dest_dir, target)
    existing_hashes = MapSet.new(existing, fn {_path, bin} -> :crypto.hash(:sha256, bin) end)

    base_features =
      Enum.reduce(existing, MapSet.new(), fn {_path, bin}, acc ->
        Coverage.reset(mods)

        case Oracle.check(target, bin, check_atoms: false) do
          :ok -> MapSet.union(acc, MapSet.new(Coverage.hit_features(mods)))
          {:fail, _} -> acc
        end
      end)

    candidates = load_merge_candidates(source_dirs, target, existing_hashes)

    {passing, skipped_crashes} =
      Enum.reduce(candidates, {[], 0}, fn {path, bin, hash}, {pass_acc, crash_cnt} ->
        Coverage.reset(mods)

        case Oracle.check(target, bin, check_atoms: false) do
          :ok ->
            fts = MapSet.new(Coverage.hit_features(mods))
            new_fts = MapSet.difference(fts, base_features)

            if MapSet.size(new_fts) > 0 do
              {[
                 %{path: path, bin: bin, hash: hash, size: byte_size(bin), hits: new_fts}
                 | pass_acc
               ], crash_cnt}
            else
              {pass_acc, crash_cnt}
            end

          {:fail, _} ->
            {pass_acc, crash_cnt + 1}
        end
      end)

    new_universe =
      Enum.reduce(passing, MapSet.new(), fn entry, acc ->
        MapSet.union(acc, entry.hits)
      end)

    chosen = greedy_set_cover(Enum.reverse(passing), new_universe, [])

    unless dry_run? do
      Enum.each(chosen, fn entry ->
        {:ok, _path} = save_one(dest_dir, target, entry.bin)
      end)
    end

    %{
      target: target,
      target_name: Target.name(target),
      dest_before_count: length(existing),
      candidates_scanned: length(candidates),
      skipped_crashes: skipped_crashes,
      added_count: length(chosen),
      added_bytes: Enum.sum(Enum.map(chosen, & &1.size)),
      features_before: MapSet.size(base_features),
      features_after: MapSet.size(MapSet.union(base_features, new_universe)),
      total_lines: total_lines,
      dry_run: dry_run?
    }
  end

  defp load_merge_candidates(source_dirs, target, existing_hashes) do
    {list_rev, _seen} =
      Enum.reduce(source_dirs, {[], existing_hashes}, fn src_dir, acc ->
        entries =
          case load_with_paths(src_dir, target) do
            [] -> load_flat_bins(src_dir)
            found -> found
          end

        Enum.reduce(entries, acc, fn {path, bin}, {items, seen} ->
          h = :crypto.hash(:sha256, bin)

          if MapSet.member?(seen, h) do
            {items, seen}
          else
            {[{path, bin, h} | items], MapSet.put(seen, h)}
          end
        end)
      end)

    list_rev
    |> Enum.reverse()
    |> Enum.sort_by(fn {path, bin, _h} -> {byte_size(bin), path} end)
  end

  defp load_flat_bins(dir) do
    if File.dir?(dir) do
      dir
      |> File.ls!()
      |> Enum.filter(&String.ends_with?(&1, ".bin"))
      |> Enum.sort()
      |> Enum.map(fn file ->
        path = Path.join(dir, file)
        {path, File.read!(path)}
      end)
    else
      []
    end
  end

  defp greedy_set_cover([], _uncovered, acc), do: Enum.reverse(acc)

  defp greedy_set_cover(candidates, uncovered, acc) do
    if MapSet.size(uncovered) == 0 do
      Enum.reverse(acc)
    else
      best =
        candidates
        |> Enum.map(fn entry ->
          gain = MapSet.size(MapSet.intersection(entry.hits, uncovered))
          {gain, entry}
        end)
        |> Enum.filter(fn {gain, _} -> gain > 0 end)
        |> Enum.min_by(fn {gain, entry} -> {-gain, entry.size, entry.path} end, fn -> nil end)

      case best do
        nil ->
          Enum.reverse(acc)

        {_gain, chosen} ->
          remaining_uncovered = MapSet.difference(uncovered, chosen.hits)
          remaining_candidates = Enum.reject(candidates, &(&1.path == chosen.path))
          greedy_set_cover(remaining_candidates, remaining_uncovered, [chosen | acc])
      end
    end
  end
end
