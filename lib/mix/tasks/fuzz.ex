defmodule Mix.Tasks.Fuzz do
  @shortdoc "Run OTP 27/28 JIT coverage-guided fuzzing targets"

  @moduledoc """
  Runs coverage-guided fuzzing across one or more `BeamFuzz.Target` modules.

  ## Usage

      mix fuzz [TARGET ...] [options]

  `TARGET` may be a full module name (e.g. `MyApp.Fuzz.Parser`) or a target's
  short name (e.g. `parser`). If omitted, all discovered `BeamFuzz.Target`
  modules (from `fuzz/**/*.exs`, loaded/compiled code, or
  `config :beam_fuzz, targets: [...]`) are fuzzed.

  ## Options

    * `--time <seconds>` — wall-clock budget per target (default: `5`; `0` = continuous until crash or Ctrl+C)
    * `--max-runs <n>` — iteration cap per target (`0` = unlimited, default: `0`)
    * `--jobs <n>` — number of parallel OS BEAM workers sharing a corpus directory (default: `1`)
    * `--seed <int>` — PRNG seed for reproducible runs
    * `--corpus <dir>` — corpus directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--crashes <dir>` — crash reproducer directory (default: `$FUZZ_CRASHES_DIR` or `tmp/fuzz_crashes`)
    * `--hangs <dir>` — hang/timeout reproducer directory (default: `$FUZZ_HANGS_DIR` or `tmp/fuzz_hangs`)
    * `--timeout <ms>` — hard per-execution timeout in milliseconds (catches hangs/infinite loops)
    * `--save-corpus` — immediately persist coverage-increasing inputs to `--corpus`
    * `--max-corpus <n>` — max in-memory corpus entries per target (default: `512`)
    * `--status-interval <seconds>` — live progress interval (default: `5`; `0` = quiet)
    * `--sync-interval <seconds>` — cross-worker corpus sync interval when `--jobs > 1` (default: `2`)
    * `--keep-going` — keep fuzzing after crashes (deduplicated by signature)
    * `--no-atom-check` — disable `:no_atom_leak` invariant
    * `--no-auto-dict` — disable automatic BEAM bytecode literal dictionary extraction
    * `--cmplog` — enable comparison-feedback instrumentation (RedQueen-lite + TORC)
    * `--value-profile` — enable libFuzzer-style comparison-closeness coverage features
    * `--edge-coverage` — enable AFL++-style `prev XOR cur` branch-transition edge coverage
    * `--adaptive-ops` — enable MOpt-lite adaptive operator weight updates
    * `--no-heterogeneous` — disable AFL++-style heterogeneous multi-core worker roles
    * `--len-control <n>` — libFuzzer-style incremental length ramping factor (`0` = disabled)
    * `--no-compile` — skip running `mix compile` before fuzzing
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before fuzzing (default: compile only)
  """

  use Mix.Task

  alias BeamFuzz.{Engine, Pool, Target}

  @switches [
    time: :integer,
    max_runs: :integer,
    jobs: :integer,
    seed: :integer,
    corpus: :string,
    crashes: :string,
    hangs: :string,
    timeout: :integer,
    save_corpus: :boolean,
    sync_corpus: :boolean,
    max_corpus: :integer,
    status_interval: :integer,
    sync_interval: :integer,
    keep_going: :boolean,
    atom_check: :boolean,
    auto_dict: :boolean,
    cmplog: :boolean,
    value_profile: :boolean,
    edge_coverage: :boolean,
    adaptive_ops: :boolean,
    heterogeneous: :boolean,
    len_control: :integer,
    compile: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz: #{inspect(invalid)}")
    end

    jobs = Keyword.get(opts, :jobs, 1)

    if jobs < 1 do
      Mix.raise("Invalid --jobs value #{inspect(jobs)}: must be >= 1")
    end

    compile? = Keyword.get(opts, :compile, true)
    app_start? = Keyword.get(opts, :app_start, false)

    cond do
      app_start? -> Mix.Task.run("app.start", if(compile?, do: [], else: ["--no-compile"]))
      compile? -> Mix.Task.run("compile")
      true -> Mix.Task.run("loadpaths")
    end

    require_paths = Keyword.get_values(opts, :require)
    discover_opts = if require_paths == [], do: [], else: [paths: require_paths]

    targets =
      case Target.resolve(args, discover_opts) do
        {:ok, list} -> list
        {:error, msg} -> Mix.raise(msg)
      end

    if jobs > 1 do
      run_pool(targets, jobs, opts, require_paths)
    else
      run_single(targets, opts)
    end
  end

  defp run_pool(targets, jobs, opts, require_paths) do
    pool_opts =
      [
        jobs: jobs,
        time_s: Keyword.get(opts, :time, 5),
        max_runs: Keyword.get(opts, :max_runs, 0),
        save_corpus: Keyword.get(opts, :save_corpus, false),
        max_corpus: Keyword.get(opts, :max_corpus, 512),
        status_interval_s: Keyword.get(opts, :status_interval, 5),
        sync_interval_s: Keyword.get(opts, :sync_interval, 2),
        keep_going: Keyword.get(opts, :keep_going, false),
        check_atoms: Keyword.get(opts, :atom_check, true),
        auto_dictionary: Keyword.get(opts, :auto_dict, true),
        cmplog: Keyword.get(opts, :cmplog, false),
        value_profile: Keyword.get(opts, :value_profile, false),
        edge_coverage: Keyword.get(opts, :edge_coverage, false),
        adaptive_ops: Keyword.get(opts, :adaptive_ops, false),
        heterogeneous: Keyword.get(opts, :heterogeneous, true),
        len_control: Keyword.get(opts, :len_control, 0),
        require: require_paths,
        app_start: Keyword.get(opts, :app_start, false)
      ]
      |> maybe_put(:seed, Keyword.get(opts, :seed))
      |> maybe_put(:corpus_dir, Keyword.get(opts, :corpus))
      |> maybe_put(:crashes_dir, Keyword.get(opts, :crashes))
      |> maybe_put(:hangs_dir, Keyword.get(opts, :hangs))
      |> maybe_put(:timeout_ms, Keyword.get(opts, :timeout))

    case Pool.run(targets, pool_opts) do
      {:ok, _agg} ->
        :ok

      {:crashes, agg} ->
        count = length(agg.crashes)

        if count > 0 do
          Mix.raise("BeamFuzz discovered #{count} crash(es).")
        else
          Mix.raise("BeamFuzz worker(s) exited abnormally: #{inspect(agg.worker_errors)}")
        end
    end
  end

  defp run_single(targets, opts) do
    time_s = Keyword.get(opts, :time, 5)
    status_s = Keyword.get(opts, :status_interval, 5)
    sync_s = Keyword.get(opts, :sync_interval, 2)

    engine_opts =
      [
        time_ms: max(time_s, 0) * 1_000,
        max_runs: Keyword.get(opts, :max_runs, 0),
        save_corpus: Keyword.get(opts, :save_corpus, false),
        sync_corpus: Keyword.get(opts, :sync_corpus, false),
        sync_interval_ms: max(sync_s, 1) * 1_000,
        max_corpus: Keyword.get(opts, :max_corpus, 512),
        status_interval_ms: max(status_s, 0) * 1_000,
        keep_going: Keyword.get(opts, :keep_going, false),
        check_atoms: Keyword.get(opts, :atom_check, true),
        auto_dictionary: Keyword.get(opts, :auto_dict, true),
        cmplog: Keyword.get(opts, :cmplog, false),
        value_profile: Keyword.get(opts, :value_profile, false),
        edge_coverage: Keyword.get(opts, :edge_coverage, false),
        adaptive_ops: Keyword.get(opts, :adaptive_ops, false),
        len_control: Keyword.get(opts, :len_control, 0)
      ]
      |> maybe_put(:seed, Keyword.get(opts, :seed))
      |> maybe_put(:corpus_dir, Keyword.get(opts, :corpus))
      |> maybe_put(:crashes_dir, Keyword.get(opts, :crashes))
      |> maybe_put(:hangs_dir, Keyword.get(opts, :hangs))
      |> maybe_put(:timeout_ms, Keyword.get(opts, :timeout))

    case Engine.run(targets, engine_opts) do
      {:ok, _summaries} ->
        :ok

      {:crashes, summaries} ->
        count = Enum.sum(Enum.map(summaries, &length(&1.crashes)))
        Mix.raise("BeamFuzz discovered #{count} crash(es).")
    end
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)
end
