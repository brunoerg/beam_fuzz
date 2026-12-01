defmodule Mix.Tasks.Fuzz do
  @shortdoc "Run OTP 27/28 JIT coverage-guided fuzzing targets"

  @moduledoc """
  Runs coverage-guided fuzzing across one or more `BeamFuzz.Target` modules.

  ## Usage

      mix fuzz [TARGET ...] [options]

  `TARGET` may be a full module name (e.g. `MyApp.Fuzz.Parser`) or a target's
  short name (e.g. `parser`). If omitted, all discovered `BeamFuzz.Target`
  modules (from `fuzz/**/*.exs`, loaded code, or `config :beam_fuzz, targets: [...]`)
  are fuzzed.

  ## Options

    * `--time <seconds>` — wall-clock budget per target (default: `5`; `0` = continuous until crash or Ctrl+C)
    * `--max-runs <n>` — iteration cap per target (`0` = unlimited, default: `0`)
    * `--seed <int>` — PRNG seed for reproducible runs
    * `--corpus <dir>` — corpus directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--crashes <dir>` — crash reproducer directory (default: `$FUZZ_CRASHES_DIR` or `tmp/fuzz_crashes`)
    * `--save-corpus` — immediately persist coverage-increasing inputs to `--corpus`
    * `--max-corpus <n>` — max in-memory corpus entries per target (default: `512`)
    * `--status-interval <seconds>` — live progress interval (default: `5`; `0` = quiet)
    * `--keep-going` — keep fuzzing after crashes (deduplicated by signature)
    * `--no-atom-check` — disable `:no_atom_leak` invariant
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before fuzzing (default: compile only)
  """

  use Mix.Task

  alias BeamFuzz.{Engine, Target}

  @switches [
    time: :integer,
    max_runs: :integer,
    seed: :integer,
    corpus: :string,
    crashes: :string,
    save_corpus: :boolean,
    max_corpus: :integer,
    status_interval: :integer,
    keep_going: :boolean,
    atom_check: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz: #{inspect(invalid)}")
    end

    if Keyword.get(opts, :app_start, false) do
      Mix.Task.run("app.start")
    else
      Mix.Task.run("compile")
    end

    require_paths = Keyword.get_values(opts, :require)
    discover_opts = if require_paths == [], do: [], else: [paths: require_paths]

    targets =
      case Target.resolve(args, discover_opts) do
        {:ok, list} -> list
        {:error, msg} -> Mix.raise(msg)
      end

    time_s = Keyword.get(opts, :time, 5)
    status_s = Keyword.get(opts, :status_interval, 5)

    engine_opts =
      [
        time_ms: max(time_s, 0) * 1_000,
        max_runs: Keyword.get(opts, :max_runs, 0),
        save_corpus: Keyword.get(opts, :save_corpus, false),
        max_corpus: Keyword.get(opts, :max_corpus, 512),
        status_interval_ms: max(status_s, 0) * 1_000,
        keep_going: Keyword.get(opts, :keep_going, false),
        check_atoms: Keyword.get(opts, :atom_check, true)
      ]
      |> maybe_put(:seed, Keyword.get(opts, :seed))
      |> maybe_put(:corpus_dir, Keyword.get(opts, :corpus))
      |> maybe_put(:crashes_dir, Keyword.get(opts, :crashes))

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
