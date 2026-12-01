defmodule Mix.Tasks.Fuzz.Repro do
  @shortdoc "Replay saved crash reproducers against a fuzz target"

  @moduledoc """
  Replays one or more saved crash files (or a directory of `*.bin` files)
  against a `BeamFuzz.Target`, printing full stacktraces and failure details.

  ## Usage

      mix fuzz.repro TARGET [FILE_OR_DIR ...] [options]

  If no `FILE_OR_DIR` is passed, replays all `*.bin` files in
  `<crashes_dir>/<target_name>/` (default: `tmp/fuzz_crashes/<target_name>/`).

  ## Options

    * `--crashes <dir>` — default crashes root directory (default: `$FUZZ_CRASHES_DIR` or `tmp/fuzz_crashes`)
    * `--minimize` — re-minimize any failing reproducer file in place via delta debugging
    * `--no-atom-check` — disable `:no_atom_leak` invariant
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before running
  """

  use Mix.Task

  alias BeamFuzz.{Repro, Target}

  @switches [
    crashes: :string,
    minimize: :boolean,
    atom_check: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz.repro: #{inspect(invalid)}")
    end

    if args == [] do
      Mix.raise("Usage: mix fuzz.repro TARGET [FILE_OR_DIR ...] [options]")
    end

    if Keyword.get(opts, :app_start, false) do
      Mix.Task.run("app.start")
    else
      Mix.Task.run("compile")
    end

    [target_arg | paths] = args
    require_paths = Keyword.get_values(opts, :require)
    discover_opts = if require_paths == [], do: [], else: [paths: require_paths]

    target =
      case Target.resolve([target_arg], discover_opts) do
        {:ok, [mod]} -> mod
        {:error, msg} -> Mix.raise(msg)
      end

    repro_opts =
      [
        minimize: Keyword.get(opts, :minimize, false),
        check_atoms: Keyword.get(opts, :atom_check, true)
      ]
      |> maybe_put(:crashes_dir, Keyword.get(opts, :crashes))

    report = Repro.replay(target, paths, repro_opts)
    IO.puts(Repro.format(report))

    if report.failed > 0 do
      Mix.raise("BeamFuzz repro failed on #{report.failed} input(s).")
    end
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)
end
