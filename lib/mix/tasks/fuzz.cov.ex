defmodule Mix.Tasks.Fuzz.Cov do
  @shortdoc "Generate line-coverage reports from fuzz seeds and corpus"

  @moduledoc """
  Replays seeds and on-disk corpus entries for one or more `BeamFuzz.Target`
  modules and prints a per-module line coverage table.

  ## Usage

      mix fuzz.cov [TARGET ...] [options]

  ## Options

    * `--corpus <dir>` — corpus root directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--no-corpus` — evaluate built-in seeds only, ignoring disk corpus
    * `--uncovered` — print exact uncovered source lines for each instrumented module
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before running
  """

  use Mix.Task

  alias BeamFuzz.{Report, Target}

  @switches [
    corpus: :string,
    no_corpus: :boolean,
    uncovered: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz.cov: #{inspect(invalid)}")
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

    include_corpus? = not Keyword.get(opts, :no_corpus, false)
    uncovered? = Keyword.get(opts, :uncovered, false)

    report_opts =
      [include_corpus: include_corpus?]
      |> maybe_put(:corpus_dir, Keyword.get(opts, :corpus))

    targets
    |> Enum.with_index()
    |> Enum.each(fn {target, idx} ->
      if idx > 0, do: IO.puts("")
      report = Report.collect(target, report_opts)
      IO.puts(Report.format(report, uncovered: uncovered?))
    end)
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)
end
