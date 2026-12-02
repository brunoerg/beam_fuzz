defmodule Mix.Tasks.Fuzz.Cov do
  @shortdoc "Generate line-coverage reports from fuzz seeds and corpus"

  @moduledoc """
  Replays seeds and on-disk corpus entries for one or more `BeamFuzz.Target`
  modules and outputs a line coverage report.

  ## Usage

      mix fuzz.cov [TARGET ...] [options]

  ## Options

    * `--corpus <dir>` — corpus root directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--no-corpus` — evaluate built-in seeds only, ignoring disk corpus
    * `--uncovered` — print exact uncovered source lines for each module (text format)
    * `--format <fmt>` — output format: `text` (default), `lcov`, or `html`
    * `--output <path>` — write report to file instead of stdout (for `html`, defaults to `tmp/fuzz_coverage.html`; pass `-` for stdout)
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before running
  """

  use Mix.Task

  alias BeamFuzz.{Report, Target}

  @switches [
    corpus: :string,
    no_corpus: :boolean,
    uncovered: :boolean,
    format: :string,
    output: :string,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz.cov: #{inspect(invalid)}")
    end

    format =
      case Keyword.get(opts, :format, "text") do
        "text" -> :text
        "lcov" -> :lcov
        "html" -> :html
        other -> Mix.raise("Unknown --format #{inspect(other)}; expected text, lcov, or html.")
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

    reports = Enum.map(targets, &Report.collect(&1, report_opts))

    rendered =
      case format do
        :text ->
          Enum.map_join(reports, "\n\n", &Report.format(&1, uncovered: uncovered?))

        :lcov ->
          Report.format_lcov(reports)

        :html ->
          Report.format_html(reports)
      end

    output_path =
      case Keyword.get(opts, :output) do
        "-" -> nil
        nil when format == :html -> "tmp/fuzz_coverage.html"
        path -> path
      end

    case output_path do
      nil ->
        IO.puts(rendered)

      path ->
        File.mkdir_p!(Path.dirname(path))
        File.write!(path, rendered)
        IO.puts("Wrote #{format} coverage report to #{path}")
    end
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)
end
