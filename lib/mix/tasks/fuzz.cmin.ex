defmodule Mix.Tasks.Fuzz.Cmin do
  @shortdoc "Minimize on-disk fuzz corpora via greedy set-cover"

  @moduledoc """
  Minimizes on-disk corpus directories for one or more `BeamFuzz.Target` modules
  by removing redundant inputs while preserving 100% of covered source lines.

  ## Usage

      mix fuzz.cmin [TARGET ...] [options]

  ## Options

    * `--corpus <dir>` — corpus root directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--dry-run` — compute minimization savings without deleting files
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before running
  """

  use Mix.Task

  alias BeamFuzz.{Corpus, Target}

  @switches [
    corpus: :string,
    dry_run: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz.cmin: #{inspect(invalid)}")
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

    corpus_dir = Keyword.get_lazy(opts, :corpus, &Corpus.default_dir/0)
    dry_run? = Keyword.get(opts, :dry_run, false)

    Enum.each(targets, fn target ->
      res = Corpus.minimize(target, corpus_dir, dry_run: dry_run?)
      tag = if dry_run?, do: " [dry-run]", else: ""

      IO.puts(
        "[#{res.target_name}]#{tag} " <>
          "files=#{res.before_count} -> #{res.after_count} " <>
          "(bytes=#{res.before_bytes} -> #{res.after_bytes}, " <>
          "lines=#{res.lines_covered}/#{res.total_lines})"
      )
    end)
  end
end
