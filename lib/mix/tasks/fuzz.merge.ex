defmodule Mix.Tasks.Fuzz.Merge do
  @shortdoc "Merge external corpora into a minimal passing corpus (libFuzzer -merge=1)"

  @moduledoc """
  Merges one or more source corpus directories into a destination corpus
  directory for one or more `BeamFuzz.Target` modules.

  Automatically skips crashing/invariant-failing inputs and imports only the
  minimal greedy set-cover of passing inputs that contribute new coverage
  features.

  ## Usage

      mix fuzz.merge [TARGET ...] --to <dest_dir> --from <src_dir> [--from <src_dir2> ...]

  ## Options

    * `--to <dir>` — destination corpus directory (default: `$FUZZ_CORPUS_DIR` or `tmp/fuzz_corpus`)
    * `--from <dir>` — source corpus directory to merge from (repeatable, required)
    * `--dry-run` — compute merge statistics without writing files
    * `--require <path>` — require extra target file(s) or directory (repeatable)
    * `--app-start` — start the OTP application before running
  """

  use Mix.Task

  alias BeamFuzz.{Corpus, Target}

  @switches [
    to: :string,
    from: :keep,
    dry_run: :boolean,
    require: :keep,
    app_start: :boolean
  ]

  @impl Mix.Task
  def run(argv) do
    {opts, args, invalid} = OptionParser.parse(argv, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options for mix fuzz.merge: #{inspect(invalid)}")
    end

    source_dirs = Keyword.get_values(opts, :from)

    if source_dirs == [] do
      Mix.raise("mix fuzz.merge requires at least one --from <dir> option.")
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

    dest_dir = Keyword.get_lazy(opts, :to, &Corpus.default_dir/0)
    dry_run? = Keyword.get(opts, :dry_run, false)

    Enum.each(targets, fn target ->
      res = Corpus.merge(target, dest_dir, source_dirs, dry_run: dry_run?)
      tag = if dry_run?, do: " [dry-run]", else: ""

      IO.puts(
        "[#{res.target_name}]#{tag} " <>
          "scanned=#{res.candidates_scanned} added=#{res.added_count} (#{res.added_bytes}B) " <>
          "skipped_crashes=#{res.skipped_crashes} " <>
          "ft=#{res.features_before} -> #{res.features_after}"
      )
    end)
  end
end
