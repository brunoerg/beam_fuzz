defmodule BeamFuzz.Report do
  @moduledoc """
  Per-module line coverage report generator and uncovered source-line printer.
  """

  alias BeamFuzz.{Corpus, Coverage, Oracle, Target}

  defstruct [
    :target,
    :target_name,
    :inputs_evaluated,
    :seed_count,
    :corpus_count,
    :total_hit,
    :total_lines,
    :coverage_pct,
    :modules,
    :failures
  ]

  @type module_stat :: %{
          module: module(),
          source: Path.t() | nil,
          hit: non_neg_integer(),
          total: non_neg_integer(),
          coverage_pct: float(),
          uncovered_lines: [{non_neg_integer(), String.t() | nil}]
        }

  @type t :: %__MODULE__{
          target: module(),
          target_name: String.t(),
          inputs_evaluated: non_neg_integer(),
          seed_count: non_neg_integer(),
          corpus_count: non_neg_integer(),
          total_hit: non_neg_integer(),
          total_lines: non_neg_integer(),
          coverage_pct: float(),
          modules: [module_stat()],
          failures: [{non_neg_integer(), term()}]
        }

  @doc """
  Replays `target`'s seeds and on-disk corpus entries under OTP `:line_counters`
  and returns a `%BeamFuzz.Report{}` struct.

  ## Options

    * `:corpus_dir` — corpus root directory (default `BeamFuzz.Corpus.default_dir/0`).
    * `:include_corpus` — whether to load disk corpus files (default `true`).
    * `:extra_inputs` — additional binary inputs to include in the replay (default `[]`).
  """
  @spec collect(module(), keyword()) :: t()
  def collect(target, opts \\ []) when is_atom(target) do
    mods = Target.modules(target)
    target_name = Target.name(target)
    corpus_dir = Keyword.get_lazy(opts, :corpus_dir, &Corpus.default_dir/0)
    include_corpus? = Keyword.get(opts, :include_corpus, true)
    extra_inputs = Keyword.get(opts, :extra_inputs, [])

    Coverage.instrument!(mods)
    Target.warmup(target)

    seeds = Target.seeds(target)
    corpus = if include_corpus?, do: Corpus.load(corpus_dir, target_name), else: []
    inputs = seeds ++ corpus ++ extra_inputs

    # Reset coverage AFTER generating seeds so seed construction doesn't inflate coverage.
    Coverage.reset(mods)

    failures =
      inputs
      |> Enum.with_index()
      |> Enum.reduce([], fn {input, idx}, acc ->
        case Oracle.check(target, input, check_atoms: false) do
          :ok -> acc
          {:fail, reason} -> [{idx, reason} | acc]
        end
      end)
      |> Enum.reverse()

    module_stats = Enum.map(mods, &collect_module_stat/1)
    total_hit = Enum.sum(Enum.map(module_stats, & &1.hit))
    total_lines = Enum.sum(Enum.map(module_stats, & &1.total))
    pct = if total_lines > 0, do: Float.round(total_hit * 100.0 / total_lines, 1), else: 0.0

    %__MODULE__{
      target: target,
      target_name: target_name,
      inputs_evaluated: length(inputs),
      seed_count: length(seeds),
      corpus_count: length(corpus),
      total_hit: total_hit,
      total_lines: total_lines,
      coverage_pct: pct,
      modules: module_stats,
      failures: failures
    }
  end

  @doc """
  Formats a `%BeamFuzz.Report{}` into a human-readable string table.

  ## Options

    * `:uncovered` — include exact uncovered source lines for each module (default `false`).
  """
  @spec format(t(), keyword()) :: String.t()
  def format(%__MODULE__{} = report, opts \\ []) do
    show_uncovered? = Keyword.get(opts, :uncovered, false)

    header =
      "Coverage report for #{report.target_name} (#{inspect(report.target)}): " <>
        "#{report.inputs_evaluated} inputs (#{report.seed_count} seeds, #{report.corpus_count} corpus), " <>
        "#{length(report.failures)} failure(s)"

    mod_width =
      report.modules
      |> Enum.map(&String.length(inspect(&1.module)))
      |> Enum.max(fn -> 10 end)
      |> max(String.length("TOTAL"))
      |> Kernel.+(2)

    table_header =
      String.pad_trailing("Module", mod_width) <>
        String.pad_leading("Hit", 8) <>
        String.pad_leading("Total", 8) <>
        String.pad_leading("Coverage", 10)

    sep = String.duplicate("-", byte_size(table_header))

    rows =
      Enum.map(report.modules, fn stat ->
        String.pad_trailing(inspect(stat.module), mod_width) <>
          String.pad_leading(Integer.to_string(stat.hit), 8) <>
          String.pad_leading(Integer.to_string(stat.total), 8) <>
          String.pad_leading("#{stat.coverage_pct}%", 10)
      end)

    total_row =
      String.pad_trailing("TOTAL", mod_width) <>
        String.pad_leading(Integer.to_string(report.total_hit), 8) <>
        String.pad_leading(Integer.to_string(report.total_lines), 8) <>
        String.pad_leading("#{report.coverage_pct}%", 10)

    base = Enum.join([header, "", table_header, sep] ++ rows ++ [sep, total_row], "\n")

    if show_uncovered? do
      uncovered_sections =
        report.modules
        |> Enum.reject(&(&1.uncovered_lines == []))
        |> Enum.map(fn stat ->
          src_label = if stat.source, do: " (#{Path.relative_to_cwd(stat.source)})", else: ""

          lines_txt =
            Enum.map_join(stat.uncovered_lines, "\n", fn {line_no, text} ->
              prefix = "  L#{String.pad_leading(Integer.to_string(line_no), 4)}"
              if text, do: "#{prefix}: #{text}", else: prefix
            end)

          "\nUncovered lines in #{inspect(stat.module)}#{src_label}:\n#{lines_txt}"
        end)

      case uncovered_sections do
        [] -> base <> "\n\nAll executable lines covered (100.0%)."
        sections -> base <> "\n" <> Enum.join(sections, "\n")
      end
    else
      base
    end
  end

  defp collect_module_stat(mod) do
    by_line =
      Coverage.get_lines(mod)
      |> Enum.reduce(%{}, fn {line, count}, acc ->
        Map.update(acc, line, count, &max(&1, count))
      end)

    total = map_size(by_line)
    hit = Enum.count(by_line, fn {_line, count} -> count > 0 end)
    pct = if total > 0, do: Float.round(hit * 100.0 / total, 1), else: 0.0

    source = module_source(mod)
    source_lines = load_source_lines(source)

    uncovered =
      by_line
      |> Enum.filter(fn {_line, count} -> count == 0 end)
      |> Enum.map(&elem(&1, 0))
      |> Enum.sort()
      |> Enum.map(fn line_no ->
        text =
          if line_no > 0 and line_no <= tuple_size(source_lines) do
            source_lines |> elem(line_no - 1) |> String.trim()
          else
            nil
          end

        {line_no, text}
      end)

    %{
      module: mod,
      source: source,
      hit: hit,
      total: total,
      coverage_pct: pct,
      uncovered_lines: uncovered
    }
  end

  defp module_source(mod) do
    case Keyword.get(mod.module_info(:compile), :source) do
      path when is_list(path) -> List.to_string(path)
      path when is_binary(path) -> path
      _ -> nil
    end
  end

  defp load_source_lines(nil), do: {}

  defp load_source_lines(path) do
    case File.read(path) do
      {:ok, content} -> content |> String.split(~r/\r?\n/) |> List.to_tuple()
      {:error, _} -> {}
    end
  end
end
