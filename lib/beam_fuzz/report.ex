defmodule BeamFuzz.Report do
  @moduledoc """
  Per-module line coverage report generator supporting terminal tables,
  uncovered source-line dumps, LCOV (`lcov.info`), and self-contained HTML
  reports.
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

  @type line_entry :: {non_neg_integer(), non_neg_integer(), String.t() | nil}

  @type module_stat :: %{
          module: module(),
          source: Path.t() | nil,
          hit: non_neg_integer(),
          total: non_neg_integer(),
          coverage_pct: float(),
          lines: [line_entry()],
          source_lines: tuple(),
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

  @doc """
  Formats one or more `%BeamFuzz.Report{}` structs into standard LCOV (`lcov.info`)
  format (`TN:`, `SF:`, `DA:<line>,<hits>`, `LF:`, `LH:`, `end_of_record`).
  """
  @spec format_lcov(t() | [t()]) :: String.t()
  def format_lcov(%__MODULE__{} = report), do: format_lcov([report])

  def format_lcov(reports) when is_list(reports) do
    Enum.map_join(reports, "\n", fn report ->
      Enum.map_join(report.modules, "\n", fn stat ->
        sf =
          case stat.source do
            nil -> inspect(stat.module)
            path -> Path.relative_to_cwd(path)
          end

        da_lines =
          stat.lines
          |> Enum.filter(fn {line_no, _hits, _txt} -> line_no > 0 end)
          |> Enum.map(fn {line_no, hits, _txt} -> "DA:#{line_no},#{hits}" end)

        (["TN:#{report.target_name}", "SF:#{sf}"] ++
           da_lines ++
           ["LF:#{stat.total}", "LH:#{stat.hit}", "end_of_record"])
        |> Enum.join("\n")
      end)
    end) <> "\n"
  end

  @doc """
  Formats one or more `%BeamFuzz.Report{}` structs into a self-contained HTML
  coverage report with per-module summary tables and annotated source listings.
  """
  @spec format_html(t() | [t()]) :: String.t()
  def format_html(%__MODULE__{} = report), do: format_html([report])

  def format_html(reports) when is_list(reports) do
    title =
      case reports do
        [r] -> "BeamFuzz Coverage — #{r.target_name}"
        list -> "BeamFuzz Coverage (#{length(list)} targets)"
      end

    sections =
      reports
      |> Enum.with_index()
      |> Enum.map_join("\n", fn {report, r_idx} ->
        render_html_report(report, r_idx)
      end)

    """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>#{escape_html(title)}</title>
      <style>
        :root { color-scheme: light dark; }
        body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; line-height: 1.45; }
        h1, h2, h3 { margin-bottom: 0.4rem; }
        .meta { color: #666; margin-bottom: 1.2rem; font-size: 0.95rem; }
        table { border-collapse: collapse; width: 100%; max-width: 960px; margin-bottom: 1.5rem; }
        th, td { border: 1px solid #8884; padding: 0.45rem 0.7rem; text-align: left; }
        th { background: #8882; }
        td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
        tr.total { font-weight: 700; background: #8881; }
        details { margin: 0.8rem 0 1.4rem; border: 1px solid #8884; border-radius: 6px; padding: 0.5rem 0.8rem; }
        summary { cursor: pointer; font-weight: 600; }
        pre.src { margin: 0.6rem 0 0; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.85rem; }
        .line { display: flex; gap: 0.8rem; padding: 0 0.4rem; }
        .line.hit { background: #22c55e28; }
        .line.miss { background: #ef444430; }
        .ln { min-width: 3.2rem; text-align: right; color: #888; user-select: none; }
        .cnt { min-width: 4.5rem; text-align: right; color: #666; user-select: none; }
        .code { white-space: pre; }
      </style>
    </head>
    <body>
      <h1>#{escape_html(title)}</h1>
      #{sections}
    </body>
    </html>
    """
  end

  defp render_html_report(report, r_idx) do
    rows =
      report.modules
      |> Enum.with_index()
      |> Enum.map_join("\n", fn {stat, m_idx} ->
        anchor = "mod-#{r_idx}-#{m_idx}"

        """
        <tr>
          <td><a href="##{anchor}">#{escape_html(inspect(stat.module))}</a></td>
          <td class="num">#{stat.hit}</td>
          <td class="num">#{stat.total}</td>
          <td class="num">#{stat.coverage_pct}%</td>
        </tr>
        """
      end)

    module_blocks =
      report.modules
      |> Enum.with_index()
      |> Enum.map_join("\n", fn {stat, m_idx} ->
        anchor = "mod-#{r_idx}-#{m_idx}"

        src_label =
          if stat.source, do: Path.relative_to_cwd(stat.source), else: "source unavailable"

        """
        <details id="#{anchor}">
          <summary>#{escape_html(inspect(stat.module))} — #{stat.hit}/#{stat.total} (#{stat.coverage_pct}%) · #{escape_html(src_label)}</summary>
          #{render_html_source(stat)}
        </details>
        """
      end)

    """
    <section>
      <h2>#{escape_html(report.target_name)} <code>(#{escape_html(inspect(report.target))})</code></h2>
      <div class="meta">
        #{report.inputs_evaluated} inputs (#{report.seed_count} seeds, #{report.corpus_count} corpus),
        #{length(report.failures)} failure(s)
      </div>
      <table>
        <thead>
          <tr><th>Module</th><th class="num">Hit</th><th class="num">Total</th><th class="num">Coverage</th></tr>
        </thead>
        <tbody>
          #{rows}
          <tr class="total">
            <td>TOTAL</td>
            <td class="num">#{report.total_hit}</td>
            <td class="num">#{report.total_lines}</td>
            <td class="num">#{report.coverage_pct}%</td>
          </tr>
        </tbody>
      </table>
      #{module_blocks}
    </section>
    """
  end

  defp render_html_source(%{source_lines: src_lines, lines: lines})
       when tuple_size(src_lines) > 0 do
    counts_by_line = Map.new(lines, fn {ln, hits, _txt} -> {ln, hits} end)

    body =
      1..tuple_size(src_lines)
      |> Enum.map_join("\n", fn ln ->
        raw_code = elem(src_lines, ln - 1)

        {cls, cnt_str} =
          case Map.fetch(counts_by_line, ln) do
            {:ok, hits} when hits > 0 -> {"line hit", "#{hits}x"}
            {:ok, 0} -> {"line miss", "0x"}
            :error -> {"line", ""}
          end

        ~s(<div class="#{cls}"><span class="ln">#{ln}</span><span class="cnt">#{cnt_str}</span><span class="code">#{escape_html(raw_code)}</span></div>)
      end)

    ~s(<pre class="src">#{body}</pre>)
  end

  defp render_html_source(%{lines: lines}) do
    body =
      Enum.map_join(lines, "\n", fn {ln, hits, _txt} ->
        cls = if hits > 0, do: "line hit", else: "line miss"

        ~s(<div class="#{cls}"><span class="ln">#{ln}</span><span class="cnt">#{hits}x</span><span class="code"></span></div>)
      end)

    ~s(<pre class="src">#{body}</pre>)
  end

  defp escape_html(str) when is_binary(str) do
    str
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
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

    lines =
      by_line
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {line_no, count} ->
        text =
          if line_no > 0 and line_no <= tuple_size(source_lines) do
            source_lines |> elem(line_no - 1) |> String.trim()
          else
            nil
          end

        {line_no, count, text}
      end)

    uncovered =
      lines
      |> Enum.filter(fn {_line_no, count, _text} -> count == 0 end)
      |> Enum.map(fn {line_no, _count, text} -> {line_no, text} end)

    %{
      module: mod,
      source: source,
      hit: hit,
      total: total,
      coverage_pct: pct,
      lines: lines,
      source_lines: source_lines,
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
