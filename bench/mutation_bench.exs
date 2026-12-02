# Benchmark harness for BeamFuzz mutation & scheduling improvements.
#
# Run with:
#   MIX_ENV=test mix run bench/mutation_bench.exs
#   MIX_ENV=test mix run bench/mutation_bench.exs --seeds 1..10 --runs 200000 --only clean,magic
#   MIX_ENV=test mix run bench/mutation_bench.exs --cmplog

defmodule BeamFuzz.Bench.MutationBench do
  alias BeamFuzz.Engine

  alias BeamFuzz.Test.{
    AsciiNumberCrashTarget,
    AutoDictCrashTarget,
    CleanTarget,
    LengthConstCrashTarget,
    MagicCrashTarget,
    RuntimeMagicCrashTarget
  }

  @default_crash_runs 200_000
  @default_clean_runs 50_000

  @all_targets [
    %{key: "clean", label: "CleanTarget", module: CleanTarget, kind: :clean},
    %{key: "magic", label: "MagicCrashTarget", module: MagicCrashTarget, kind: :crash},
    %{key: "auto_dict", label: "AutoDictCrashTarget", module: AutoDictCrashTarget, kind: :crash},
    %{
      key: "length_const",
      label: "LengthConstCrashTarget",
      module: LengthConstCrashTarget,
      kind: :crash
    },
    %{
      key: "ascii_number",
      label: "AsciiNumberCrashTarget",
      module: AsciiNumberCrashTarget,
      kind: :crash
    },
    %{
      key: "runtime_magic",
      label: "RuntimeMagicCrashTarget",
      module: RuntimeMagicCrashTarget,
      kind: :crash
    }
  ]

  def main(argv) do
    {opts, _rest, invalid} =
      OptionParser.parse(argv,
        strict: [
          runs: :integer,
          seeds: :string,
          only: :string,
          cmplog: :boolean,
          adaptive_ops: :boolean
        ]
      )

    if invalid != [] do
      raise ArgumentError, "Invalid flags: #{inspect(invalid)}"
    end

    seeds = parse_seeds(Keyword.get(opts, :seeds, "1..10"))
    only_filter = parse_only(Keyword.get(opts, :only))
    runs_override = Keyword.get(opts, :runs)
    cmplog? = Keyword.get(opts, :cmplog, false)
    adaptive_ops? = Keyword.get(opts, :adaptive_ops, false)

    targets =
      case only_filter do
        nil ->
          @all_targets

        keys ->
          Enum.filter(@all_targets, fn t ->
            t.key in keys or String.downcase(t.label) in keys
          end)
      end

    if targets == [] do
      raise ArgumentError,
            "No targets matched --only=#{inspect(Keyword.get(opts, :only))}. " <>
              "Available: #{Enum.map_join(@all_targets, ", ", & &1.key)}"
    end

    IO.puts(
      "BeamFuzz Mutation Benchmark (OTP #{System.otp_release()}, " <>
        "seeds=#{format_seeds(seeds)}, cmplog=#{cmplog?}, adaptive_ops=#{adaptive_ops?})\n"
    )

    {clean_targets, crash_targets} = Enum.split_with(targets, &(&1.kind == :clean))

    if crash_targets != [] do
      crash_rows =
        Enum.map(crash_targets, fn spec ->
          max_runs = runs_override || @default_crash_runs
          run_crash_target(spec, seeds, max_runs, cmplog?, adaptive_ops?)
        end)

      IO.puts("### Crash targets (execs to first crash; lower is better)\n")
      IO.puts("| Target | Max runs | Solved | p25 | Median | p75 |")
      IO.puts("|---|---:|---:|---:|---:|---:|")

      for row <- crash_rows do
        IO.puts(
          "| #{row.label} | #{row.max_runs} | #{row.solved}/#{row.total} | " <>
            "#{fmt_num(row.p25)} | #{fmt_num(row.median)} | #{fmt_num(row.p75)} |"
        )
      end

      IO.puts("")
    end

    if clean_targets != [] do
      clean_rows =
        Enum.map(clean_targets, fn spec ->
          max_runs = runs_override || @default_clean_runs
          run_clean_target(spec, seeds, max_runs, cmplog?, adaptive_ops?)
        end)

      IO.puts("### Clean targets\n")
      IO.puts("| Target | Metric | p25 | Median | p75 |")
      IO.puts("|---|---|---:|---:|---:|")

      for row <- clean_rows do
        for {metric, stats} <- row.metrics do
          IO.puts(
            "| #{row.label} | #{metric} | #{fmt_num(stats.p25)} | " <>
              "#{fmt_num(stats.median)} | #{fmt_num(stats.p75)} |"
          )
        end
      end

      IO.puts("")
    end
  end

  defp run_crash_target(spec, seeds, max_runs, cmplog?, adaptive_ops?) do
    samples =
      Enum.map(seeds, fn seed ->
        with_tmp_dir(fn tmp ->
          engine_opts =
            [
              seed: seed,
              max_runs: max_runs,
              time_ms: 0,
              io: false,
              corpus_dir: Path.join(tmp, "corpus"),
              crashes_dir: Path.join(tmp, "crashes"),
              save_corpus: false,
              status_interval_ms: 0
            ]
            |> maybe_put_flag(:cmplog, cmplog?)
            |> maybe_put_flag(:adaptive_ops, adaptive_ops?)

          case Engine.run([spec.module], engine_opts) do
            {:crashes, [summary]} ->
              first_execs =
                case summary.crashes do
                  [crash | _] -> Map.get(crash, :execs_at_crash, summary.execs)
                  [] -> max_runs
                end

              {:solved, min(first_execs, max_runs)}

            {:ok, _} ->
              {:unsolved, max_runs}
          end
        end)
      end)

    solved = Enum.count(samples, &match?({:solved, _}, &1))
    values = Enum.map(samples, &elem(&1, 1))
    stats = quantiles(values)

    %{
      label: spec.label,
      max_runs: max_runs,
      solved: solved,
      total: length(seeds),
      p25: stats.p25,
      median: stats.median,
      p75: stats.p75
    }
  end

  defp run_clean_target(spec, seeds, max_runs, cmplog?, adaptive_ops?) do
    summaries =
      Enum.map(seeds, fn seed ->
        with_tmp_dir(fn tmp ->
          engine_opts =
            [
              seed: seed,
              max_runs: max_runs,
              time_ms: 0,
              io: false,
              corpus_dir: Path.join(tmp, "corpus"),
              crashes_dir: Path.join(tmp, "crashes"),
              save_corpus: false,
              status_interval_ms: 0
            ]
            |> maybe_put_flag(:cmplog, cmplog?)
            |> maybe_put_flag(:adaptive_ops, adaptive_ops?)

          {_status, [summary]} = Engine.run([spec.module], engine_opts)
          summary
        end)
      end)

    metrics = [
      {"features", quantiles(Enum.map(summaries, & &1.features))},
      {"lines_hit", quantiles(Enum.map(summaries, & &1.lines_hit))},
      {"corpus_size", quantiles(Enum.map(summaries, & &1.corpus_size))},
      {"corpus_bytes", quantiles(Enum.map(summaries, &Map.get(&1, :corpus_bytes, 0)))},
      {"execs_per_sec", quantiles(Enum.map(summaries, & &1.execs_per_sec))}
    ]

    %{label: spec.label, max_runs: max_runs, metrics: metrics}
  end

  defp maybe_put_flag(opts, _key, false), do: opts
  defp maybe_put_flag(opts, key, true), do: Keyword.put(opts, key, true)

  defp with_tmp_dir(fun) do
    dir =
      Path.join(
        System.tmp_dir!(),
        "beam_fuzz_bench_#{System.pid()}_#{System.unique_integer([:positive])}"
      )

    File.mkdir_p!(dir)

    try do
      fun.(dir)
    after
      File.rm_rf(dir)
    end
  end

  defp quantiles(values) do
    sorted = Enum.sort(values)

    %{
      p25: percentile(sorted, 0.25),
      median: percentile(sorted, 0.50),
      p75: percentile(sorted, 0.75)
    }
  end

  defp percentile([x], _p), do: x * 1.0

  defp percentile(sorted, p) do
    n = length(sorted)
    pos = p * (n - 1)
    lo = floor(pos)
    hi = ceil(pos)
    frac = pos - lo
    v_lo = Enum.at(sorted, lo)
    v_hi = Enum.at(sorted, hi)
    v_lo + frac * (v_hi - v_lo)
  end

  defp fmt_num(val) when is_float(val) do
    if val == Float.floor(val) do
      Integer.to_string(round(val))
    else
      :erlang.float_to_binary(val, decimals: 1)
    end
  end

  defp fmt_num(val) when is_integer(val), do: Integer.to_string(val)

  defp parse_seeds(str) do
    case String.split(str, "..") do
      [a, b] ->
        Enum.to_list(String.to_integer(a)..String.to_integer(b))

      [single] ->
        case String.split(single, ",") do
          [n_str] ->
            n = String.to_integer(n_str)
            Enum.to_list(1..n)

          many ->
            Enum.map(many, &String.to_integer(String.trim(&1)))
        end
    end
  end

  defp format_seeds(seeds) do
    if seeds == Enum.to_list(hd(seeds)..List.last(seeds)) do
      "#{hd(seeds)}..#{List.last(seeds)}"
    else
      Enum.join(seeds, ",")
    end
  end

  defp parse_only(nil), do: nil

  defp parse_only(str) do
    str
    |> String.split(",", trim: true)
    |> Enum.map(&String.downcase(String.trim(&1)))
  end
end

BeamFuzz.Bench.MutationBench.main(System.argv())
