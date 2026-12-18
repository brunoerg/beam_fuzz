defmodule BeamFuzz.Pool do
  @moduledoc """
  Multi-core OS worker pool coordinator for `BeamFuzz`.

  Because Erlang/OTP `:code.get_coverage/2` counters are VM-global, parallel
  coverage-guided fuzzing runs `N` separate OS BEAM worker processes that
  share a corpus directory and periodically sync newly discovered `.bin`
  inputs across workers.

  Workers are launched directly via `elixir -pa ...` using the coordinator's
  already-compiled code paths so startup is lock-free (no Elixir 1.19+ `_build`
  directory lock contention across workers).
  """

  alias BeamFuzz.{Corpus, Engine, Target}

  @summary_prefix "__BEAM_FUZZ_SUMMARY__:"

  @doc false
  def summary_prefix, do: @summary_prefix

  @doc false
  def encode_worker_summary(summaries) when is_list(summaries) do
    compact =
      Enum.map(summaries, fn s ->
        %{
          target_name: s.target_name,
          execs: s.execs,
          elapsed_ms: s.elapsed_ms,
          lines_hit: s.lines_hit,
          total_lines: s.total_lines,
          features: Map.get(s, :features, 0),
          corpus_size: s.corpus_size,
          saved_count: s.saved_count,
          synced_count: Map.get(s, :synced_count, 0),
          crash_hits: Map.get(s, :crash_hits, length(s.crashes)),
          crashes:
            Enum.map(s.crashes, fn c ->
              %{
                target_name: c.target_name,
                path: c.path,
                signature: Map.get(c, :signature),
                hits: Map.get(c, :hits, 1),
                reason: inspect(c.reason, limit: 20),
                original_size: c.original_size,
                minimized_size: c.minimized_size
              }
            end)
        }
      end)

    @summary_prefix <> (compact |> :erlang.term_to_binary() |> Base.encode64())
  end

  @doc false
  def worker_main([config_b64]) do
    cfg = config_b64 |> Base.decode64!() |> :erlang.binary_to_term()

    if cfg.app_start? and is_atom(cfg.app) and cfg.app != nil do
      {:ok, _} = Application.ensure_all_started(cfg.app)
    end

    # Ensure target modules exist (requiring fuzz/*.exs or --require files if needed).
    unless Enum.all?(cfg.targets, &Code.ensure_loaded?/1) do
      discover_opts = if cfg.require_paths == [], do: [], else: [paths: cfg.require_paths]
      _ = Target.discover(discover_opts)
    end

    result = Engine.run(cfg.targets, cfg.engine_opts)
    summaries = elem(result, 1)
    IO.puts(encode_worker_summary(summaries))

    case result do
      {:ok, _} -> System.halt(0)
      {:crashes, _} -> System.halt(1)
    end
  end

  @doc """
  Launches `jobs` separate OS BEAM worker processes to fuzz `targets` in parallel.

  ## Options

    * `:jobs` — number of parallel OS BEAM workers (integer >= 1; default `2`).
    * `:time_s` — wall-clock budget in seconds per target (`0` = continuous; default `5`).
    * `:max_runs` — total execution cap per target split across workers (`0` = unlimited; default `0`).
    * `:seed` — base PRNG seed (worker `i` receives `seed + (i - 1) * 1_000_003`).
    * `:corpus_dir` — corpus root directory (default `BeamFuzz.Corpus.default_dir/0`).
    * `:crashes_dir` — crash reproducer directory (default `BeamFuzz.Corpus.default_crashes_dir/0`).
    * `:save_corpus` — persist newly discovered inputs into `:corpus_dir` (default `false`).
    * `:max_corpus` — max in-memory corpus entries per worker (default `512`).
    * `:status_interval_s` — live progress interval in seconds (default `5`).
    * `:sync_interval_s` — cross-worker corpus sync interval in seconds (default `2`).
    * `:keep_going` — continue fuzzing after crashes (default `false`).
    * `:check_atoms` — enforce `:no_atom_leak` invariant (default `true`).
    * `:heterogeneous` — assign AFL++-style diverse roles across workers when
      `jobs >= 2` (`:main`, `:cmplog`, `:mopt`, `:deep_havoc`, `:havoc`; default `true`).
    * `:require` — extra target file paths passed through to workers (default `[]`).
    * `:app_start` — start the current Mix project OTP application inside each worker (default `false`).
    * `:io` — print coordinator banner, worker logs, and aggregate summary (default `true`).

  Returns `{:ok, aggregate}` or `{:crashes, aggregate}`.
  """
  @spec run([module()], keyword()) :: {:ok, map()} | {:crashes, map()}
  def run(targets, opts \\ []) when is_list(targets) and targets != [] do
    jobs = Keyword.get(opts, :jobs, 2)
    time_s = Keyword.get(opts, :time_s, 5)
    max_runs = Keyword.get(opts, :max_runs, 0)

    base_seed =
      Keyword.get_lazy(opts, :seed, fn ->
        :erlang.phash2({System.os_time(), self(), make_ref()})
      end)

    corpus_dir = Keyword.get_lazy(opts, :corpus_dir, &Corpus.default_dir/0)
    crashes_dir = Keyword.get_lazy(opts, :crashes_dir, &Corpus.default_crashes_dir/0)
    hangs_dir = Keyword.get_lazy(opts, :hangs_dir, &Corpus.default_hangs_dir/0)
    timeout_ms = Keyword.get(opts, :timeout_ms)
    save_corpus? = Keyword.get(opts, :save_corpus, false)
    max_corpus = Keyword.get(opts, :max_corpus, 512)
    status_s = Keyword.get(opts, :status_interval_s, 5)
    sync_s = Keyword.get(opts, :sync_interval_s, 2)
    keep_going? = Keyword.get(opts, :keep_going, false)
    check_atoms? = Keyword.get(opts, :check_atoms, true)
    auto_dictionary? = Keyword.get(opts, :auto_dictionary, true)
    cmplog? = Keyword.get(opts, :cmplog, false)
    value_profile? = Keyword.get(opts, :value_profile, false)
    edge_coverage? = Keyword.get(opts, :edge_coverage, false)
    adaptive_ops? = Keyword.get(opts, :adaptive_ops, false)
    heterogeneous? = Keyword.get(opts, :heterogeneous, true)
    len_control = Keyword.get(opts, :len_control, 0)
    require_paths = Keyword.get(opts, :require, [])
    app_start? = Keyword.get(opts, :app_start, false)
    io? = Keyword.get(opts, :io, true)

    elixir_exe =
      System.find_executable("elixir") ||
        raise RuntimeError, "Could not locate `elixir` executable in PATH for multi-core fuzzing."

    {sync_dir, cleanup_sync_dir?} = prepare_sync_dir(targets, corpus_dir, save_corpus?)

    target_names = Enum.map(targets, &Target.name/1)
    worker_max_runs = if max_runs > 0, do: max(div(max_runs + jobs - 1, jobs), 1), else: 0
    pa_args = worker_code_path_args()
    app = current_mix_app()

    base_role_opts = [
      cmplog: cmplog?,
      adaptive_ops: adaptive_ops?,
      heterogeneous: heterogeneous?
    ]

    role_map =
      for worker_id <- 1..jobs, into: %{} do
        {role, _overrides} = worker_profile(worker_id, jobs, base_role_opts)
        {worker_id, role}
      end

    if io? do
      mode_str =
        cond do
          time_s == 0 and max_runs == 0 -> "continuous (Ctrl+C to stop)"
          max_runs > 0 and time_s == 0 -> "max_runs=#{max_runs}/target"
          max_runs > 0 -> "time=#{time_s}s, max_runs=#{max_runs}/target"
          true -> "time=#{time_s}s/target"
        end

      roles_str =
        if heterogeneous? and jobs >= 2 do
          roles_list = Enum.map_join(1..jobs, ",", &Map.fetch!(role_map, &1))
          ", roles=#{roles_list}"
        else
          ""
        end

      IO.puts(
        "BeamFuzz Pool (OTP #{System.otp_release()} :line_counters, " <>
          "jobs=#{jobs}#{roles_str}, seed=#{base_seed}, #{mode_str}, targets=#{Enum.join(target_names, ",")})"
      )
    end

    started_ms = System.monotonic_time(:millisecond)

    try do
      workers =
        for worker_id <- 1..jobs, into: %{} do
          worker_seed = base_seed + (worker_id - 1) * 1_000_003
          {role, role_overrides} = worker_profile(worker_id, jobs, base_role_opts)

          engine_opts =
            [
              worker_id: worker_id,
              seed: worker_seed,
              time_ms: max(time_s, 0) * 1_000,
              max_runs: worker_max_runs,
              corpus_dir: sync_dir,
              crashes_dir: crashes_dir,
              hangs_dir: hangs_dir,
              timeout_ms: timeout_ms,
              save_corpus: true,
              sync_corpus: true,
              sync_interval_ms: max(sync_s, 1) * 1_000,
              max_corpus: max_corpus,
              status_interval_ms: max(status_s, 0) * 1_000,
              keep_going: keep_going?,
              check_atoms: check_atoms?,
              auto_dictionary: auto_dictionary?,
              cmplog: cmplog?,
              value_profile: value_profile?,
              edge_coverage: edge_coverage?,
              adaptive_ops: adaptive_ops?,
              len_control: len_control,
              io: true
            ]
            |> Keyword.merge(role_overrides)

          worker_cfg = %{
            app: app,
            app_start?: app_start?,
            targets: targets,
            require_paths: require_paths,
            engine_opts: engine_opts
          }

          cfg_b64 = worker_cfg |> :erlang.term_to_binary() |> Base.encode64()

          args =
            pa_args ++
              [
                "-e",
                "BeamFuzz.Pool.worker_main(System.argv())",
                "--",
                cfg_b64
              ]

          port =
            Port.open({:spawn_executable, elixir_exe}, [
              :binary,
              :exit_status,
              :stderr_to_stdout,
              {:line, 8192},
              {:args, args}
            ])

          os_pid =
            case Port.info(port, :os_pid) do
              {:os_pid, pid} -> pid
              _ -> nil
            end

          {port,
           %{
             worker_id: worker_id,
             role: role,
             os_pid: os_pid,
             summaries: [],
             exit_status: nil,
             line_buf: ""
           }}
        end

      finished = collect_loop(workers, %{}, keep_going?, io?)
      wall_ms = max(System.monotonic_time(:millisecond) - started_ms, 1)
      aggregate = aggregate_results(targets, finished, jobs, wall_ms, role_map)

      if io? do
        if aggregate.crashes == [] and aggregate.worker_errors == [] do
          IO.puts(
            "\nOK (#{jobs} workers): #{aggregate.total_execs} total executions " <>
              "(#{aggregate.combined_execs_per_sec}/s) across #{length(targets)} target(s), 0 failures."
          )
        else
          IO.puts(
            :stderr,
            "\nFAILED (#{jobs} workers): #{length(aggregate.crashes)} unique crash(es) discovered " <>
              "(#{aggregate.crash_hits} total hit(s); saved under #{crashes_dir})."
          )
        end
      end

      if aggregate.crashes == [] and aggregate.worker_errors == [] do
        {:ok, aggregate}
      else
        {:crashes, aggregate}
      end
    after
      if cleanup_sync_dir? do
        File.rm_rf(sync_dir)
      end
    end
  end

  @doc """
  Returns `{role, engine_opt_overrides}` for `worker_id` in a `jobs`-worker pool.

  When `heterogeneous: true` (default) and `jobs >= 2`, assigns AFL++-style
  complementary roles so one core runs CmpLog, one runs MOpt-lite adaptive
  operator weights, one runs deeper havoc, and remaining cores run full-speed
  havoc:

    * worker 1 — `:main` (fast default havoc)
    * worker 2 — `:cmplog` (`cmplog: true`)
    * worker 3 — `:mopt` (`adaptive_ops: true, adapt_every: 25_000`)
    * worker 4 — `:deep_havoc` (`mutate_depth: 8, trim_corpus: false`)
    * workers 5+ — `:havoc` (fast havoc with alternating `mutate_depth`)
  """
  @spec worker_profile(pos_integer(), pos_integer(), keyword()) :: {atom(), keyword()}
  def worker_profile(worker_id, jobs, opts \\ [])
      when is_integer(worker_id) and worker_id >= 1 and is_integer(jobs) and jobs >= 1 do
    heterogeneous? = Keyword.get(opts, :heterogeneous, true)

    cond do
      not heterogeneous? or jobs < 2 ->
        {:uniform, []}

      worker_id == 1 ->
        {:main, []}

      worker_id == 2 ->
        {:cmplog, [cmplog: true]}

      worker_id == 3 ->
        {:mopt, [adaptive_ops: true, adapt_every: 25_000]}

      worker_id == 4 ->
        {:deep_havoc, [mutate_depth: 8, trim_corpus: false]}

      rem(worker_id, 2) == 1 ->
        {:havoc, [mutate_depth: 5]}

      true ->
        {:havoc, [mutate_depth: 3]}
    end
  end

  defp worker_code_path_args do
    otp_root = List.to_string(:code.root_dir())

    :code.get_path()
    |> Enum.map(&List.to_string/1)
    |> Enum.reject(fn path ->
      path == "." or String.starts_with?(path, otp_root) or not File.dir?(path)
    end)
    |> Enum.uniq()
    |> Enum.flat_map(fn path -> ["-pa", path] end)
  end

  defp current_mix_app do
    if Code.ensure_loaded?(Mix.Project) and Mix.Project.get() != nil do
      Mix.Project.config()[:app]
    else
      nil
    end
  end

  defp collect_loop(active, finished, _keep_going?, _io?) when map_size(active) == 0 do
    finished
  end

  defp collect_loop(active, finished, keep_going?, io?) do
    receive do
      {port, {:data, {:eol, chunk}}} when is_map_key(active, port) ->
        worker = Map.fetch!(active, port)
        line = worker.line_buf <> chunk
        worker = handle_line(%{worker | line_buf: ""}, line, io?)
        collect_loop(Map.put(active, port, worker), finished, keep_going?, io?)

      {port, {:data, {:noeol, chunk}}} when is_map_key(active, port) ->
        worker = Map.fetch!(active, port)
        worker = %{worker | line_buf: worker.line_buf <> chunk}
        collect_loop(Map.put(active, port, worker), finished, keep_going?, io?)

      {port, {:exit_status, status}} when is_map_key(active, port) ->
        {worker, rest_active} = Map.pop!(active, port)
        worker = %{worker | exit_status: status}
        finished = Map.put(finished, worker.worker_id, worker)

        has_crash? =
          status != 0 or Enum.any?(worker.summaries, fn s -> s.crashes != [] end)

        if has_crash? and not keep_going? and map_size(rest_active) > 0 do
          terminate_workers(rest_active)

          Enum.reduce(rest_active, finished, fn {_p, w}, acc ->
            Map.put(acc, w.worker_id, %{w | exit_status: :aborted})
          end)
        else
          collect_loop(rest_active, finished, keep_going?, io?)
        end
    end
  end

  defp handle_line(worker, line, io?) do
    case line do
      @summary_prefix <> b64 ->
        case Base.decode64(b64) do
          {:ok, bin} ->
            try do
              summaries = :erlang.binary_to_term(bin, [:safe])
              %{worker | summaries: summaries}
            rescue
              _ -> worker
            end

          :error ->
            worker
        end

      other ->
        if io? and other != "" do
          IO.puts(other)
        end

        worker
    end
  end

  defp terminate_workers(active) do
    Enum.each(active, fn {port, worker} ->
      if is_integer(worker.os_pid) do
        _ =
          System.cmd("kill", ["-TERM", Integer.to_string(worker.os_pid)], stderr_to_stdout: true)
      end

      try do
        Port.close(port)
      catch
        _, _ -> :ok
      end
    end)
  end

  defp prepare_sync_dir(_targets, corpus_dir, true) do
    File.mkdir_p!(corpus_dir)
    {corpus_dir, false}
  end

  defp prepare_sync_dir(targets, corpus_dir, false) do
    tmp =
      Path.join(
        System.tmp_dir!(),
        "beam_fuzz_pool_#{System.pid()}_#{System.unique_integer([:positive])}"
      )

    File.mkdir_p!(tmp)

    for target <- targets do
      for bin <- Corpus.load(corpus_dir, target) do
        Corpus.save_one(tmp, target, bin)
      end
    end

    {tmp, true}
  end

  defp aggregate_results(targets, finished_map, jobs, wall_ms, role_map) do
    workers = Map.values(finished_map)
    all_summaries = Enum.flat_map(workers, & &1.summaries)

    by_target =
      Enum.map(targets, fn target ->
        tname = Target.name(target)
        t_summaries = Enum.filter(all_summaries, &(&1.target_name == tname))
        execs = Enum.sum(Enum.map(t_summaries, & &1.execs))
        max_hit = t_summaries |> Enum.map(& &1.lines_hit) |> Enum.max(fn -> 0 end)
        total_lines = t_summaries |> Enum.map(& &1.total_lines) |> Enum.max(fn -> 0 end)
        max_ft = t_summaries |> Enum.map(&Map.get(&1, :features, 0)) |> Enum.max(fn -> 0 end)
        saved = Enum.sum(Enum.map(t_summaries, & &1.saved_count))
        synced = Enum.sum(Enum.map(t_summaries, & &1.synced_count))

        crashes = merge_crashes_by_signature(Enum.flat_map(t_summaries, & &1.crashes))
        crash_hits = Enum.sum(Enum.map(t_summaries, &Map.get(&1, :crash_hits, 0)))

        %{
          target: target,
          target_name: tname,
          execs: execs,
          execs_per_sec: round(execs * 1_000 / wall_ms),
          lines_hit: max_hit,
          total_lines: total_lines,
          features: max_ft,
          coverage_pct:
            if(total_lines > 0, do: Float.round(max_hit * 100.0 / total_lines, 1), else: 0.0),
          saved_count: saved,
          synced_count: synced,
          crash_hits: crash_hits,
          crashes: crashes
        }
      end)

    total_execs = Enum.sum(Enum.map(by_target, & &1.execs))

    crashes = Enum.flat_map(by_target, & &1.crashes)
    crash_hits = Enum.sum(Enum.map(by_target, & &1.crash_hits))

    worker_errors =
      workers
      |> Enum.filter(fn w ->
        is_integer(w.exit_status) and w.exit_status != 0 and
          Enum.all?(w.summaries, &(&1.crashes == []))
      end)
      |> Enum.map(fn w -> %{worker_id: w.worker_id, exit_status: w.exit_status} end)

    %{
      jobs: jobs,
      worker_roles: role_map,
      wall_ms: wall_ms,
      total_execs: total_execs,
      combined_execs_per_sec: round(total_execs * 1_000 / wall_ms),
      targets: by_target,
      crashes: crashes,
      crash_hits: crash_hits,
      worker_errors: worker_errors
    }
  end

  # Workers deduplicate independently, so the same bug found by several workers
  # shows up once per worker. Merge by crash signature (falling back to the
  # reproducer path for summaries without one), keeping the smallest
  # reproducer and summing hit counts.
  defp merge_crashes_by_signature(crashes) do
    crashes
    |> Enum.group_by(fn c ->
      {c.target_name, Map.get(c, :signature) || {:path, c.path}}
    end)
    |> Enum.map(fn {_key, group} ->
      best = Enum.min_by(group, &{&1.minimized_size, &1.path})
      Map.put(best, :hits, group |> Enum.map(&Map.get(&1, :hits, 1)) |> Enum.sum())
    end)
    |> Enum.sort_by(&{&1.target_name, &1.path})
  end
end
