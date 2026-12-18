defmodule BeamFuzz.Engine do
  @moduledoc """
  Coverage-guided fuzzing loop backed by OTP 27/28 native `:line_counters`.

  Supports:
    * Timed campaigns (`time_ms: 30_000`)
    * Run-capped campaigns (`max_runs: 10_000`)
    * Continuous campaigns (`time_ms: 0, max_runs: 0`) — runs until a crash is
      found (unless `keep_going: true`) or interrupted with `Ctrl+C`, with
      round-robin time slicing when multiple targets are selected.
    * Immediate on-disk corpus persistence (`save_corpus: true`) so `Ctrl+C`
      never loses discovered coverage-increasing inputs.
    * Periodic shared-corpus sync (`sync_corpus: true`) so multi-core OS
      worker processes share newly discovered coverage-increasing inputs.
  """

  alias BeamFuzz.{
    CmpLog,
    Corpus,
    CrashSig,
    Coverage,
    Dictionary,
    EdgeCoverage,
    Minimizer,
    Mutator,
    Oracle,
    Scheduler,
    Target
  }

  @default_time_ms 5_000
  @default_max_corpus 512
  @default_max_saved_bytes 16_384
  @default_status_interval_ms 5_000
  @default_slice_ms 5_000
  @default_sync_interval_ms 2_000
  @default_mutate_depth 5
  @default_max_persistent_dict 64
  @default_trim_max_steps 256
  @default_cmplog_every 64
  @default_cmplog_max_entries 256
  @default_cmplog_max_candidates 128
  @default_cmplog_max_torc 64
  @default_cmplog_colorize_steps 32
  @default_adapt_every 50_000

  @doc """
  Runs a fuzzing campaign across `targets` (a list of `BeamFuzz.Target` modules).

  ## Options

    * `:time_ms` — milliseconds per target (`0` = continuous until crash/Ctrl+C;
      default `5_000`).
    * `:max_runs` — maximum executions per target (`0` = unlimited; default `0`).
    * `:seed` — integer PRNG seed (default random).
    * `:corpus_dir` — directory for loading/saving corpus files (default `BeamFuzz.Corpus.default_dir/0`).
    * `:crashes_dir` — directory for minimized crash reproducers (default `BeamFuzz.Corpus.default_crashes_dir/0`).
    * `:hangs_dir` — directory for timeout/hang reproducers (default `BeamFuzz.Corpus.default_hangs_dir/0`).
    * `:timeout_ms` — optional per-execution hard timeout in ms (catches infinite loops & blocking receives; default `nil`).
    * `:save_corpus` — immediately persist coverage-increasing inputs to disk (default `false`).
    * `:sync_corpus` — periodically import unseen `.bin` files from `:corpus_dir` (default `false`).
    * `:sync_interval_ms` — disk corpus sync interval in ms (default `2_000`).
    * `:max_corpus` — max in-memory corpus entries per target (default `512`).
    * `:max_saved_bytes` — max byte size of persisted corpus entries (default `16_384`).
    * `:status_interval_ms` — periodic progress log interval in ms (`0` = silent; default `5_000`).
    * `:slice_ms` — round-robin slice duration in continuous multi-target mode (default `5_000`).
    * `:keep_going` — continue fuzzing after finding a crash, deduplicating by signature (default `false`).
    * `:check_atoms` — enforce `:no_atom_leak` invariant (default `true`).
    * `:exec_each_step` — evaluate each intermediate step of a mutation chain
      (libFuzzer `MutateDepth` style; default `true`).
    * `:mutate_depth` — max steps per mutation chain when `:exec_each_step` is
      enabled (default `5`).
    * `:trim_corpus` — delta-trim newly discovered corpus entries on first pick
      while preserving their unique features (default `true`).
    * `:trim_max_steps` — maximum executions per corpus trim pass (default `256`).
    * `:reduce_inputs` — replace existing fuzz-discovered corpus entries when a
      strictly smaller input hits the exact same feature set (default `true`).
    * `:cmplog` — enable comparison-feedback instrumentation (RedQueen-lite +
      TORC pool; default `false`).
    * `:value_profile` — record comparison closeness (matching bits / common
      prefix length) as synthetic coverage features (libFuzzer
      `-use_value_profile`; default `false`).
    * `:edge_coverage` — enable AFL++-style `prev XOR cur` branch-transition
      edge coverage alongside OTP `:line_counters` (default `false`).
    * `:cmplog_every` — run the CmpLog stage on an entry's first pick and every
      `N`th pick thereafter (default `64`).
    * `:cmplog_max_entries` — max comparison pairs logged per stage execution
      (default `256`).
    * `:cmplog_max_candidates` — max input-to-state replacement candidates
      evaluated per stage (default `128`).
    * `:cmplog_colorize` — run RedQueen binary-split colorization before CmpLog
      tracing so unconstrained repeated bytes get unique values (default `true`).
    * `:cmplog_colorize_steps` — maximum executions per colorization pass (default `32`).
    * `:adaptive_ops` — enable MOpt-lite adaptive operator weight updates from
      `op_stats` (default `false`).
    * `:adapt_every` — executions between adaptive operator weight updates when
      `:adaptive_ops` is enabled (default `50_000`).
    * `:len_control` — libFuzzer-style incremental length control factor (`0` =
      disabled, default `0`). When `> 0`, starts with a small effective byte cap
      (at least 64B or largest seed) and grows logarithmically as coverage plateaus.
    * `:worker_id` — optional worker identifier (used by `BeamFuzz.Pool` to prefix logs).
    * `:io` — print banner, status lines, and summary (default `true`).

  Returns `{:ok, results}` when 0 crashes are found, or `{:crashes, results}` when
  at least one crash is discovered.
  """
  @spec run([module()], keyword()) :: {:ok, [map()]} | {:crashes, [map()]}
  def run(targets, opts \\ []) when is_list(targets) and targets != [] do
    seed =
      Keyword.get_lazy(opts, :seed, fn ->
        :erlang.phash2({System.os_time(), self(), make_ref()})
      end)

    cfg = %{
      time_ms: Keyword.get(opts, :time_ms, @default_time_ms),
      max_runs: Keyword.get(opts, :max_runs, 0),
      seed: seed,
      corpus_dir: Keyword.get_lazy(opts, :corpus_dir, &Corpus.default_dir/0),
      crashes_dir: Keyword.get_lazy(opts, :crashes_dir, &Corpus.default_crashes_dir/0),
      hangs_dir: Keyword.get_lazy(opts, :hangs_dir, &Corpus.default_hangs_dir/0),
      timeout_ms: Keyword.get(opts, :timeout_ms),
      save_corpus?: Keyword.get(opts, :save_corpus, false),
      sync_corpus?: Keyword.get(opts, :sync_corpus, false),
      sync_interval_ms: Keyword.get(opts, :sync_interval_ms, @default_sync_interval_ms),
      max_corpus: Keyword.get(opts, :max_corpus, @default_max_corpus),
      max_saved_bytes: Keyword.get(opts, :max_saved_bytes, @default_max_saved_bytes),
      status_interval_ms: Keyword.get(opts, :status_interval_ms, @default_status_interval_ms),
      slice_ms: Keyword.get(opts, :slice_ms, @default_slice_ms),
      keep_going?: Keyword.get(opts, :keep_going, false),
      check_atoms?: Keyword.get(opts, :check_atoms, true),
      auto_dictionary?: Keyword.get(opts, :auto_dictionary, true),
      exec_each_step?: Keyword.get(opts, :exec_each_step, true),
      mutate_depth: Keyword.get(opts, :mutate_depth, @default_mutate_depth),
      max_persistent_dict: Keyword.get(opts, :max_persistent_dict, @default_max_persistent_dict),
      trim_corpus?: Keyword.get(opts, :trim_corpus, true),
      trim_max_steps: Keyword.get(opts, :trim_max_steps, @default_trim_max_steps),
      reduce_inputs?: Keyword.get(opts, :reduce_inputs, true),
      cmplog?: Keyword.get(opts, :cmplog, false),
      value_profile?: Keyword.get(opts, :value_profile, false),
      edge_coverage?: Keyword.get(opts, :edge_coverage, false),
      cmplog_every: Keyword.get(opts, :cmplog_every, @default_cmplog_every),
      cmplog_max_entries: Keyword.get(opts, :cmplog_max_entries, @default_cmplog_max_entries),
      cmplog_max_candidates:
        Keyword.get(opts, :cmplog_max_candidates, @default_cmplog_max_candidates),
      cmplog_max_torc: Keyword.get(opts, :cmplog_max_torc, @default_cmplog_max_torc),
      cmplog_colorize?: Keyword.get(opts, :cmplog_colorize, true),
      cmplog_colorize_steps:
        Keyword.get(opts, :cmplog_colorize_steps, @default_cmplog_colorize_steps),
      adaptive_ops?: Keyword.get(opts, :adaptive_ops, false),
      adapt_every: Keyword.get(opts, :adapt_every, @default_adapt_every),
      len_control: Keyword.get(opts, :len_control, 0),
      worker_id: Keyword.get(opts, :worker_id),
      io?: Keyword.get(opts, :io, true)
    }

    all_mods = targets |> Enum.flat_map(&Target.modules/1) |> Enum.uniq()
    if cfg.cmplog? or cfg.value_profile?, do: CmpLog.ensure_started()
    if cfg.edge_coverage?, do: EdgeCoverage.ensure_started()

    Coverage.instrument!(all_mods,
      cmplog: cfg.cmplog?,
      value_profile: cfg.value_profile?,
      edge_coverage: cfg.edge_coverage?
    )

    Enum.each(targets, &Target.warmup/1)

    continuous? = cfg.time_ms == 0 and cfg.max_runs == 0

    if cfg.io? and cfg.worker_id == nil do
      mode_str =
        cond do
          continuous? ->
            "continuous (Ctrl+C to stop)"

          cfg.max_runs > 0 and cfg.time_ms == 0 ->
            "max_runs=#{cfg.max_runs}/target"

          cfg.max_runs > 0 ->
            "time=#{format_duration(cfg.time_ms)}, max_runs=#{cfg.max_runs}/target"

          true ->
            "time=#{format_duration(cfg.time_ms)}/target"
        end

      target_names = Enum.map_join(targets, ",", &Target.name/1)

      IO.puts(
        "BeamFuzz (OTP #{System.otp_release()} :line_counters, " <>
          "seed=#{seed}, #{mode_str}, targets=#{target_names})"
      )
    end

    rng = Mutator.seed_rng(seed)

    states = Enum.map(targets, &init_target_state(&1, cfg))

    if cfg.value_profile?, do: CmpLog.enable_value_profile()
    if cfg.edge_coverage?, do: EdgeCoverage.enable()

    {final_states, _rng} =
      try do
        if continuous? and length(states) > 1 do
          run_round_robin(states, rng, cfg)
        else
          Enum.map_reduce(states, rng, fn st, r ->
            run_target_budget(st, r, cfg)
          end)
        end
      after
        if cfg.value_profile?, do: CmpLog.disable_value_profile()
        if cfg.edge_coverage?, do: EdgeCoverage.disable()
      end

    summaries = Enum.map(final_states, &summarize/1)
    total_crashes = Enum.sum(Enum.map(summaries, &length(&1.crashes)))

    if cfg.io? and cfg.worker_id == nil do
      total_execs = Enum.sum(Enum.map(summaries, & &1.execs))

      if total_crashes == 0 do
        IO.puts(
          "\nOK: #{total_execs} total executions across #{length(targets)} target(s), 0 failures."
        )
      else
        total_hits = Enum.sum(Enum.map(summaries, & &1.crash_hits))

        IO.puts(
          :stderr,
          "\nFAILED: #{total_crashes} unique crash(es) discovered " <>
            "(#{total_hits} total hit(s); saved under #{cfg.crashes_dir})."
        )
      end
    end

    if total_crashes == 0, do: {:ok, summaries}, else: {:crashes, summaries}
  end

  defp init_target_state(target, cfg) do
    mods = Target.modules(target)
    target_name = Target.name(target)
    seeds = Target.seeds(target)
    disk_entries = Corpus.load_with_paths(cfg.corpus_dir, target_name)
    disk_corpus = Enum.map(disk_entries, &elem(&1, 1))
    synced_files = MapSet.new(disk_entries, fn {path, _} -> Path.basename(path) end)
    initial_inputs = if seeds == [] and disk_corpus == [], do: [<<>>], else: seeds ++ disk_corpus
    total_lines = Coverage.total_lines(mods)
    now = System.monotonic_time(:millisecond)

    manual_dict = Target.dictionary(target) |> Enum.uniq()

    auto_dict =
      if cfg.auto_dictionary? and Target.auto_dictionary?(target) do
        Dictionary.extract(mods) |> Enum.uniq()
      else
        []
      end

    state = %{
      target: target,
      target_name: target_name,
      mods: mods,
      manual_dict_tuple: List.to_tuple(manual_dict),
      auto_dict_tuple: List.to_tuple(auto_dict),
      persistent_dict_queue: :queue.new(),
      persistent_dict_set: MapSet.new(),
      persistent_dict_tuple: {},
      torc_dict_tuple: {},
      cmplog_seen_ids: MapSet.new(),
      cmplog_execs: 0,
      cmplog_finds: 0,
      vp_state: CmpLog.new_vp_state(),
      vp_features: 0,
      auto_dict_count: length(auto_dict),
      op_stats: %{},
      op_weights_table: nil,
      last_adapt_exec: 0,
      max_input_bytes: Target.max_input_bytes(target),
      effective_max_bytes:
        initial_effective_max_bytes(
          initial_inputs,
          Target.max_input_bytes(target),
          cfg.len_control
        ),
      last_len_growth_exec: 0,
      repair: Target.repair_fun(target),
      repair_rate: Target.repair_rate(target),
      custom_mutate: Target.custom_mutate_fun(target),
      custom_mutate_rate: Target.custom_mutate_rate(target),
      crossover: Target.crossover_fun(target),
      scheduler: Scheduler.new(cfg.max_corpus),
      synced_files: synced_files,
      lines_hit: MapSet.new(),
      cov_buckets: %{},
      edge_buckets: %{},
      edge_features: 0,
      features: 0,
      total_lines: total_lines,
      execs: 0,
      saved_count: 0,
      synced_count: 0,
      crashes: [],
      crash_sigs: MapSet.new(),
      crash_hits: %{},
      active_ms: 0,
      slice_started_ms: nil,
      last_status_ms: now,
      last_sync_ms: now
    }

    # Warm up built-in seeds with atom checks disabled so any lazy BEAM module
    # loading across transitive dependencies finishes before strict `:no_atom_leak`
    # enforcement and before resetting coverage counters.
    Enum.each(seeds, fn s -> _ = Oracle.check(target, s, check_atoms: false) end)

    # Reset coverage AFTER seed generation & warmup so they do not pollute counters.
    Coverage.reset(mods)

    state =
      Enum.reduce(initial_inputs, state, fn input, acc ->
        if stop_for_crash?(acc, cfg) do
          acc
        else
          {acc2, _admitted?} = eval_input(acc, input, true, nil, cfg)
          acc2
        end
      end)

    # Guarantee at least one entry in scheduler even if all seeds crashed.
    if Scheduler.size(state.scheduler) == 0 do
      add_to_corpus(state, <<>>, [], nil, 1, false, false, true, cfg)
    else
      state
    end
  end

  defp run_target_budget(state, rng, cfg) do
    now = System.monotonic_time(:millisecond)

    deadline =
      if cfg.time_ms > 0 do
        now + cfg.time_ms
      else
        :infinity
      end

    state = %{state | slice_started_ms: now, last_status_ms: now, last_sync_ms: now}
    {state2, rng2} = fuzz_loop(state, rng, deadline, cfg)
    state2 = finish_slice(state2)

    if cfg.io? do
      print_status(state2, true, cfg)
    end

    {state2, rng2}
  end

  defp run_round_robin(states, rng, cfg) do
    if Enum.any?(states, &stop_for_crash?(&1, cfg)) do
      {states, rng}
    else
      {next_states, rng2} =
        Enum.map_reduce(states, rng, fn st, r ->
          if stop_for_crash?(st, cfg) do
            {st, r}
          else
            now = System.monotonic_time(:millisecond)
            slice_deadline = now + cfg.slice_ms
            st = %{st | slice_started_ms: now, last_status_ms: now, last_sync_ms: now}
            {st2, r2} = fuzz_loop(st, r, slice_deadline, cfg)
            st2 = finish_slice(st2)
            if cfg.io?, do: print_status(st2, false, cfg)
            {st2, r2}
          end
        end)

      if Enum.any?(next_states, &stop_for_crash?(&1, cfg)) do
        {next_states, rng2}
      else
        run_round_robin(next_states, rng2, cfg)
      end
    end
  end

  defp finish_slice(%{slice_started_ms: nil} = state), do: state

  defp finish_slice(%{slice_started_ms: started} = state) do
    now = System.monotonic_time(:millisecond)
    %{state | active_ms: state.active_ms + max(now - started, 0), slice_started_ms: nil}
  end

  defp elapsed_ms(%{slice_started_ms: nil, active_ms: active_ms}), do: max(active_ms, 1)

  defp elapsed_ms(%{slice_started_ms: started, active_ms: active_ms}) do
    now = System.monotonic_time(:millisecond)
    max(active_ms + max(now - started, 0), 1)
  end

  defp fuzz_loop(state, rng, deadline, cfg) do
    cond do
      stop_for_crash?(state, cfg) ->
        {state, rng}

      cfg.max_runs > 0 and state.execs >= cfg.max_runs ->
        {state, rng}

      deadline != :infinity and System.monotonic_time(:millisecond) >= deadline ->
        {state, rng}

      true ->
        {parent_id, base, rng} = Scheduler.pick_entry(state.scheduler, rng)

        {state, base} =
          if cfg.trim_corpus? and Scheduler.needs_trim?(state.scheduler, parent_id) do
            trim_entry(state, parent_id, base, cfg)
          else
            {state, base}
          end

        {state, rng} =
          if cfg.cmplog? and not stop_for_crash?(state, cfg) and
               not (cfg.max_runs > 0 and state.execs >= cfg.max_runs) and
               should_run_cmplog?(state, parent_id, cfg) do
            run_cmplog_stage(state, parent_id, base, rng, cfg)
          else
            {state, rng}
          end

        if stop_for_crash?(state, cfg) or (cfg.max_runs > 0 and state.execs >= cfg.max_runs) do
          {state, rng}
        else
          {state, rng} =
            if cfg.exec_each_step? do
              {depth, rng} = Mutator.rand_range(rng, 1, cfg.mutate_depth)
              exec_step_chain(depth, base, parent_id, [], state, rng, cfg)
            else
              {cand, op, rng} = mutate_stacked(base, state, rng)
              {state, admitted?} = eval_input(state, cand, false, parent_id, cfg)
              state = if op != nil, do: record_op_stat(state, op, admitted?), else: state
              state = maybe_periodic_tasks(state, cfg)
              {state, rng}
            end

          fuzz_loop(state, rng, deadline, cfg)
        end
    end
  end

  defp exec_step_chain(0, _cur, _parent_id, _used_tokens, state, rng, _cfg), do: {state, rng}

  defp exec_step_chain(steps_left, cur, parent_id, used_tokens, state, rng, cfg) do
    cond do
      stop_for_crash?(state, cfg) ->
        {state, rng}

      cfg.max_runs > 0 and state.execs >= cfg.max_runs ->
        {state, rng}

      true ->
        {cand, op, used_tok, rng} = mutate_step(cur, state, rng)

        used_tokens =
          if is_binary(used_tok) and byte_size(used_tok) > 0,
            do: [used_tok | used_tokens],
            else: used_tokens

        {eval_cand, rng} =
          Mutator.maybe_repair(
            cand,
            state.repair,
            state.repair_rate,
            state.effective_max_bytes,
            rng
          )

        {state, admitted?} = eval_input(state, eval_cand, false, parent_id, cfg)
        state = record_op_stat(state, op, admitted?)

        state =
          if admitted? and used_tokens != [] do
            promote_persistent_tokens(state, Enum.reverse(used_tokens), cfg.max_persistent_dict)
          else
            state
          end

        state = maybe_periodic_tasks(state, cfg)
        exec_step_chain(steps_left - 1, cand, parent_id, used_tokens, state, rng, cfg)
    end
  end

  defp mutate_step(cur, state, rng) do
    if state.custom_mutate != nil and state.custom_mutate_rate > 0.0 do
      {roll, rng} = :rand.uniform_s(rng)

      if roll <= state.custom_mutate_rate do
        apply_custom_mutation(cur, state, rng)
      else
        byte_mutate_one(cur, state, rng)
      end
    else
      byte_mutate_one(cur, state, rng)
    end
  end

  defp mutate_stacked(base, state, rng) do
    if state.custom_mutate != nil and state.custom_mutate_rate > 0.0 do
      {roll, rng} = :rand.uniform_s(rng)

      if roll <= state.custom_mutate_rate do
        {cand, op, _tok, rng} = apply_custom_mutation(base, state, rng)

        {cand, rng} =
          Mutator.maybe_repair(
            cand,
            state.repair,
            state.repair_rate,
            state.effective_max_bytes,
            rng
          )

        {cand, op, rng}
      else
        {cand, rng} =
          Mutator.mutate(base, rng,
            corpus: state.scheduler.corpus_tuple,
            dictionary: state.manual_dict_tuple,
            auto_dictionary: state.auto_dict_tuple,
            persistent_dictionary: state.persistent_dict_tuple,
            torc_dictionary: state.torc_dict_tuple,
            op_weights: state.op_weights_table,
            max_bytes: state.effective_max_bytes,
            repair: state.repair,
            repair_rate: state.repair_rate
          )

        {cand, nil, rng}
      end
    else
      {cand, rng} =
        Mutator.mutate(base, rng,
          corpus: state.scheduler.corpus_tuple,
          dictionary: state.manual_dict_tuple,
          auto_dictionary: state.auto_dict_tuple,
          persistent_dictionary: state.persistent_dict_tuple,
          torc_dictionary: state.torc_dict_tuple,
          op_weights: state.op_weights_table,
          max_bytes: state.effective_max_bytes,
          repair: state.repair,
          repair_rate: state.repair_rate
        )

      {cand, nil, rng}
    end
  end

  defp apply_custom_mutation(cur, state, rng) do
    corpus = state.scheduler.corpus_tuple

    {do_xover?, rng} =
      if state.crossover != nil and tuple_size(corpus) >= 2 do
        {xroll, r2} = Mutator.rand_range(rng, 1, 5)
        {xroll == 1, r2}
      else
        {false, rng}
      end

    if do_xover? do
      {idx, rng} = Mutator.rand_range(rng, 0, tuple_size(corpus) - 1)
      other = elem(corpus, idx)
      {seed, rng} = :rand.uniform_s(0xFFFFFFFF, rng)
      cand = clamp_input(state.crossover.(cur, other, seed), state.effective_max_bytes)
      {cand, :custom_crossover, nil, rng}
    else
      {seed, rng} = :rand.uniform_s(0xFFFFFFFF, rng)

      cand =
        clamp_input(
          state.custom_mutate.(cur, seed, state.effective_max_bytes),
          state.effective_max_bytes
        )

      {cand, :custom_mutate, nil, rng}
    end
  end

  defp byte_mutate_one(cur, state, rng) do
    Mutator.mutate_one(cur, rng,
      corpus: state.scheduler.corpus_tuple,
      dictionary: state.manual_dict_tuple,
      auto_dictionary: state.auto_dict_tuple,
      persistent_dictionary: state.persistent_dict_tuple,
      torc_dictionary: state.torc_dict_tuple,
      op_weights: state.op_weights_table,
      max_bytes: state.effective_max_bytes
    )
  end

  defp clamp_input(bin, max_bytes) when is_binary(bin) do
    if byte_size(bin) > max_bytes, do: binary_part(bin, 0, max_bytes), else: bin
  end

  defp eval_input(state, input, seed?, parent_id, cfg) do
    Coverage.reset(state.mods)
    if cfg.value_profile?, do: CmpLog.reset_value_profile()
    if cfg.edge_coverage?, do: EdgeCoverage.reset()
    reds_before = elem(Process.info(self(), :reductions), 1)

    oracle_result =
      Oracle.check(state.target, input,
        check_atoms: cfg.check_atoms?,
        timeout_ms: cfg.timeout_ms
      )

    reds_after = elem(Process.info(self(), :reductions), 1)

    case oracle_result do
      :ok ->
        {new_line?, new_ft?, lines_hit, cov_buckets, features, feat_hash} =
          if cfg.reduce_inputs? do
            Coverage.update_features_with_hash(
              state.mods,
              state.lines_hit,
              state.cov_buckets,
              state.features
            )
          else
            {nl, nf, lh, cb, ft} =
              Coverage.update_features(
                state.mods,
                state.lines_hit,
                state.cov_buckets,
                state.features
              )

            {nl, nf, lh, cb, ft, nil}
          end

        {new_vp?, vp_state, vp_added, vp_hits} =
          if cfg.value_profile? do
            CmpLog.drain_value_profile(state.vp_state)
          else
            {false, state.vp_state, 0, []}
          end

        {new_edge?, new_edge_ft?, edge_buckets, edge_added, edge_hits} =
          if cfg.edge_coverage? do
            EdgeCoverage.drain(state.edge_buckets)
          else
            {false, false, state.edge_buckets, 0, []}
          end

        features = features + vp_added + edge_added
        vp_features = state.vp_features + vp_added
        edge_features = state.edge_features + edge_added
        new_line? = new_line? or new_edge?
        new_ft? = new_ft? or new_vp? or new_edge_ft?

        if new_line? or new_ft? or seed? do
          reds_used = reduction_cost_bucket(max(reds_after - reds_before, 1))

          scheduler =
            if parent_id != nil,
              do: Scheduler.record(state.scheduler, parent_id, :new_coverage),
              else: state.scheduler

          state = %{
            state
            | execs: state.execs + 1,
              lines_hit: lines_hit,
              cov_buckets: cov_buckets,
              edge_buckets: edge_buckets,
              edge_features: edge_features,
              features: features,
              vp_state: vp_state,
              vp_features: vp_features,
              scheduler: scheduler
          }

          hit_features = Coverage.hit_features(state.mods) ++ vp_hits ++ edge_hits

          state =
            add_to_corpus(
              state,
              input,
              hit_features,
              feat_hash,
              reds_used,
              new_line?,
              new_ft?,
              seed?,
              cfg
            )

          {state, (new_line? or new_ft?) and not seed?}
        else
          scheduler =
            if parent_id != nil,
              do: Scheduler.record(state.scheduler, parent_id, :nothing),
              else: state.scheduler

          state = %{state | execs: state.execs + 1, scheduler: scheduler}

          state =
            if cfg.reduce_inputs? and feat_hash != nil do
              maybe_reduce_existing(state, input, feat_hash, reds_after - reds_before, cfg)
            else
              state
            end

          {state, false}
        end

      {:fail, reason} ->
        state = record_parent(state, parent_id, :nothing)
        {record_crash(state, input, reason, cfg), false}
    end
  end

  defp record_crash(state, input, reason, cfg) do
    sig = CrashSig.of(reason)
    crash_hits = Map.update(state.crash_hits, sig, 1, &(&1 + 1))

    if MapSet.member?(state.crash_sigs, sig) do
      %{state | execs: state.execs + 1, crash_hits: crash_hits}
    else
      hang? = match?({:timeout, _}, reason)
      sig_hex = CrashSig.hex(reason)

      minimized =
        if hang? and is_integer(cfg.timeout_ms) and cfg.timeout_ms > 250 do
          input
        else
          min_opts = if hang?, do: [max_steps: 16, zero_bytes: false], else: []

          # Only accept shrink steps that reproduce the *same* signature, so
          # minimizing bug A never slips into a different bug B.
          Minimizer.minimize(
            input,
            fn cand ->
              case Oracle.check(state.target, cand,
                     check_atoms: cfg.check_atoms?,
                     timeout_ms: cfg.timeout_ms
                   ) do
                {:fail, cand_reason} -> CrashSig.of(cand_reason) == sig
                :ok -> false
              end
            end,
            min_opts
          )
        end

      path =
        if hang? do
          Corpus.save_hang(cfg.hangs_dir, state.target_name, minimized)
        else
          Corpus.save_crash(cfg.crashes_dir, state.target_name, minimized, sig_hex)
        end

      if cfg.io? do
        preview = binary_part(minimized, 0, min(byte_size(minimized), 128))
        w_prefix = worker_prefix(cfg)
        label = if hang?, do: "HANG", else: "CRASH"

        IO.puts(
          :stderr,
          "\n#{w_prefix}[#{label}] target=#{state.target_name} sig=#{sig_hex} " <>
            "reason=#{inspect(reason, limit: 10)}\n" <>
            "        input=#{byte_size(input)}B -> minimized=#{byte_size(minimized)}B\n" <>
            "        saved=#{path}\n" <>
            "        hex=#{Base.encode16(preview, case: :lower)}"
        )
      end

      crash = %{
        target: state.target,
        target_name: state.target_name,
        path: path,
        reason: reason,
        signature: sig_hex,
        sig: sig,
        input: minimized,
        original_size: byte_size(input),
        minimized_size: byte_size(minimized),
        execs_at_crash: state.execs + 1
      }

      %{
        state
        | execs: state.execs + 1,
          crashes: [crash | state.crashes],
          crash_sigs: MapSet.put(state.crash_sigs, sig),
          crash_hits: crash_hits
      }
    end
  end

  defp should_run_cmplog?(state, parent_id, cfg) do
    if not MapSet.member?(state.cmplog_seen_ids, parent_id) do
      true
    else
      picks = Map.get(state.scheduler.picks, parent_id, 0)
      cfg.cmplog_every > 0 and picks > 0 and rem(picks, cfg.cmplog_every) == 0
    end
  end

  defp run_cmplog_stage(state, parent_id, base, rng, cfg) do
    state = %{state | cmplog_seen_ids: MapSet.put(state.cmplog_seen_ids, parent_id)}

    {trace_input, rng, state} =
      maybe_colorize_for_cmplog(state, parent_id, base, rng, cfg)

    if stop_for_crash?(state, cfg) or (cfg.max_runs > 0 and state.execs >= cfg.max_runs) do
      {state, rng}
    else
      Coverage.reset(state.mods)

      {oracle_res, pairs} =
        CmpLog.with_enabled(cfg.cmplog_max_entries, fn ->
          Oracle.check(state.target, trace_input,
            check_atoms: cfg.check_atoms?,
            timeout_ms: cfg.timeout_ms
          )
        end)

      state =
        case oracle_res do
          :ok ->
            %{state | execs: state.execs + 1, cmplog_execs: state.cmplog_execs + 1}

          {:fail, reason} ->
            state = record_crash(state, trace_input, reason, cfg)
            %{state | cmplog_execs: state.cmplog_execs + 1, cmplog_finds: state.cmplog_finds + 1}
        end

      if stop_for_crash?(state, cfg) or (cfg.max_runs > 0 and state.execs >= cfg.max_runs) do
        {state, rng}
      else
        {candidates, torc_tokens} =
          CmpLog.generate_candidates(trace_input, pairs,
            max_candidates: cfg.cmplog_max_candidates,
            max_torc: cfg.cmplog_max_torc,
            max_bytes: state.max_input_bytes
          )

        state = %{state | torc_dict_tuple: List.to_tuple(torc_tokens)}

        state =
          Enum.reduce_while(candidates, state, fn cand, st ->
            cond do
              stop_for_crash?(st, cfg) ->
                {:halt, st}

              cfg.max_runs > 0 and st.execs >= cfg.max_runs ->
                {:halt, st}

              true ->
                crashes_before = length(st.crashes)
                {st2, admitted?} = eval_input(st, cand, false, parent_id, cfg)
                found? = admitted? or length(st2.crashes) > crashes_before

                st2 = %{
                  st2
                  | cmplog_execs: st2.cmplog_execs + 1,
                    cmplog_finds: if(found?, do: st2.cmplog_finds + 1, else: st2.cmplog_finds)
                }

                st2 = maybe_periodic_tasks(st2, cfg)

                if stop_for_crash?(st2, cfg) do
                  {:halt, st2}
                else
                  {:cont, st2}
                end
            end
          end)

        {state, rng}
      end
    end
  end

  defp maybe_colorize_for_cmplog(state, parent_id, base, rng, cfg) do
    len = byte_size(base)

    base_hash =
      case Map.fetch(state.scheduler.entries, parent_id) do
        {:ok, %{feature_hash: h}} when is_integer(h) -> h
        _ -> nil
      end

    if cfg.cmplog_colorize? and cfg.cmplog_colorize_steps > 0 and len >= 4 and len <= 4_096 and
         base_hash != nil do
      eval_fun = fn cand, st ->
        cond do
          stop_for_crash?(st, cfg) ->
            {:halt, st}

          cfg.max_runs > 0 and st.execs >= cfg.max_runs ->
            {:halt, st}

          true ->
            Coverage.reset(st.mods)
            reds_before = elem(Process.info(self(), :reductions), 1)

            oracle_res =
              Oracle.check(st.target, cand,
                check_atoms: cfg.check_atoms?,
                timeout_ms: cfg.timeout_ms
              )

            reds_after = elem(Process.info(self(), :reductions), 1)

            case oracle_res do
              :ok ->
                {nl?, nf?, lines_hit, cov_buckets, features, cand_hash} =
                  Coverage.update_features_with_hash(
                    st.mods,
                    st.lines_hit,
                    st.cov_buckets,
                    st.features
                  )

                st = %{
                  st
                  | execs: st.execs + 1,
                    cmplog_execs: st.cmplog_execs + 1,
                    lines_hit: lines_hit,
                    cov_buckets: cov_buckets,
                    features: features
                }

                st =
                  if nl? or nf? do
                    reds_used = reduction_cost_bucket(max(reds_after - reds_before, 1))
                    hit_features = Coverage.hit_features(st.mods)

                    st
                    |> add_to_corpus(
                      cand,
                      hit_features,
                      cand_hash,
                      reds_used,
                      nl?,
                      nf?,
                      false,
                      cfg
                    )
                    |> Map.update!(:cmplog_finds, &(&1 + 1))
                  else
                    st
                  end

                if cand_hash == base_hash do
                  {:same_path, st}
                else
                  {:different_path, st}
                end

              {:fail, reason} ->
                st = record_crash(st, cand, reason, cfg)
                st = %{st | cmplog_execs: st.cmplog_execs + 1, cmplog_finds: st.cmplog_finds + 1}

                if stop_for_crash?(st, cfg) do
                  {:halt, st}
                else
                  {:different_path, st}
                end
            end
        end
      end

      CmpLog.colorize(base, rng, state, eval_fun, max_steps: cfg.cmplog_colorize_steps)
    else
      {base, rng, state}
    end
  end

  defp trim_entry(state, entry_id, orig_bin, cfg) do
    required = Scheduler.unique_features(state.scheduler, entry_id)

    if required == [] do
      {%{state | scheduler: Scheduler.mark_trimmed(state.scheduler, entry_id)}, orig_bin}
    else
      required_set = MapSet.new(required)

      step_fun = fn cand, {st, best_fts, best_hash} ->
        if stop_for_crash?(st, cfg) or (cfg.max_runs > 0 and st.execs >= cfg.max_runs) do
          {:halt, {st, best_fts, best_hash}}
        else
          Coverage.reset(st.mods)
          if cfg.value_profile?, do: CmpLog.reset_value_profile()
          if cfg.edge_coverage?, do: EdgeCoverage.reset()
          reds_before = elem(Process.info(self(), :reductions), 1)

          oracle_res =
            Oracle.check(st.target, cand,
              check_atoms: cfg.check_atoms?,
              timeout_ms: cfg.timeout_ms
            )

          reds_after = elem(Process.info(self(), :reductions), 1)

          case oracle_res do
            :ok ->
              {new_line?, new_ft?, lines_hit, cov_buckets, features, feat_hash} =
                Coverage.update_features_with_hash(
                  st.mods,
                  st.lines_hit,
                  st.cov_buckets,
                  st.features
                )

              vp_hits =
                if cfg.value_profile? do
                  {_, _, _, hits} = CmpLog.drain_value_profile(CmpLog.new_vp_state())
                  hits
                else
                  []
                end

              edge_hits =
                if cfg.edge_coverage? do
                  {_, _, _, _, hits} = EdgeCoverage.drain(%{})
                  hits
                else
                  []
                end

              st = %{
                st
                | execs: st.execs + 1,
                  lines_hit: lines_hit,
                  cov_buckets: cov_buckets,
                  features: features
              }

              cand_fts = Coverage.hit_features(st.mods) ++ vp_hits ++ edge_hits

              cond do
                new_line? or new_ft? ->
                  # The candidate reached coverage that no corpus entry holds:
                  # it is a new find, not a smaller copy of this entry. Its
                  # lines/features are now counted as seen, so unless it is
                  # kept no later input would be admitted for them and no
                  # saved input would reproduce them. Keep it as its own
                  # entry, and don't let it replace the one being trimmed
                  # (a later trim step could shrink the new coverage away).
                  reds_used = reduction_cost_bucket(max(reds_after - reds_before, 1))

                  st =
                    add_to_corpus(
                      st,
                      cand,
                      cand_fts,
                      feat_hash,
                      reds_used,
                      new_line?,
                      new_ft?,
                      false,
                      cfg
                    )

                  {false, {st, best_fts, best_hash}}

                MapSet.subset?(required_set, MapSet.new(cand_fts)) ->
                  {true, {st, cand_fts, feat_hash}}

                true ->
                  {false, {st, best_fts, best_hash}}
              end

            {:fail, reason} ->
              st = record_crash(st, cand, reason, cfg)

              if stop_for_crash?(st, cfg) do
                {:halt, {st, best_fts, best_hash}}
              else
                {false, {st, best_fts, best_hash}}
              end
          end
        end
      end

      {trimmed_bin, {state, best_fts, best_hash}} =
        Minimizer.minimize_stateful(
          orig_bin,
          {state, nil, nil},
          step_fun,
          zero_bytes: false,
          max_steps: cfg.trim_max_steps
        )

      if trimmed_bin == orig_bin do
        {%{state | scheduler: Scheduler.mark_trimmed(state.scheduler, entry_id)}, orig_bin}
      else
        replace_opts =
          [trimmed?: true]
          |> then(fn o ->
            if best_fts != nil, do: Keyword.put(o, :features, best_fts), else: o
          end)
          |> then(fn o ->
            if best_hash != nil, do: Keyword.put(o, :feature_hash, best_hash), else: o
          end)

        state = replace_and_maybe_persist(state, entry_id, trimmed_bin, replace_opts, cfg)
        {state, trimmed_bin}
      end
    end
  end

  defp maybe_reduce_existing(state, input, feat_hash, raw_reds, cfg) do
    case Scheduler.find_reducible(state.scheduler, feat_hash, byte_size(input)) do
      :none ->
        state

      {:ok, target_id} ->
        case Map.fetch(state.scheduler.entries, target_id) do
          {:ok, existing} ->
            cand_fts = Coverage.hit_features(state.mods)

            if MapSet.equal?(MapSet.new(cand_fts), MapSet.new(existing.features)) do
              reds_used = reduction_cost_bucket(max(raw_reds, 1))

              replace_and_maybe_persist(
                state,
                target_id,
                input,
                [
                  features: cand_fts,
                  feature_hash: feat_hash,
                  reductions: reds_used,
                  trimmed?: existing.trimmed?
                ],
                cfg
              )
            else
              state
            end

          :error ->
            state
        end
    end
  end

  # Quantize execution reductions into BEAM-timeslice log4 buckets (1 timeslice ≈ 4000 reds)
  # so minor GC jitter never disturbs seeded determinism while multi-timeslice slow inputs
  # are penalized in favored selection and energy scheduling.
  defp reduction_cost_bucket(r) when r <= 4_096, do: 1
  defp reduction_cost_bucket(r) when r <= 16_384, do: 4
  defp reduction_cost_bucket(r) when r <= 65_536, do: 16
  defp reduction_cost_bucket(r) when r <= 262_144, do: 64
  defp reduction_cost_bucket(_r), do: 256

  defp replace_and_maybe_persist(state, entry_id, new_bin, replace_opts, cfg) do
    case Scheduler.replace(state.scheduler, entry_id, new_bin, replace_opts) do
      {:replaced, scheduler} ->
        state = %{state | scheduler: scheduler}
        maybe_save_corpus_file(state, new_bin, cfg)

      {_, scheduler} ->
        %{state | scheduler: scheduler}
    end
  end

  defp maybe_save_corpus_file(state, bin, cfg) do
    if cfg.save_corpus? and byte_size(bin) <= cfg.max_saved_bytes do
      {:ok, path} = Corpus.save_one(cfg.corpus_dir, state.target_name, bin)
      base = Path.basename(path)

      if MapSet.member?(state.synced_files, base) do
        state
      else
        %{
          state
          | saved_count: state.saved_count + 1,
            synced_files: MapSet.put(state.synced_files, base)
        }
      end
    else
      state
    end
  end

  defp record_op_stat(state, op, admitted?) do
    op_stats =
      case state.op_stats do
        %{^op => {uses, finds}} ->
          %{state.op_stats | op => {uses + 1, if(admitted?, do: finds + 1, else: finds)}}

        _ ->
          Map.put(state.op_stats, op, {1, if(admitted?, do: 1, else: 0)})
      end

    %{state | op_stats: op_stats}
  end

  defp promote_persistent_tokens(state, _tokens, max_size) when max_size <= 0, do: state

  defp promote_persistent_tokens(state, tokens, max_size) do
    {q, set, changed?} =
      Enum.reduce(
        tokens,
        {state.persistent_dict_queue, state.persistent_dict_set, false},
        fn tok, {q, set, ch} ->
          if MapSet.member?(set, tok) do
            {q, set, ch}
          else
            {q, set} =
              if MapSet.size(set) >= max_size do
                {{:value, oldest}, q2} = :queue.out(q)
                {q2, MapSet.delete(set, oldest)}
              else
                {q, set}
              end

            {:queue.in(tok, q), MapSet.put(set, tok), true}
          end
        end
      )

    if changed? do
      %{
        state
        | persistent_dict_queue: q,
          persistent_dict_set: set,
          persistent_dict_tuple: q |> :queue.to_list() |> List.to_tuple()
      }
    else
      state
    end
  end

  defp record_parent(state, nil, _outcome), do: state

  defp record_parent(state, parent_id, outcome) do
    %{state | scheduler: Scheduler.record(state.scheduler, parent_id, outcome)}
  end

  defp add_to_corpus(
         state,
         input,
         hit_features,
         feat_hash,
         reds_used,
         new_line?,
         new_ft?,
         seed?,
         cfg
       ) do
    new_cov? = (new_line? or new_ft?) and not seed?

    case Scheduler.add(state.scheduler, input, hit_features, new_cov?,
           exec: state.execs,
           reductions: reds_used,
           feature_hash: feat_hash,
           trimmed?: seed?
         ) do
      {:duplicate, _sched} ->
        state

      {:added, scheduler} ->
        state = %{state | scheduler: scheduler}

        if new_cov? do
          maybe_save_corpus_file(state, input, cfg)
        else
          state
        end
    end
  end

  defp maybe_periodic_tasks(state, cfg) do
    if rem(state.execs, 256) == 0 do
      now = System.monotonic_time(:millisecond)
      state = maybe_adapt_ops(state, cfg)
      state = maybe_grow_len_control(state, cfg)
      state = maybe_sync_disk_corpus(state, now, cfg)
      maybe_print_status(state, now, cfg)
    else
      state
    end
  end

  defp initial_effective_max_bytes(_initial_inputs, max_input_bytes, len_control)
       when not is_integer(len_control) or len_control <= 0 do
    max_input_bytes
  end

  defp initial_effective_max_bytes(initial_inputs, max_input_bytes, _len_control) do
    max_seed = initial_inputs |> Enum.map(&byte_size/1) |> Enum.max(fn -> 0 end)
    min(max(max_seed, 64), max_input_bytes)
  end

  defp maybe_grow_len_control(state, %{len_control: lc}) when not is_integer(lc) or lc <= 0 do
    state
  end

  defp maybe_grow_len_control(state, %{len_control: lc}) do
    if state.effective_max_bytes < state.max_input_bytes do
      log_factor = max(floor(:math.log2(max(state.effective_max_bytes, 2))), 1)
      threshold = lc * log_factor

      if state.execs - state.last_len_growth_exec >= threshold do
        grown =
          min(
            max(div(state.effective_max_bytes * 5, 4), state.effective_max_bytes + 8),
            state.max_input_bytes
          )

        %{state | effective_max_bytes: grown, last_len_growth_exec: state.execs}
      else
        state
      end
    else
      state
    end
  end

  defp maybe_adapt_ops(state, cfg) do
    if cfg.adaptive_ops? and cfg.adapt_every > 0 and
         state.execs - state.last_adapt_exec >= cfg.adapt_every do
      adapted = Mutator.adapt_op_weights(state.op_stats)
      table = Mutator.compile_op_weights(adapted)
      %{state | op_weights_table: table, last_adapt_exec: state.execs}
    else
      state
    end
  end

  defp maybe_sync_disk_corpus(state, now, cfg) do
    if cfg.sync_corpus? and cfg.sync_interval_ms > 0 and
         now - state.last_sync_ms >= cfg.sync_interval_ms do
      dir = Corpus.target_dir(cfg.corpus_dir, state.target_name)

      state =
        if File.dir?(dir) do
          case File.ls(dir) do
            {:ok, files} ->
              unseen =
                files
                |> Enum.filter(
                  &(String.ends_with?(&1, ".bin") and not MapSet.member?(state.synced_files, &1))
                )
                |> Enum.sort()

              Enum.reduce(unseen, state, fn file, acc ->
                acc = %{acc | synced_files: MapSet.put(acc.synced_files, file)}

                if stop_for_crash?(acc, cfg) do
                  acc
                else
                  case File.read(Path.join(dir, file)) do
                    {:ok, bin} ->
                      h = :crypto.hash(:sha256, bin)

                      if Scheduler.member?(acc.scheduler, h) do
                        acc
                      else
                        {acc, _admitted?} = eval_input(acc, bin, true, nil, cfg)
                        %{acc | synced_count: acc.synced_count + 1}
                      end

                    {:error, _} ->
                      acc
                  end
                end
              end)

            {:error, _} ->
              state
          end
        else
          state
        end

      %{state | last_sync_ms: now}
    else
      state
    end
  end

  defp maybe_print_status(state, now, cfg) do
    if cfg.io? and cfg.status_interval_ms > 0 and
         now - state.last_status_ms >= cfg.status_interval_ms do
      print_status(state, false, cfg)
      %{state | last_status_ms: now}
    else
      state
    end
  end

  defp stop_for_crash?(state, cfg) do
    not cfg.keep_going? and state.crashes != []
  end

  defp print_status(state, final?, cfg) do
    ms = elapsed_ms(state)
    rate = round(state.execs * 1_000 / ms)
    hit = MapSet.size(state.lines_hit)
    pct = if state.total_lines > 0, do: Float.round(hit * 100.0 / state.total_lines, 1), else: 0.0
    tag = if final?, do: "", else: " [live]"
    w_prefix = worker_prefix(cfg)

    IO.puts(
      "  #{w_prefix}[#{state.target_name}]#{tag} " <>
        "execs=#{state.execs} (#{rate}/s)  " <>
        "cov=#{hit}/#{state.total_lines} (#{pct}%)  " <>
        "ft=#{state.features}  " <>
        "corpus=#{Scheduler.size(state.scheduler)}  " <>
        "pdict=#{tuple_size(state.persistent_dict_tuple)}  " <>
        "saved=#{state.saved_count}  " <>
        "crashes=#{length(state.crashes)}"
    )
  end

  defp worker_prefix(%{worker_id: nil}), do: ""
  defp worker_prefix(%{worker_id: id}), do: "[w#{id}] "

  defp summarize(state) do
    ms = elapsed_ms(state)
    hit = MapSet.size(state.lines_hit)

    %{
      target: state.target,
      target_name: state.target_name,
      execs: state.execs,
      elapsed_ms: ms,
      execs_per_sec: round(state.execs * 1_000 / ms),
      lines_hit: hit,
      total_lines: state.total_lines,
      edges_hit: map_size(state.edge_buckets),
      edge_features: state.edge_features,
      features: state.features,
      coverage_pct:
        if(state.total_lines > 0, do: Float.round(hit * 100.0 / state.total_lines, 1), else: 0.0),
      corpus_size: Scheduler.size(state.scheduler),
      corpus_bytes: Scheduler.total_bytes(state.scheduler),
      dict_size: tuple_size(state.manual_dict_tuple) + tuple_size(state.auto_dict_tuple),
      persistent_dict_size: tuple_size(state.persistent_dict_tuple),
      op_stats: state.op_stats,
      cmplog_execs: state.cmplog_execs,
      cmplog_finds: state.cmplog_finds,
      vp_features: state.vp_features,
      effective_max_bytes: state.effective_max_bytes,
      saved_count: state.saved_count,
      synced_count: state.synced_count,
      crash_hits: state.crash_hits |> Map.values() |> Enum.sum(),
      crashes:
        state.crashes
        |> Enum.reverse()
        |> Enum.map(fn c ->
          c |> Map.put(:hits, Map.get(state.crash_hits, c.sig, 1)) |> Map.delete(:sig)
        end)
    }
  end

  defp format_duration(ms) when rem(ms, 1000) == 0, do: "#{div(ms, 1000)}s"
  defp format_duration(ms), do: "#{ms}ms"
end
