defmodule BeamFuzz.Oracle do
  @moduledoc """
  Composable BEAM security invariants and binary-hygiene helpers.

  ## Built-in invariants

    * `:no_crash` — the target must not raise an exception, throw, or exit.
    * `:no_atom_leak` — `:erlang.system_info(:atom_count)` must remain unchanged
      across execution (prevents untrusted-input atom-table exhaustion). Can be
      toggled off per call with `check_atoms: false` (e.g. inside `async: true`
      ExUnit tests where concurrent tests may lazily load modules).
    * `:no_process_leak` — `:erlang.system_info(:process_count)` must not grow
      across execution (catches orphaned spawned processes).
    * `:no_ets_leak` — `length(:ets.all())` must not grow across execution
      (catches leaked ETS tables).
    * `:no_port_leak` — `:erlang.system_info(:port_count)` must not grow across
      execution (catches unclosed ports/sockets).
    * `{:reductions, opts}` — enforces a linear reduction budget
      `floor + byte_size(input) * per_byte` to catch algorithmic complexity / CPU
      amplification DoS bugs. Defaults: `floor: 50_000, per_byte: 500`.
    * `{:memory, opts}` — enforces a linear process-heap growth budget
      `floor + byte_size(input) * per_byte` (in bytes) to catch memory
      amplification bugs. Defaults: `floor: 1_048_576, per_byte: 1_024`.
    * `{:timeout, ms}` — executes the target in an isolated monitored process
      and kills it if it does not return within `ms` milliseconds (catches
      infinite loops and blocking `receive` hangs).

  ## Binary-retention and streaming helpers

  Targets can call `pad_slice/2`, `check_detached/3`, `check_own_rest/3`, and
  `deterministic_chunks/1` inside `run/1` to assert BEAM sub-binary detachment
  and chunk-boundary-independent streaming parsers.
  """

  alias BeamFuzz.Target

  @type invariant ::
          :no_crash
          | :no_atom_leak
          | :no_process_leak
          | :no_ets_leak
          | :no_port_leak
          | {:reductions, keyword()}
          | {:memory, keyword()}
          | {:timeout, pos_integer()}

  @default_invariants [
    :no_crash,
    :no_atom_leak,
    {:reductions, floor: 50_000, per_byte: 500}
  ]

  @default_pad_bytes 65_536

  @doc """
  Runs `target` (a `BeamFuzz.Target` module or a 1-arity function) on `input`
  and checks all configured invariants.

  ## Options

    * `:invariants` — overrides target invariants (required/defaulted when passing a function).
    * `:check_atoms` — boolean (default `true`). Set `false` inside `async: true` tests.
    * `:check_resources` — boolean (default `true`). Set `false` to skip VM-global
      `:no_process_leak` / `:no_ets_leak` / `:no_port_leak` checks in concurrent tests.
    * `:timeout_ms` — optional hard execution timeout in milliseconds (overrides `{:timeout, ms}` invariant when set).
  """
  @spec check(module() | (binary() -> any()), binary(), keyword()) :: :ok | {:fail, term()}
  def check(target, input, opts \\ []) when is_binary(input) do
    {fun, invariants} =
      cond do
        is_atom(target) ->
          invs = Keyword.get_lazy(opts, :invariants, fn -> Target.invariants(target) end)
          {&target.run/1, invs}

        is_function(target, 1) ->
          {target, Keyword.get(opts, :invariants, @default_invariants)}
      end

    check_atoms? = Keyword.get(opts, :check_atoms, true) and :no_atom_leak in invariants
    check_res? = Keyword.get(opts, :check_resources, true)
    check_procs? = check_res? and :no_process_leak in invariants
    check_ets? = check_res? and :no_ets_leak in invariants
    check_ports? = check_res? and :no_port_leak in invariants
    no_crash? = :no_crash in invariants
    red_opts = find_tuple_opt(invariants, :reductions)
    mem_opts = find_tuple_opt(invariants, :memory)
    timeout_ms = Keyword.get(opts, :timeout_ms) || find_timeout_opt(invariants)

    atoms_before = if check_atoms?, do: :erlang.system_info(:atom_count), else: 0

    exec_result =
      if is_integer(timeout_ms) and timeout_ms > 0 do
        run_with_timeout(
          fun,
          input,
          no_crash?,
          check_procs?,
          check_ets?,
          check_ports?,
          red_opts,
          mem_opts,
          timeout_ms
        )
      else
        run_in_process(
          fun,
          input,
          no_crash?,
          check_procs?,
          check_ets?,
          check_ports?,
          red_opts,
          mem_opts
        )
      end

    case exec_result do
      {:fail, _} = fail ->
        fail

      :ok ->
        check_atoms(check_atoms?, atoms_before)
    end
  end

  defp run_in_process(
         fun,
         input,
         no_crash?,
         check_procs?,
         check_ets?,
         check_ports?,
         red_opts,
         mem_opts
       ) do
    procs_before = if check_procs?, do: :erlang.system_info(:process_count), else: 0
    ets_before = if check_ets?, do: length(:ets.all()), else: 0
    ports_before = if check_ports?, do: :erlang.system_info(:port_count), else: 0
    reds_before = if red_opts != nil, do: elem(Process.info(self(), :reductions), 1), else: 0
    mem_before = if mem_opts != nil, do: elem(Process.info(self(), :memory), 1), else: 0

    result =
      if no_crash? do
        try do
          normalize_result(fun.(input))
        catch
          kind, reason ->
            {:fail, {:crash, kind, reason, Enum.take(__STACKTRACE__, 15)}}
        end
      else
        normalize_result(fun.(input))
      end

    case result do
      {:fail, _} = fail ->
        fail

      :ok ->
        with :ok <- check_processes(check_procs?, procs_before),
             :ok <- check_ets(check_ets?, ets_before),
             :ok <- check_ports(check_ports?, ports_before),
             :ok <- check_reductions(red_opts, reds_before, byte_size(input)),
             :ok <- check_memory(mem_opts, mem_before, byte_size(input)) do
          :ok
        end
    end
  end

  defp run_with_timeout(
         fun,
         input,
         no_crash?,
         check_procs?,
         check_ets?,
         check_ports?,
         red_opts,
         mem_opts,
         timeout_ms
       ) do
    parent = self()
    ref = make_ref()

    {pid, mref} =
      spawn_monitor(fn ->
        res =
          run_in_process(
            fun,
            input,
            no_crash?,
            check_procs?,
            check_ets?,
            check_ports?,
            red_opts,
            mem_opts
          )

        send(parent, {ref, res})
      end)

    receive do
      {^ref, res} ->
        Process.demonitor(mref, [:flush])
        res

      {:DOWN, ^mref, :process, ^pid, reason} ->
        {:fail, {:crash, :exit, reason, []}}
    after
      timeout_ms ->
        Process.exit(pid, :kill)

        receive do
          {:DOWN, ^mref, :process, ^pid, _reason} -> :ok
        after
          1_000 -> Process.demonitor(mref, [:flush])
        end

        receive do
          {^ref, _late} -> :ok
        after
          0 -> :ok
        end

        {:fail, {:timeout, timeout_ms}}
    end
  end

  @doc """
  Slices `bin` out of the tail of a `pad_bytes`-byte padded parent binary
  (default 64 KiB) without mutating `bin`'s bytes.

  Any parser that returns a sub-binary slice of `bin` without copying it will
  report `:binary.referenced_byte_size/1 >= pad_bytes + byte_size(bin)`, which
  `check_detached/3` and `check_own_rest/3` immediately catch.
  """
  @spec pad_slice(binary(), pos_integer()) :: binary()
  def pad_slice(bin, pad_bytes \\ @default_pad_bytes)
      when is_binary(bin) and is_integer(pad_bytes) and pad_bytes > 0 do
    big = <<0::size(pad_bytes * 8), bin::binary>>
    binary_part(big, pad_bytes, byte_size(bin))
  end

  @doc """
  Asserts that `bin` does not retain a much larger underlying reference-counted
  parent binary.

  ## Options

    * `:min_size` — binaries at or below this byte size are skipped (default `64`,
      because BEAM heap binaries `<= 64` bytes are never refc sub-binaries).
    * `:max_slack` — maximum allowed `referenced_byte_size - byte_size` (default `4096`).
  """
  @spec check_detached(binary(), atom(), keyword()) :: :ok | {:fail, term()}
  def check_detached(bin, label \\ :binary, opts \\ []) when is_binary(bin) do
    min_size = Keyword.get(opts, :min_size, 64)
    max_slack = Keyword.get(opts, :max_slack, 4_096)
    size = byte_size(bin)

    if size > min_size do
      ref_size = :binary.referenced_byte_size(bin)

      if ref_size - size >= max_slack do
        {:fail, {:retention_leak, label, %{byte_size: size, referenced_byte_size: ref_size}}}
      else
        :ok
      end
    else
      :ok
    end
  end

  @doc """
  Asserts that a retained remainder buffer `bin` does not pin a large parent
  binary, while tolerating BEAM's normal small growable-binary append slack.

  ## Options

    * `:min_size` — minimum byte size to check (default `64`).
    * `:factor` — maximum multiplier over `byte_size(bin)` (default `4`).
    * `:max_slack` — minimum absolute floor in bytes (default `4096`).
  """
  @spec check_own_rest(binary(), atom(), keyword()) :: :ok | {:fail, term()}
  def check_own_rest(bin, label \\ :remainder, opts \\ []) when is_binary(bin) do
    min_size = Keyword.get(opts, :min_size, 64)
    factor = Keyword.get(opts, :factor, 4)
    max_slack = Keyword.get(opts, :max_slack, 4_096)
    size = byte_size(bin)

    if size > min_size do
      ref_size = :binary.referenced_byte_size(bin)

      if ref_size > max(factor * size, max_slack) do
        {:fail, {:retention_leak, label, %{byte_size: size, referenced_byte_size: ref_size}}}
      else
        :ok
      end
    else
      :ok
    end
  end

  @doc """
  Splits `bin` into deterministic pseudo-random chunk sizes driven by its own
  content. Useful for asserting that a streaming decoder produces identical
  events regardless of TCP/socket fragmentation.
  """
  @spec deterministic_chunks(binary()) :: [binary()]
  def deterministic_chunks(<<>>), do: [<<>>]

  def deterministic_chunks(bin) when is_binary(bin) do
    seed = :erlang.phash2(bin)
    rng = :rand.seed_s(:exsss, {seed, seed + 17, seed + 53})
    split_chunks(bin, rng, [])
  end

  defp split_chunks(<<>>, _rng, acc), do: Enum.reverse(acc)

  defp split_chunks(bin, rng, acc) do
    len = byte_size(bin)
    {n, rng} = :rand.uniform_s(min(len, 64), rng)
    <<chunk::binary-size(^n), rest::binary>> = bin
    split_chunks(rest, rng, [chunk | acc])
  end

  defp normalize_result({:fail, _} = fail), do: fail
  defp normalize_result(_), do: :ok

  defp find_tuple_opt(invariants, key) do
    Enum.find_value(invariants, fn
      {^key, opts} when is_list(opts) -> opts
      ^key -> []
      _ -> nil
    end)
  end

  defp find_timeout_opt(invariants) do
    Enum.find_value(invariants, fn
      {:timeout, ms} when is_integer(ms) and ms > 0 -> ms
      _ -> nil
    end)
  end

  defp check_atoms(false, _before), do: :ok

  defp check_atoms(true, atoms_before) do
    atoms_after = :erlang.system_info(:atom_count)

    if atoms_after > atoms_before do
      {:fail, {:atom_leak, atoms_after - atoms_before}}
    else
      :ok
    end
  end

  defp check_processes(false, _before), do: :ok

  defp check_processes(true, procs_before) do
    procs_after = :erlang.system_info(:process_count)

    if procs_after > procs_before do
      {:fail, {:process_leak, procs_after - procs_before}}
    else
      :ok
    end
  end

  defp check_ets(false, _before), do: :ok

  defp check_ets(true, ets_before) do
    ets_after = length(:ets.all())

    if ets_after > ets_before do
      {:fail, {:ets_leak, ets_after - ets_before}}
    else
      :ok
    end
  end

  defp check_ports(false, _before), do: :ok

  defp check_ports(true, ports_before) do
    ports_after = :erlang.system_info(:port_count)

    if ports_after > ports_before do
      {:fail, {:port_leak, ports_after - ports_before}}
    else
      :ok
    end
  end

  defp check_reductions(nil, _before, _size), do: :ok

  defp check_reductions(opts, reds_before, input_size) do
    floor = Keyword.get(opts, :floor, 50_000)
    per_byte = Keyword.get(opts, :per_byte, 500)
    reds_after = elem(Process.info(self(), :reductions), 1)
    used = reds_after - reds_before
    budget = floor + input_size * per_byte

    if used > budget do
      {:fail,
       {:reduction_budget_exceeded, %{used: used, budget: budget, input_bytes: input_size}}}
    else
      :ok
    end
  end

  defp check_memory(nil, _before, _size), do: :ok

  defp check_memory(opts, mem_before, input_size) do
    floor = Keyword.get(opts, :floor, 1_048_576)
    per_byte = Keyword.get(opts, :per_byte, 1_024)
    budget = floor + input_size * per_byte
    mem_after = elem(Process.info(self(), :memory), 1)

    if mem_after - mem_before > budget do
      # Only force GC when raw heap growth exceeded budget to avoid slowing the hot loop.
      :erlang.garbage_collect(self())
      mem_after_gc = elem(Process.info(self(), :memory), 1)

      if mem_after_gc - mem_before > budget do
        {:fail,
         {:memory_budget_exceeded,
          %{delta_bytes: mem_after_gc - mem_before, budget: budget, input_bytes: input_size}}}
      else
        :ok
      end
    else
      :ok
    end
  end
end
