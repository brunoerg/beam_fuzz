defmodule BeamFuzz.CrashSig do
  @moduledoc """
  Input-independent crash signatures used to deduplicate failures.

  A raw failure reason such as `{:crash, :error, {:badmatch, <<1, 2>>}, stack}`
  embeds values derived from the fuzz input (in the reason itself and in the
  argument lists of `function_clause` stack frames), so keying on it directly
  makes every distinct input look like a distinct bug.

  `of/1` normalizes failures into a stable bucket key:

    * `:error` reasons are normalized via `Exception.normalize/3` and keyed by
      exception module (raw Erlang errors map to `MatchError`,
      `FunctionClauseError`, `CaseClauseError`, `ArgumentError`, ...). Unknown
      Erlang error terms keep only their *shape* (e.g. the tuple tag).
    * `:exit` / `:throw` reasons are reduced to their shape (atoms and tuple
      tags are kept, values are dropped; nested stacktraces are normalized).
    * Stacktraces are cut at the BeamFuzz oracle frame (everything below it is
      fuzzer machinery), instrumentation hook frames are dropped, and the top
      #{3} remaining frames are kept as `{module, function, arity}` (argument
      lists become arities); the top frame additionally keeps its source line
      so distinct failures within one function stay distinct.
    * Non-crash invariant failures (`{:reduction_budget_exceeded, details}`,
      `{:atom_leak, n}`, ...) are keyed by their tag; all hangs share `:timeout`.
  """

  @frames 3
  @max_depth 4
  # Everything at or below the oracle frame is fuzzer machinery (and differs by
  # call site: seeding, mutation loop, minimizer, repro), so the stack is cut there.
  @boundary_mods [BeamFuzz.Oracle]
  # Runtime hooks injected by CmpLog / edge instrumentation; dropping them keeps
  # signatures identical across instrumentation modes and Pool worker roles.
  @skip_mods [BeamFuzz.CmpLog, BeamFuzz.EdgeCoverage]

  @typedoc "Normalized, input-independent signature term."
  @type t :: term()

  @doc "Returns the normalized signature term for an oracle failure `reason`."
  @spec of(term()) :: t()
  def of({:crash, kind, reason, stack}) when is_list(stack) do
    {:crash, kind, reason_key(kind, reason, stack), stack_key(stack)}
  end

  def of({:timeout, _ms}), do: :timeout
  def of({tag, _details}) when is_atom(tag), do: tag
  def of({tag, _, _}) when is_atom(tag), do: tag
  def of(other), do: shape(other, 0)

  @doc """
  Returns a stable 32-bit integer hash of `of(reason)`.

  `:erlang.phash2/2` is portable across nodes and OTP releases, so the hash can
  be compared across `BeamFuzz.Pool` worker processes.
  """
  @spec hash(term()) :: non_neg_integer()
  def hash(reason), do: :erlang.phash2(of(reason), 0x1_0000_0000)

  @doc "Returns `hash/1` as an 8-character lowercase hex string."
  @spec hex(term()) :: String.t()
  def hex(reason) do
    reason |> hash() |> Integer.to_string(16) |> String.downcase() |> String.pad_leading(8, "0")
  end

  # --- Reasons ---------------------------------------------------------------

  defp reason_key(:error, reason, stack) do
    case safe_normalize(reason, stack) do
      %ErlangError{original: original} -> {ErlangError, shape(original, 1)}
      %{__struct__: mod} -> mod
      other -> shape(other, 0)
    end
  end

  defp reason_key(_kind, reason, _stack), do: shape(reason, 0)

  defp safe_normalize(reason, stack) do
    Exception.normalize(:error, reason, stack)
  rescue
    _ -> reason
  end

  # Keeps atoms, exception modules, tuple tags and container *types*; drops values.
  defp shape(_term, depth) when depth >= @max_depth, do: :term
  defp shape(a, _depth) when is_atom(a), do: a
  defp shape(%{__exception__: true, __struct__: mod}, _depth), do: mod
  defp shape(%{__struct__: mod}, _depth), do: {:struct, mod}

  # `{reason, stacktrace}` as found in `:EXIT` / GenServer exit reasons.
  defp shape({inner, stack}, depth) when is_list(stack) and stack != [] do
    if stacktrace?(stack) do
      {:nested, shape(inner, depth + 1), stack_key(stack)}
    else
      {shape(inner, depth + 1), :list}
    end
  end

  defp shape(t, _depth) when is_tuple(t) and tuple_size(t) > 0 and is_atom(elem(t, 0)),
    do: {elem(t, 0)}

  defp shape(t, depth) when is_tuple(t) and tuple_size(t) <= 4 do
    t |> Tuple.to_list() |> Enum.map(&shape(&1, depth + 1)) |> List.to_tuple()
  end

  defp shape(t, _depth) when is_tuple(t), do: {:tuple, tuple_size(t)}
  defp shape(b, _depth) when is_binary(b), do: :binary
  defp shape(b, _depth) when is_bitstring(b), do: :bitstring
  defp shape(l, _depth) when is_list(l), do: :list
  defp shape(m, _depth) when is_map(m), do: :map
  defp shape(n, _depth) when is_integer(n), do: :integer
  defp shape(n, _depth) when is_float(n), do: :float
  defp shape(p, _depth) when is_pid(p), do: :pid
  defp shape(r, _depth) when is_reference(r), do: :reference
  defp shape(f, _depth) when is_function(f), do: :function
  defp shape(_other, _depth), do: :term

  # --- Stacktraces -----------------------------------------------------------

  defp stacktrace?(list) do
    Enum.all?(list, fn
      {m, f, a, loc} when is_atom(m) and is_atom(f) and (is_list(a) or is_integer(a)) ->
        is_list(loc)

      {f, a, loc} when is_function(f) and (is_list(a) or is_integer(a)) ->
        is_list(loc)

      _ ->
        false
    end)
  end

  defp stack_key(stack) do
    frames =
      stack
      |> Enum.take_while(&(not frame_in?(&1, @boundary_mods)))
      |> Enum.reject(&frame_in?(&1, @skip_mods))
      |> Enum.take(@frames)

    case frames do
      [] -> []
      [top | rest] -> [frame_key(top, true) | Enum.map(rest, &frame_key(&1, false))]
    end
  end

  defp frame_in?({m, _f, _a, _loc}, mods), do: m in mods
  defp frame_in?(_frame, _mods), do: false

  defp frame_key({m, f, args, loc}, with_line?) when is_list(args),
    do: frame_key({m, f, length(args), loc}, with_line?)

  defp frame_key({m, f, arity, loc}, true) when is_integer(arity),
    do: {m, f, arity, frame_line(loc)}

  defp frame_key({m, f, arity, _loc}, false) when is_integer(arity), do: {m, f, arity}

  defp frame_key({fun, args, _loc}, _with_line?) when is_function(fun) do
    info = Function.info(fun)
    arity = if is_list(args), do: length(args), else: args
    {Keyword.get(info, :module), Keyword.get(info, :name), arity}
  end

  defp frame_key(_other, _with_line?), do: :unknown_frame

  defp frame_line(loc) when is_list(loc), do: Keyword.get(loc, :line)
  defp frame_line(_), do: nil
end
