defmodule BeamFuzz.DataProvider do
  @moduledoc """
  Structured input consumer for fuzz targets, modeled after LLVM's
  `FuzzedDataProvider`.

  Deterministically extracts typed Elixir values (integers, booleans, floats,
  bounded binaries, strings, enum picks, lists, and state-machine action
  sequences) from a raw fuzz binary. Never raises when input bytes are
  exhausted — instead returns deterministic defaults (`0`, `false`, `<<>>`,
  `min`, etc.), keeping target code concise and crash-free.

  ## Example: stateful GenServer / protocol fuzzing

      def run(input) do
        dp = BeamFuzz.DataProvider.new(input)

        BeamFuzz.DataProvider.steps(dp, 32, MyProtocol.new(), fn dp, state ->
          {action, dp} = BeamFuzz.DataProvider.pick(dp, [:insert, :delete, :query])

          case action do
            :insert ->
              {key, dp} = BeamFuzz.DataProvider.int_in_range(dp, 0, 1_000)
              {val, dp} = BeamFuzz.DataProvider.bytes_in_range(dp, 0, 64)
              {dp, MyProtocol.insert(state, key, val)}

            :delete ->
              {key, dp} = BeamFuzz.DataProvider.int_in_range(dp, 0, 1_000)
              {dp, MyProtocol.delete(state, key)}

            :query ->
              {key, dp} = BeamFuzz.DataProvider.int_in_range(dp, 0, 1_000)
              _ = MyProtocol.get(state, key)
              {dp, state}
          end
        end)

        :ok
      end
  """

  import Bitwise

  defstruct data: <<>>

  @type t :: %__MODULE__{data: binary()}

  @doc "Wraps a raw fuzz binary in a `%BeamFuzz.DataProvider{}`."
  @spec new(binary()) :: t()
  def new(bin) when is_binary(bin), do: %__MODULE__{data: bin}

  @doc "Returns the number of unconsumed bytes remaining."
  @spec remaining_bytes(t()) :: non_neg_integer()
  def remaining_bytes(%__MODULE__{data: data}), do: byte_size(data)

  @doc "Returns `true` when no unconsumed bytes remain."
  @spec empty?(t()) :: boolean()
  def empty?(%__MODULE__{data: <<>>}), do: true
  def empty?(%__MODULE__{}), do: false

  @doc "Consumes 1 byte and returns `{boolean, dp}` (defaults to `false` if empty)."
  @spec bool(t()) :: {boolean(), t()}
  def bool(%__MODULE__{data: <<>>} = dp), do: {false, dp}

  def bool(%__MODULE__{data: <<b, rest::binary>>}) do
    {(b &&& 1) == 1, %__MODULE__{data: rest}}
  end

  @doc """
  Consumes up to `n` bytes (`0..8`) as an unsigned little-endian integer.
  Returns `0` if empty.
  """
  @spec uint(t(), non_neg_integer()) :: {non_neg_integer(), t()}
  def uint(%__MODULE__{} = dp, 0), do: {0, dp}
  def uint(%__MODULE__{data: <<>>} = dp, _n), do: {0, dp}

  def uint(%__MODULE__{data: data}, n) when is_integer(n) and n > 0 do
    take = min(n, byte_size(data))
    <<chunk::binary-size(^take), rest::binary>> = data
    {:binary.decode_unsigned(chunk, :little), %__MODULE__{data: rest}}
  end

  @doc """
  Consumes the minimum number of bytes needed to span `min..max` and returns
  `{integer, dp}` inside `min..max`.
  """
  @spec int_in_range(t(), integer(), integer()) :: {integer(), t()}
  def int_in_range(%__MODULE__{} = dp, min_val, max_val)
      when is_integer(min_val) and is_integer(max_val) and min_val == max_val do
    {min_val, dp}
  end

  def int_in_range(%__MODULE__{} = dp, min_val, max_val)
      when is_integer(min_val) and is_integer(max_val) and min_val < max_val do
    range = max_val - min_val
    bytes_needed = bytes_for_range(range)
    {raw, dp2} = uint(dp, bytes_needed)
    {min_val + rem(raw, range + 1), dp2}
  end

  @doc "Consumes 4 bytes and returns a float in `0.0..1.0`."
  @spec float_unit(t()) :: {float(), t()}
  def float_unit(%__MODULE__{} = dp) do
    {raw, dp2} = uint(dp, 4)
    {raw / 0xFFFFFFFF, dp2}
  end

  @doc "Consumes 4 bytes and returns a float in `min..max`."
  @spec float_in_range(t(), number(), number()) :: {float(), t()}
  def float_in_range(%__MODULE__{} = dp, min_val, max_val)
      when is_number(min_val) and is_number(max_val) and min_val <= max_val do
    {u, dp2} = float_unit(dp)
    {min_val + u * (max_val - min_val), dp2}
  end

  @doc "Consumes up to `n` raw bytes (returns shorter binary if fewer remain)."
  @spec bytes(t(), non_neg_integer()) :: {binary(), t()}
  def bytes(%__MODULE__{} = dp, 0), do: {<<>>, dp}
  def bytes(%__MODULE__{data: <<>>} = dp, _n), do: {<<>>, dp}

  def bytes(%__MODULE__{data: data}, n) when is_integer(n) and n > 0 do
    take = min(n, byte_size(data))
    <<chunk::binary-size(^take), rest::binary>> = data
    {chunk, %__MODULE__{data: rest}}
  end

  @doc """
  Picks a length in `min_len..max_len` and consumes up to that many raw bytes.
  """
  @spec bytes_in_range(t(), non_neg_integer(), non_neg_integer()) :: {binary(), t()}
  def bytes_in_range(%__MODULE__{} = dp, min_len, max_len)
      when is_integer(min_len) and is_integer(max_len) and min_len >= 0 and min_len <= max_len do
    {len, dp2} = int_in_range(dp, min_len, max_len)
    bytes(dp2, len)
  end

  @doc "Consumes and returns all remaining bytes."
  @spec remaining(t()) :: {binary(), t()}
  def remaining(%__MODULE__{data: data}), do: {data, %__MODULE__{data: <<>>}}

  @doc """
  Consumes up to `max_len` bytes and maps them into a valid printable ASCII
  string (`0x20..0x7E`).
  """
  @spec printable_string(t(), non_neg_integer()) :: {String.t(), t()}
  def printable_string(%__MODULE__{} = dp, max_len) when is_integer(max_len) and max_len >= 0 do
    {raw, dp2} = bytes_in_range(dp, 0, max_len)

    str =
      for <<b <- raw>>, into: <<>> do
        <<0x20 + rem(b, 95)>>
      end

    {str, dp2}
  end

  @doc """
  Consumes up to `max_len` bytes and returns a valid UTF-8 string (filtering out
  invalid UTF-8 sequences gracefully).
  """
  @spec string(t(), non_neg_integer()) :: {String.t(), t()}
  def string(%__MODULE__{} = dp, max_len) when is_integer(max_len) and max_len >= 0 do
    {raw, dp2} = bytes_in_range(dp, 0, max_len)
    {sanitize_utf8(raw), dp2}
  end

  @doc """
  Picks one element from a non-empty list or tuple.
  """
  @spec pick(t(), [a] | tuple()) :: {a, t()} when a: var
  def pick(%__MODULE__{} = dp, list) when is_list(list) and list != [] do
    pick(dp, List.to_tuple(list))
  end

  def pick(%__MODULE__{} = dp, tuple) when is_tuple(tuple) and tuple_size(tuple) > 0 do
    {idx, dp2} = int_in_range(dp, 0, tuple_size(tuple) - 1)
    {elem(tuple, idx), dp2}
  end

  @doc """
  Generates between `0` and `max_len` elements by invoking `elem_fun.(dp)`
  repeatedly, stopping early if the provider becomes empty.
  """
  @spec list(t(), non_neg_integer(), (t() -> {elem, t()})) :: {[elem], t()} when elem: var
  def list(%__MODULE__{} = dp, 0, _elem_fun), do: {[], dp}

  def list(%__MODULE__{} = dp, max_len, elem_fun)
      when is_integer(max_len) and max_len > 0 and is_function(elem_fun, 1) do
    {count, dp2} = int_in_range(dp, 0, max_len)
    do_list(dp2, count, elem_fun, [])
  end

  @doc """
  Executes up to `max_steps` stateful fuzzing transitions, stopping automatically
  when `max_steps` is reached or no bytes remain in `dp`.

  `step_fun` receives `(dp, state)` and must return `{dp2, state2}`.
  If `step_fun` returns `{:halt, state2}`, execution stops immediately and
  returns `state2`.
  """
  @spec steps(t(), non_neg_integer(), state, (t(), state -> {t(), state} | {:halt, state})) ::
          state
        when state: var
  def steps(%__MODULE__{} = dp, max_steps, init_state, step_fun)
      when is_integer(max_steps) and max_steps >= 0 and is_function(step_fun, 2) do
    do_steps(dp, max_steps, init_state, step_fun)
  end

  defp do_list(dp, 0, _fun, acc), do: {Enum.reverse(acc), dp}
  defp do_list(%__MODULE__{data: <<>>} = dp, _n, _fun, acc), do: {Enum.reverse(acc), dp}

  defp do_list(dp, n, fun, acc) do
    {val, dp2} = fun.(dp)
    do_list(dp2, n - 1, fun, [val | acc])
  end

  defp do_steps(_dp, 0, state, _fun), do: state
  defp do_steps(%__MODULE__{data: <<>>}, _n, state, _fun), do: state

  defp do_steps(dp, n, state, fun) do
    case fun.(dp, state) do
      {:halt, final_state} -> final_state
      {%__MODULE__{} = dp2, next_state} -> do_steps(dp2, n - 1, next_state, fun)
    end
  end

  defp bytes_for_range(r) when r <= 0xFF, do: 1
  defp bytes_for_range(r) when r <= 0xFFFF, do: 2
  defp bytes_for_range(r) when r <= 0xFFFFFF, do: 3
  defp bytes_for_range(r) when r <= 0xFFFFFFFF, do: 4
  defp bytes_for_range(r) when r <= 0xFFFFFFFFFFFF, do: 6
  defp bytes_for_range(_), do: 8

  defp sanitize_utf8(bin) do
    if String.valid?(bin) do
      bin
    else
      do_sanitize_utf8(bin, [])
    end
  end

  defp do_sanitize_utf8(<<>>, acc), do: IO.iodata_to_binary(Enum.reverse(acc))

  defp do_sanitize_utf8(<<cp::utf8, rest::binary>>, acc) do
    do_sanitize_utf8(rest, [<<cp::utf8>> | acc])
  end

  defp do_sanitize_utf8(<<_, rest::binary>>, acc) do
    do_sanitize_utf8(rest, acc)
  end
end
