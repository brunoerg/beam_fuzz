defmodule BeamFuzz.Test.BenchParser do
  @moduledoc false

  import Bitwise

  # Length-prefixed big-endian 32-bit field compared against a constant in a
  # function body, followed by a 16-bit tag check across a byte boundary.
  # Exercises word arithmetic and CmpLog.
  def decode_length_const(<<len::big-32, tag::big-16, _rest::binary>>) do
    if len == 0x1337_0042 do
      if tag == 0x0100 do
        raise "length constant crash"
      else
        {:error, :bad_tag}
      end
    else
      {:error, :bad_len}
    end
  end

  def decode_length_const(_), do: {:error, :too_short}

  # ASCII-number parser ("LEN:" <> digits) crashing when String.to_integer(digits) == 31337.
  # Exercises ChangeASCIIInteger and CmpLog.
  def decode_ascii_number(<<"LEN:", digits::binary>>) when byte_size(digits) > 0 do
    if ascii_digits?(digits) do
      n = String.to_integer(digits)

      cond do
        n == 31_337 ->
          raise "ascii number crash"

        n >= 30_000 and n <= 32_000 ->
          {:ok, :near}

        true ->
          {:ok, n}
      end
    else
      {:error, :non_digits}
    end
  end

  def decode_ascii_number(_), do: {:error, :bad_prefix}

  defp ascii_digits?(<<?-, c, rest::binary>>) when c in ?0..?9, do: all_digits?(rest)
  defp ascii_digits?(<<c, rest::binary>>) when c in ?0..?9, do: all_digits?(rest)
  defp ascii_digits?(_), do: false

  defp all_digits?(<<>>), do: true
  defp all_digits?(<<c, rest::binary>>) when c in ?0..?9, do: all_digits?(rest)
  defp all_digits?(_), do: false

  # 8-byte magic built dynamically at runtime so static BEAM bytecode
  # auto-dictionary extraction cannot harvest it.
  # Exercises CmpLog.
  def decode_runtime_magic(<<header::binary-size(8), _rest::binary>>) do
    expected = runtime_magic()

    if header == expected do
      raise "runtime magic crash"
    else
      {:error, :bad_runtime_magic}
    end
  end

  def decode_runtime_magic(_), do: {:error, :too_short}

  defp runtime_magic do
    for x <- [1, 2, 3, 4, 5, 6, 7, 8], into: <<>> do
      <<bxor(x * 37 + 19, 0xA5)>>
    end
  end

  # Structured Erlang External Term Format (ETF) parser to exercise TermMutator.
  def decode_etf_admin(bin) do
    try do
      case :erlang.binary_to_term(bin, [:safe]) do
        %{cmd: :admin, level: n, tags: tags} when is_integer(n) and is_list(tags) ->
          if n == 65_535 do
            raise "etf admin level crash"
          else
            {:ok, length(tags)}
          end

        term ->
          {:ok, term}
      end
    rescue
      ArgumentError -> {:error, :invalid_etf}
    end
  end

  # Padded repeated-zero input with runtime magic past cmplog_max_candidates (128).
  # Exercises RedQueen colorization so repeated 0x00 bytes do not mask the true offset.
  def decode_padded_magic(<<_pad::binary-size(160), magic::binary-size(4), _rest::binary>>) do
    expected =
      for x <- [11, 22, 33, 44], into: <<>> do
        <<bxor(x * 13 + 7, 0x5A)>>
      end

    if magic == expected do
      raise "padded runtime magic crash"
    else
      {:error, :bad_padded_magic}
    end
  end

  def decode_padded_magic(_), do: {:error, :too_short}

  # Derived/transformed 32-bit comparison (XOR-masked) where raw input bytes do
  # not equal the compared value, exercising value-profile bit-by-bit climbing.
  def decode_xor_derived(<<val::big-32, _rest::binary>>) do
    transformed = bxor(val, 0x5A5A_5A5A)

    if transformed == 0x1337_C0DE do
      raise "xor derived crash"
    else
      {:error, :bad_xor}
    end
  end

  def decode_xor_derived(_), do: {:error, :too_short}

  # Hangs via blocking receive when input begins with <<"HANG">>.
  def decode_hang(<<"HANG", _rest::binary>>) do
    receive do
      :never -> :ok
    end
  end

  def decode_hang(_), do: :ok

  # Order-sensitive transition parser: `step(1)` followed by `step(2)` hits the
  # exact same lines as `step(2)` followed by `step(1)`, but distinct `prev XOR cur` edges.
  def decode_order_sensitive(<<a::8, b::8, c::8, _rest::binary>>) do
    s1 = order_step(a, 0)
    s2 = order_step(b, s1)
    s3 = order_step(c, s2)

    if s3 == :boom do
      raise "order sensitive edge crash"
    else
      {:ok, s3}
    end
  end

  def decode_order_sensitive(_), do: {:error, :short}

  defp order_step(1, _state), do: :a
  defp order_step(2, :a), do: :ab
  defp order_step(2, _state), do: :b
  defp order_step(3, :ab), do: :boom
  defp order_step(3, _state), do: :c
  defp order_step(_, state), do: state
end

defmodule BeamFuzz.Test.LengthConstCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "bench_length_const",
    modules: [BeamFuzz.Test.BenchParser],
    invariants: [:no_crash],
    auto_dictionary: false,
    max_input_bytes: 64

  alias BeamFuzz.Test.BenchParser

  @impl true
  def seeds, do: [<<0x13, 0x37, 0x00, 0x20, 0x00, 0xF0>>]

  @impl true
  def run(input) do
    BenchParser.decode_length_const(input)
  end
end

defmodule BeamFuzz.Test.AsciiNumberCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "bench_ascii_number",
    modules: [BeamFuzz.Test.BenchParser],
    invariants: [:no_crash],
    auto_dictionary: false,
    max_input_bytes: 64

  alias BeamFuzz.Test.BenchParser

  @impl true
  def seeds, do: ["LEN:15668"]

  @impl true
  def run(input) do
    BenchParser.decode_ascii_number(input)
  end
end

defmodule BeamFuzz.Test.RuntimeMagicCrashTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "bench_runtime_magic",
    modules: [BeamFuzz.Test.BenchParser],
    invariants: [:no_crash],
    auto_dictionary: true,
    max_input_bytes: 64

  alias BeamFuzz.Test.BenchParser

  @impl true
  def seeds, do: [<<0, 0, 0, 0, 0, 0, 0, 0>>]

  @impl true
  def run(input) do
    BenchParser.decode_runtime_magic(input)
  end
end
