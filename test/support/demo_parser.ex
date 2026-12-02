defmodule BeamFuzz.Test.DemoParser do
  @moduledoc false

  def decode(<<>>), do: {:error, :empty}

  def decode(<<1, len::16, payload::binary-size(len), _rest::binary>>) do
    {:ok, {:blob, :binary.copy(payload)}}
  end

  def decode(<<2, a::8, b::8, rest::binary>>) do
    if a == 0xAA do
      if b == 0x55 do
        {:ok, {:magic_pair, byte_size(rest)}}
      else
        {:ok, {:half_magic, b}}
      end
    else
      {:ok, {:pair, a, b}}
    end
  end

  def decode(<<3, count::8, rest::binary>>) when count <= 16 do
    if byte_size(rest) >= count do
      {:ok, {:items, count}}
    else
      {:error, :truncated}
    end
  end

  def decode(<<4, _::binary>>) do
    {:ok, :special_tag_4}
  end

  def decode(_), do: {:error, :unknown}

  # Progressive 4-byte branch cascade that a coverage-guided fuzzer climbs
  # byte-by-byte (`F` -> `FU` -> `FUZ` -> `FUZZ`) in milliseconds.
  def decode_buggy(<<?F, rest::binary>>) do
    case rest do
      <<?U, rest2::binary>> ->
        case rest2 do
          <<?Z, rest3::binary>> ->
            case rest3 do
              <<?Z, _::binary>> ->
                raise "magic FUZZ crash"

              _ ->
                {:error, :almost}
            end

          _ ->
            {:error, :step2}
        end

      _ ->
        {:error, :step1}
    end
  end

  def decode_buggy(_), do: {:error, :no_match}

  # Intentionally returns an uncopied sub-binary slice to test retention checks.
  def decode_leaky(<<1, payload::binary>>) when byte_size(payload) > 64 do
    {:ok, payload}
  end

  def decode_leaky(_), do: {:error, :invalid}

  # Single-shot 8-byte magic check (1 / 2^64 blind probability) that BEAM
  # bytecode auto-dictionary extraction cracks in milliseconds.
  def decode_magic_header(<<"BEAMFUZZ", _rest::binary>>) do
    raise "auto-dict magic header crash"
  end

  def decode_magic_header(_), do: {:error, :bad_magic}
end
