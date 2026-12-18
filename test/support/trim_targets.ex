defmodule BeamFuzz.Test.TrimParser do
  @moduledoc false

  # A length-prefixed record format with a distinct error branch for every
  # truncation point. Deleting bytes from a valid record (what corpus trimming
  # does) reaches these branches while dropping the record's own coverage.
  def decode(<<"TX", n, rest::binary>>), do: items(n, rest, [])
  def decode(_), do: {:error, :bad_magic}

  defp items(0, rest, acc), do: trailer(rest, acc)

  defp items(n, <<len, rest::binary>>, acc) do
    case rest do
      <<item::binary-size(len), rest2::binary>> -> items(n - 1, rest2, [item | acc])
      _ -> {:error, :truncated_item}
    end
  end

  defp items(_n, <<>>, _acc), do: {:error, :truncated_count}

  defp trailer(<<_crc::32>>, acc), do: {:ok, Enum.reverse(acc)}
  defp trailer(<<_crc::32, _extra, _::binary>>, _acc), do: {:error, :trailing_data}
  defp trailer(_, _acc), do: {:error, :truncated_trailer}
end

defmodule BeamFuzz.Test.TrimLeakTarget do
  @moduledoc false

  use BeamFuzz.Target,
    name: "trim_leak",
    modules: [BeamFuzz.Test.TrimParser],
    invariants: [:no_crash],
    auto_dictionary: false,
    max_input_bytes: 64

  @impl true
  def seeds, do: [<<"TX", 0, 0::32>>]

  @impl true
  def run(input) do
    _ = BeamFuzz.Test.TrimParser.decode(input)
    :ok
  end
end
