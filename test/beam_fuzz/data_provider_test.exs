defmodule BeamFuzz.DataProviderTest do
  use ExUnit.Case, async: true

  alias BeamFuzz.DataProvider

  test "gracefully handles empty binary across all consumers" do
    dp = DataProvider.new(<<>>)
    assert DataProvider.empty?(dp)
    assert DataProvider.remaining_bytes(dp) == 0
    assert {false, ^dp} = DataProvider.bool(dp)
    assert {0, ^dp} = DataProvider.uint(dp, 4)
    assert {-10, ^dp} = DataProvider.int_in_range(dp, -10, 10)
    assert {+0.0, ^dp} = DataProvider.float_unit(dp)
    assert {5.0, ^dp} = DataProvider.float_in_range(dp, 5.0, 10.0)
    assert {<<>>, ^dp} = DataProvider.bytes(dp, 8)
    assert {<<>>, ^dp} = DataProvider.bytes_in_range(dp, 0, 8)
    assert {<<>>, ^dp} = DataProvider.remaining(dp)
    assert {"", ^dp} = DataProvider.printable_string(dp, 16)
    assert {"", ^dp} = DataProvider.string(dp, 16)
    assert {:a, ^dp} = DataProvider.pick(dp, [:a, :b, :c])
    assert {[], ^dp} = DataProvider.list(dp, 5, &DataProvider.bool/1)
    assert :init == DataProvider.steps(dp, 10, :init, fn d, s -> {d, {:step, s}} end)
  end

  test "consumes ints, booleans, floats, strings, picks, and lists deterministically" do
    dp = DataProvider.new(<<1, 42, 0xFF, 0x00, 0x01, 0x02, 0x80, 0xFF, ?h, ?i, 0xFE, 0xFF>>)

    {b1, dp} = DataProvider.bool(dp)
    assert b1 == true

    {v, dp} = DataProvider.int_in_range(dp, 10, 100)
    assert v in 10..100

    {f, dp} = DataProvider.float_in_range(dp, -1.0, 1.0)
    assert f >= -1.0 and f <= 1.0

    {s, dp} = DataProvider.string(dp, 16)
    assert String.valid?(s)

    {p, _dp} = DataProvider.printable_string(DataProvider.new(<<5, 0, 128, 255, 1, 2>>), 10)
    assert String.printable?(p)

    {items, _dp} =
      DataProvider.list(DataProvider.new(<<3, 1, 2, 3, 4, 5>>), 5, fn d ->
        DataProvider.int_in_range(d, 0, 10)
      end)

    assert length(items) <= 5
    assert Enum.all?(items, &(&1 in 0..10))
    assert DataProvider.remaining_bytes(dp) >= 0
  end

  test "steps drives stateful sequences and respects :halt and exhaustion" do
    dp = DataProvider.new(<<0, 1, 2, 1, 0, 2, 1>>)

    final =
      DataProvider.steps(dp, 20, [], fn d, acc ->
        {op, d2} = DataProvider.pick(d, [:push, :pop, :stop])

        case op do
          :push -> {d2, [:x | acc]}
          :pop -> {d2, Enum.drop(acc, 1)}
          :stop -> {:halt, [:stopped | acc]}
        end
      end)

    assert hd(final) == :stopped
  end
end
