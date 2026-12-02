defmodule BeamFuzz.MinimizerTest do
  use ExUnit.Case, async: true

  alias BeamFuzz.Minimizer

  test "shrinks noisy failing input down to exact trigger substring" do
    noisy = :binary.copy(<<0x41>>, 50) <> "BOOM" <> :binary.copy(<<0x42>>, 80)
    fails? = fn bin -> :binary.match(bin, "BOOM") != :nomatch end

    assert Minimizer.minimize(noisy, fails?) == "BOOM"
  end

  test "fast-paths to empty binary when empty binary fails" do
    assert Minimizer.minimize(<<1, 2, 3, 4>>, fn _ -> true end) == <<>>
  end

  test "simplifies non-critical bytes to 0x00" do
    fails? = fn bin -> Regex.match?(~r/X.Y/s, bin) end

    assert Minimizer.minimize(<<1, 2, ?X, 0x99, ?Y, 3, 4>>, fails?) == <<?X, 0, ?Y>>
  end

  test "respects zero_bytes: false" do
    fails? = fn
      <<?X, _, ?Y>> -> true
      _ -> false
    end

    assert Minimizer.minimize(<<?X, 0x99, ?Y>>, fails?, zero_bytes: false) == <<?X, 0x99, ?Y>>
  end

  test "minimize_stateful threads accumulator and supports early :halt" do
    bin = <<"AAAABBBBCCCC">>

    {res, steps} =
      Minimizer.minimize_stateful(
        bin,
        0,
        fn cand, count ->
          if count >= 3 do
            {:halt, count}
          else
            {:binary.match(cand, "BBBB") != :nomatch, count + 1}
          end
        end,
        zero_bytes: false,
        max_steps: 256
      )

    assert steps == 3
    assert :binary.match(res, "BBBB") != :nomatch
    assert byte_size(res) <= byte_size(bin)
  end
end
