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
end
