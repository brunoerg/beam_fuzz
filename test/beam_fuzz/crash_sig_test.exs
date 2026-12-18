defmodule BeamFuzz.CrashSigTest.Helpers do
  @moduledoc false

  def capture(fun) do
    try do
      fun.()
      :no_crash
    catch
      kind, reason -> {:crash, kind, reason, __STACKTRACE__}
    end
  end

  def badmatch_line_a(v) do
    {:ok, _} = wrap(v)
  end

  def badmatch_line_b(v) do
    _ = :padding
    {:ok, _} = wrap(v)
  end

  def wrap(:__never__ = v), do: {:ok, v}
  def wrap(v), do: {:rejected, v}

  def only_zero(0), do: :ok

  def raise_msg(v), do: raise("bad #{inspect(v)}")

  def throw_val(v), do: throw({:my_throw, v})

  def exit_val(v), do: exit({:shutdown, v})
end

defmodule BeamFuzz.CrashSigTest do
  # Engine and Pool runs rely on VM-global coverage counters.
  use ExUnit.Case, async: false

  alias BeamFuzz.{CrashSig, Engine, Oracle, Pool}
  alias BeamFuzz.CrashSigTest.Helpers, as: H

  alias BeamFuzz.Test.{
    MultiValueCrashTarget,
    SingleBugCrashTarget,
    SlipperyCrashTarget
  }

  describe "of/1 is input-independent" do
    test "raw badmatch reasons with different values share a signature" do
      a = H.capture(fn -> H.badmatch_line_a(<<1, 2, 3>>) end)
      b = H.capture(fn -> H.badmatch_line_a(%{totally: "different"}) end)

      assert {:crash, :error, {:badmatch, _}, _} = a
      assert CrashSig.of(a) == CrashSig.of(b)
      assert {:crash, :error, MatchError, [{H, :badmatch_line_a, 1, _line} | _]} = CrashSig.of(a)
    end

    test "function_clause frames with different argument values share a signature" do
      a = H.capture(fn -> H.only_zero(1) end)
      b = H.capture(fn -> H.only_zero(<<229, 0, 255>>) end)

      # The raw top frame carries the argument list, not the arity.
      assert {:crash, :error, :function_clause, [{H, :only_zero, [1], _} | _]} = a
      assert CrashSig.of(a) == CrashSig.of(b)
      assert {:crash, :error, FunctionClauseError, [{H, :only_zero, 1, _} | _]} = CrashSig.of(a)
    end

    test "exception messages embedding input do not split signatures" do
      a = H.capture(fn -> H.raise_msg("x") end)
      b = H.capture(fn -> H.raise_msg(String.duplicate("y", 100)) end)

      assert CrashSig.of(a) == CrashSig.of(b)
      assert CrashSig.hash(a) == CrashSig.hash(b)
      assert CrashSig.hex(a) =~ ~r/\A[0-9a-f]{8}\z/
    end

    test "thrown and exit values keep their tag but drop payloads" do
      a = H.capture(fn -> H.throw_val(1) end)
      b = H.capture(fn -> H.throw_val("two") end)
      assert CrashSig.of(a) == CrashSig.of(b)
      assert {:crash, :throw, {:my_throw}, _} = CrashSig.of(a)

      e1 = H.capture(fn -> H.exit_val(make_ref()) end)
      e2 = H.capture(fn -> H.exit_val(self()) end)
      assert CrashSig.of(e1) == CrashSig.of(e2)
      assert {:crash, :exit, {:shutdown}, [{H, :exit_val, 1, _} | _]} = CrashSig.of(e1)
    end

    test "nested {reason, stacktrace} exit reasons are normalized" do
      {:crash, :error, r1, st1} = H.capture(fn -> H.only_zero(5) end)
      {:crash, :error, r2, st2} = H.capture(fn -> H.only_zero(:six) end)

      a = {:crash, :exit, {{r1, st1}, {GenServer, :call, [self(), 1, 5_000]}}, []}
      b = {:crash, :exit, {{r2, st2}, {GenServer, :call, [self(), 2, 5_000]}}, []}
      assert CrashSig.of(a) == CrashSig.of(b)
    end

    test "non-crash invariant failures are keyed by tag" do
      assert CrashSig.of({:timeout, 100}) == CrashSig.of({:timeout, 2_000})

      assert CrashSig.of({:reduction_budget_exceeded, %{used: 1}}) ==
               CrashSig.of({:reduction_budget_exceeded, %{used: 2}})

      assert CrashSig.of({:atom_leak, 1}) == :atom_leak
    end
  end

  describe "of/1 still separates distinct bugs" do
    test "same exception in the same function at different lines stays distinct" do
      a = H.capture(fn -> H.badmatch_line_a(1) end)
      b = H.capture(fn -> H.badmatch_line_b(1) end)
      refute CrashSig.of(a) == CrashSig.of(b)
    end

    test "different exception types at different sites stay distinct" do
      sigs =
        [
          H.capture(fn -> H.badmatch_line_a(1) end),
          H.capture(fn -> H.only_zero(1) end),
          H.capture(fn -> H.raise_msg(1) end),
          H.capture(fn -> H.throw_val(1) end)
        ]
        |> Enum.map(&CrashSig.of/1)

      assert length(Enum.uniq(sigs)) == 4
    end
  end

  describe "engine integration" do
    @describetag :tmp_dir

    test "keep_going reports one crash per bug despite input-dependent reasons", %{
      tmp_dir: tmp_dir
    } do
      crashes_dir = Path.join(tmp_dir, "crashes")

      assert {:crashes, [summary]} =
               Engine.run([MultiValueCrashTarget],
                 time_ms: 0,
                 max_runs: 4_000,
                 seed: 7,
                 keep_going: true,
                 check_atoms: false,
                 corpus_dir: Path.join(tmp_dir, "corpus"),
                 crashes_dir: crashes_dir,
                 status_interval_ms: 0,
                 io: false
               )

      assert length(summary.crashes) == 3
      assert summary.crash_hits > 3
      assert Enum.sum(Enum.map(summary.crashes, & &1.hits)) == summary.crash_hits

      sigs = Enum.map(summary.crashes, & &1.signature)
      assert length(Enum.uniq(sigs)) == 3

      for crash <- summary.crashes do
        assert Path.basename(crash.path) =~ ~r/\Acrash-#{crash.signature}-[0-9a-f]+\.bin\z/
      end

      assert crashes_dir |> Path.join("demo_multi_value_crash") |> File.ls!() |> length() == 3
    end

    test "crash minimization never slips into a different bug", %{tmp_dir: tmp_dir} do
      assert {:crashes, [summary]} =
               Engine.run([SlipperyCrashTarget],
                 time_ms: 0,
                 max_runs: 50,
                 seed: 1,
                 keep_going: true,
                 check_atoms: false,
                 corpus_dir: Path.join(tmp_dir, "corpus"),
                 crashes_dir: Path.join(tmp_dir, "crashes"),
                 status_interval_ms: 0,
                 io: false
               )

      bug_a =
        Enum.find(summary.crashes, &match?({:crash, :error, %ArgumentError{}, _}, &1.reason))

      assert bug_a, "expected bug A (ArgumentError) among #{inspect(summary.crashes)}"
      assert bug_a.minimized_size == 4
      assert :binary.match(bug_a.input, "XY") != :nomatch

      assert {:fail, {:crash, :error, %ArgumentError{}, _}} =
               Oracle.check(SlipperyCrashTarget, bug_a.input, check_atoms: false)
    end
  end

  describe "pool integration" do
    @describetag :tmp_dir

    test "the same bug found by several workers is reported once", %{tmp_dir: tmp_dir} do
      assert {:crashes, agg} =
               Pool.run([SingleBugCrashTarget],
                 jobs: 2,
                 time_s: 0,
                 max_runs: 600,
                 seed: 11,
                 keep_going: true,
                 check_atoms: false,
                 corpus_dir: Path.join(tmp_dir, "corpus"),
                 crashes_dir: Path.join(tmp_dir, "crashes"),
                 status_interval_s: 0,
                 io: false
               )

      assert [crash] = agg.crashes
      assert is_binary(crash.signature)
      # Both workers hit the crashing seeds at startup.
      assert crash.hits >= 2
      assert agg.crash_hits >= crash.hits
      assert [%{crashes: [_]}] = agg.targets
    end
  end
end
