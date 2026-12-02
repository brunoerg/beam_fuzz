defmodule BeamFuzz.CmpLogTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{CmpLog, Coverage, Engine, Mutator}
  alias BeamFuzz.CmpLog.Transform

  alias BeamFuzz.Test.{
    AsciiNumberCrashTarget,
    BenchParser,
    CleanTarget,
    LengthConstCrashTarget,
    MagicCrashTarget,
    RuntimeMagicCrashTarget
  }

  defmodule PaddedZeroMagicTarget do
    use BeamFuzz.Target,
      name: "test_padded_zero_magic",
      modules: [BenchParser],
      invariants: [:no_crash],
      auto_dictionary: false,
      max_input_bytes: 256

    @impl true
    def seeds, do: [:binary.copy(<<0>>, 170)]

    @impl true
    def run(input), do: BenchParser.decode_padded_magic(input)
  end

  defp compile_fixture(mod_name, transform?) do
    src = """
    defmodule #{inspect(mod_name)} do
      def cmp_ops(a, b) do
        {a == b, a === b, a != b, a !== b, a < b, a > b, a <= b, a >= b}
      end

      def guarded(x) when is_integer(x) and x == 42, do: :exact_42
      def guarded(x) when is_integer(x) and x > 10, do: :gt_10
      def guarded(_), do: :other

      def eval_order(pid) do
        left = fn ->
          send(pid, :left)
          10
        end

        right = fn ->
          send(pid, :right)
          20
        end

        left.() == right.()
      end

      def remote_calls(bin, key, map, list) do
        {
          :binary.match(bin, "XYZ"),
          :binary.matches(bin, "A"),
          :string.prefix(bin, "PRE"),
          :lists.member(key, list),
          :maps.find(key, map),
          :maps.get(key, map, :missing),
          String.starts_with?(bin, "HE"),
          String.ends_with?(bin, "LO"),
          String.contains?(bin, "ELL")
        }
      end

      def case_lits(bin) do
        case bin do
          <<"MAGIC", rest::binary>> -> {:magic, byte_size(rest)}
          <<"NOPE", _::binary>> -> :nope
          _ -> :other
        end
      end

      def case_ints(n) do
        case n do
          100 -> :hundred
          -5 -> :neg_five
          _ -> :other
        end
      end

      def head_dispatch(<<"HDR", rest::binary>>), do: {:hdr, byte_size(rest)}
      def head_dispatch(<<0xAA, 0xBB, _::binary>>), do: :aabb
      def head_dispatch(_), do: :miss

      def partial_head(1), do: :one
      def partial_head(2), do: :two
    end
    """

    prev_debug = Code.get_compiler_option(:debug_info)
    Code.put_compiler_option(:debug_info, true)

    [{^mod_name, beam}] =
      try do
        Code.compile_string(src)
      after
        Code.put_compiler_option(:debug_info, prev_debug)
      end

    {:ok, {^mod_name, [{:debug_info, {:debug_info_v1, backend, data}}]}} =
      :beam_lib.chunks(beam, [:debug_info])

    {:ok, forms} = backend.debug_info(:erlang_v1, mod_name, data, [])
    forms = if transform?, do: Transform.transform_forms(forms), else: forms
    {:ok, ^mod_name, bin} = :compile.forms(forms, [:binary])
    :code.purge(mod_name)
    :code.delete(mod_name)
    {:module, ^mod_name} = :code.load_binary(mod_name, ~c"fixture.beam", bin)
    mod_name
  end

  test "Transform preserves exact semantics, guard safety, and operand evaluation order" do
    orig = compile_fixture(BeamFuzz.Test.CmpFixtureOrig, false)
    inst = compile_fixture(BeamFuzz.Test.CmpFixtureInst, true)

    on_exit(fn ->
      for mod <- [orig, inst] do
        :code.purge(mod)
        :code.delete(mod)
      end
    end)

    inputs = [0, 1, 1.0, -5, 10, 42, 100, "HELLO", "PREXYZ", "MAGIC123", "NOPE!", <<0, 1, 2>>]

    for a <- inputs, b <- inputs do
      assert orig.cmp_ops(a, b) == inst.cmp_ops(a, b)
    end

    for x <- inputs do
      assert orig.guarded(x) == inst.guarded(x)
      assert orig.case_lits(x) == inst.case_lits(x)
      assert orig.case_ints(x) == inst.case_ints(x)
      assert orig.head_dispatch(x) == inst.head_dispatch(x)
    end

    assert orig.partial_head(1) == inst.partial_head(1)
    assert orig.partial_head(2) == inst.partial_head(2)

    assert_raise FunctionClauseError, fn ->
      inst.partial_head(999)
    end

    map = %{"k1" => 1, "k2" => 2, 42 => :ok}
    list = ["k1", "HELLO", 42]

    for bin <- ["HELLO", "PREXYZ", "AAAXYZ", ""], key <- ["k1", "k3", 42, 0] do
      assert orig.remote_calls(bin, key, map, list) == inst.remote_calls(bin, key, map, list)
    end

    # Verify operand evaluation order and single evaluation
    parent = self()
    assert inst.eval_order(parent) == false
    assert_received :left
    assert_received :right
    refute_received :left
    refute_received :right

    # Verify CmpLog actually records pairs when enabled (including function-head literals)
    {_, pairs} =
      CmpLog.with_enabled(256, fn ->
        _ = inst.cmp_ops(123, 456)
        _ = inst.remote_calls("ABC", "k3", map, list)
        _ = inst.case_lits("ABC")
        _ = inst.case_ints(7)
        _ = inst.head_dispatch("ZZZZZZ")
      end)

    assert {123, 456} in pairs
    assert {"ABC", "XYZ"} in pairs
    assert {"ABC", "MAGIC"} in pairs
    assert {7, 100} in pairs
    assert {"ZZZ", "HDR"} in pairs
    assert {"ZZ", <<0xAA, 0xBB>>} in pairs
  end

  test "CmpLog works across spawned processes, bounds entries, and disables after raise" do
    CmpLog.ensure_started()
    refute CmpLog.enabled?()

    # Cross-process recording
    {:done, pairs} =
      CmpLog.with_enabled(5, fn ->
        task =
          Task.async(fn ->
            for i <- 1..20 do
              _ = CmpLog.cmp(:==, i, i + 100)
            end

            :done
          end)

        Task.await(task)
      end)

    refute CmpLog.enabled?()
    assert length(pairs) == 5

    # Disables even on exception
    assert_raise RuntimeError, "boom", fn ->
      CmpLog.with_enabled(16, fn ->
        _ = CmpLog.cmp(:==, "aa", "bb")
        raise "boom"
      end)
    end

    refute CmpLog.enabled?()
  end

  test "generate_candidates performs binary, ASCII, and big/little-endian integer replacements" do
    {cands1, torc1} =
      CmpLog.generate_candidates(<<"ABCD0000EF">>, [{<<"0000">>, <<"MAGIC">>}])

    assert "ABCDMAGICEF" in cands1
    assert "MAGIC" in torc1

    {cands2, _torc2} =
      CmpLog.generate_candidates(<<"LEN:15668">>, [{15_668, 31_337}])

    assert "LEN:31337" in cands2

    {cands3, _torc3} =
      CmpLog.generate_candidates(<<0x13, 0x37, 0x00, 0x20, 0x00, 0xF0>>, [
        {0x1337_0020, 0x1337_0042}
      ])

    assert <<0x13, 0x37, 0x00, 0x42, 0x00, 0xF0>> in cands3

    # Caps max_candidates and max_bytes
    {cands4, torc4} =
      CmpLog.generate_candidates(
        <<"00000000">>,
        Enum.map(1..50, fn i -> {<<"0">>, <<"XXXX", i>>} end),
        max_candidates: 10,
        max_torc: 5,
        max_bytes: 8
      )

    assert length(cands4) <= 10
    assert length(torc4) <= 5
    assert Enum.all?(cands4, &(byte_size(&1) <= 8))
  end

  test "Mutator supports :torc_dictionary and :dict_torc" do
    rng = Mutator.seed_rng(808)

    {out, :dict_torc, tok, _rng} =
      Mutator.mutate_one(<<"hello">>, rng,
        torc_dictionary: {<<"TORC_TOK">>},
        op_weights: [dict_torc: 1]
      )

    assert tok == "TORC_TOK"
    assert String.contains?(out, "TORC_TOK")
  end

  @tag :tmp_dir
  test "cmplog: true solves runtime-built magic, length constant, and ASCII targets rapidly", %{
    tmp_dir: tmp_dir
  } do
    for {target, name} <- [
          {RuntimeMagicCrashTarget, "runtime"},
          {LengthConstCrashTarget, "length"},
          {AsciiNumberCrashTarget, "ascii"}
        ] do
      assert {:crashes, [summary]} =
               Engine.run([target],
                 cmplog: true,
                 max_runs: 5_000,
                 time_ms: 0,
                 seed: 1,
                 corpus_dir: Path.join(tmp_dir, "c_#{name}"),
                 crashes_dir: Path.join(tmp_dir, "cr_#{name}"),
                 status_interval_ms: 0,
                 io: false
               )

      assert [_crash | _] = summary.crashes
      assert summary.cmplog_execs > 0
      assert summary.cmplog_finds > 0
    end

    # CleanTarget with cmplog: true and check_atoms: true must not leak atoms
    assert {:ok, [clean_sum]} =
             Engine.run([CleanTarget],
               cmplog: true,
               check_atoms: true,
               max_runs: 500,
               time_ms: 0,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "c_clean"),
               crashes_dir: Path.join(tmp_dir, "cr_clean"),
               status_interval_ms: 0,
               io: false
             )

    assert clean_sum.crashes == []
    assert clean_sum.cmplog_execs > 0

    # Re-instrumenting with cmplog: false removes CmpLog instrumentation
    assert :ok == Coverage.instrument!([BenchParser], cmplog: false)
    refute Coverage.cmplog_instrumented?(BenchParser)
  end

  test "CmpLog.colorize/5 preserves constrained bytes, randomizes unconstrained bytes, and is deterministic" do
    input = <<"KEEP", 0, 0, 0, 0, 0, 0, 0, 0>>

    eval_fun = fn cand, count ->
      if binary_part(cand, 0, 4) == "KEEP" do
        {:same_path, count + 1}
      else
        {:different_path, count + 1}
      end
    end

    {c1, _rng1, steps1} =
      CmpLog.colorize(input, Mutator.seed_rng(42), 0, eval_fun, max_steps: 32)

    {c2, _rng2, steps2} =
      CmpLog.colorize(input, Mutator.seed_rng(42), 0, eval_fun, max_steps: 32)

    assert c1 == c2
    assert steps1 == steps2
    assert steps1 <= 32
    assert binary_part(c1, 0, 4) == "KEEP"
    tail = binary_part(c1, 4, 8)
    refute tail == <<0, 0, 0, 0, 0, 0, 0, 0>>
    # Every byte in the unconstrained tail changed from 0x00
    assert Enum.all?(:binary.bin_to_list(tail), &(&1 != 0))
  end

  @tag :tmp_dir
  test "colorization cracks a padded repeated-zero runtime magic target and function-head logging accelerates FUZZ",
       %{tmp_dir: tmp_dir} do
    # Offset 160 exceeds cmplog_max_candidates (128); colorization disambiguates the zeros immediately.
    assert {:crashes, [padded_sum]} =
             Engine.run([PaddedZeroMagicTarget],
               cmplog: true,
               cmplog_colorize: true,
               max_runs: 1_000,
               time_ms: 0,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "c_pad"),
               crashes_dir: Path.join(tmp_dir, "cr_pad"),
               status_interval_ms: 0,
               io: false
             )

    assert [crash] = padded_sum.crashes
    assert crash.execs_at_crash < 100

    # Function-head + prefix-slice logging solves F -> FU -> FUZ -> FUZZ rapidly with cmplog: true
    assert {:crashes, [magic_sum]} =
             Engine.run([MagicCrashTarget],
               cmplog: true,
               max_runs: 1_000,
               time_ms: 0,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "c_magic"),
               crashes_dir: Path.join(tmp_dir, "cr_magic"),
               status_interval_ms: 0,
               io: false
             )

    assert [magic_crash] = magic_sum.crashes
    assert magic_crash.input == "FUZZ"
    assert magic_crash.execs_at_crash < 200
  end
end
