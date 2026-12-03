defmodule BeamFuzz.TermMutatorTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Engine, Target, TermMutator}
  alias BeamFuzz.Test.BenchParser

  defmodule EtfDemoTarget do
    use BeamFuzz.Target,
      name: "test_etf_demo",
      modules: [BenchParser],
      invariants: [:no_crash, :no_atom_leak],
      input_format: :etf,
      custom_mutate_rate: 0.8,
      max_input_bytes: 2_048

    @impl true
    def seeds do
      [:erlang.term_to_binary(%{cmd: :user, level: 1, tags: ["a", "b"], extra: :admin})]
    end

    @impl true
    def warmup do
      _ = BenchParser.decode_etf_admin(<<"not_etf">>)
      :ok
    end

    @impl true
    def run(input), do: BenchParser.decode_etf_admin(input)
  end

  defmodule CustomMutatorTarget do
    use BeamFuzz.Target,
      name: "test_custom_mutator",
      modules: [BeamFuzz.Test.DemoParser],
      invariants: [:no_crash],
      custom_mutate_rate: 1.0,
      max_input_bytes: 64

    @impl true
    def seeds, do: [<<1, 0, 0>>, <<2, 0, 0>>]

    @impl true
    def mutate(bin, seed, max_bytes) do
      rng = BeamFuzz.Mutator.seed_rng(seed)
      {b, _} = BeamFuzz.Mutator.rand_range(rng, 0, 255)
      out = <<2, b, 0x55, bin::binary>>
      if byte_size(out) > max_bytes, do: binary_part(out, 0, max_bytes), else: out
    end

    @impl true
    def crossover(a, b, seed) do
      if rem(seed, 2) == 0, do: <<2, 0xAA, 0x55, a::binary>>, else: <<4, b::binary>>
    end

    @impl true
    def run(input), do: BeamFuzz.Test.DemoParser.decode(input)
  end

  test "TermMutator.mutate/3 is deterministic, stays within max_bytes, and never leaks atoms" do
    term = %{
      cmd: :hello,
      count: 42,
      ratio: 1.5,
      nested: {:ok, [1, 2, "abc", :world]},
      flags: %{a: 1, b: 2}
    }

    bin = :erlang.term_to_binary(term)

    # Warm up lazily loaded modules (e.g. BeamFuzz.Mutator, String, Integer) before sampling atom_count.
    Code.ensure_loaded!(BeamFuzz.Mutator)
    Enum.each(1..30, &TermMutator.mutate(bin, &1, 4_096))
    atoms_before = :erlang.system_info(:atom_count)

    # Same seed yields identical output
    assert TermMutator.mutate(bin, 12_345, 4_096) == TermMutator.mutate(bin, 12_345, 4_096)

    outputs =
      for seed <- 1..300 do
        TermMutator.mutate(bin, seed, 2_048)
      end

    atoms_after = :erlang.system_info(:atom_count)
    assert atoms_after == atoms_before
    assert Enum.all?(outputs, &(byte_size(&1) <= 2_048))
    assert Enum.any?(outputs, &(&1 != bin))

    # Most outputs remain valid safe ETF whose atoms are a subset of input atoms
    orig_atoms = term |> TermMutator.collect_atoms() |> Tuple.to_list() |> MapSet.new()

    decoded_ok =
      Enum.filter(outputs, fn out ->
        try do
          decoded = :erlang.binary_to_term(out, [:safe])
          out_atoms = decoded |> TermMutator.collect_atoms() |> Tuple.to_list() |> MapSet.new()
          assert MapSet.subset?(out_atoms, orig_atoms)
          true
        rescue
          ArgumentError -> false
        end
      end)

    assert length(decoded_ok) > 250
  end

  test "TermMutator falls back cleanly on invalid ETF bytes and tiny max_bytes" do
    invalid = <<"not valid etf bytes">>
    out = TermMutator.mutate(invalid, 77, 32)
    assert is_binary(out)
    assert byte_size(out) <= 32

    valid = :erlang.term_to_binary(%{key: :binary.copy(<<"X">>, 50)})
    tiny = TermMutator.mutate(valid, 88, 16)
    assert is_binary(tiny)
    assert byte_size(tiny) <= 16
  end

  test "TermMutator.crossover/3 splices subtrees deterministically and falls back on non-ETF" do
    a = :erlang.term_to_binary({:a, [1, 2, 3], %{k: 10}})
    b = :erlang.term_to_binary({:b, [9, 8], %{k: 99}})

    assert TermMutator.crossover(a, b, 42) == TermMutator.crossover(a, b, 42)
    res = TermMutator.crossover(a, b, 42)
    assert is_binary(res)
    _ = :erlang.binary_to_term(res, [:safe])

    fallback = TermMutator.crossover(<<"raw_a">>, <<"raw_b">>, 42)
    assert is_binary(fallback)
  end

  @tag :tmp_dir
  test "input_format: :etf target uses TermMutator automatically and solves ETF bug without atom leaks",
       %{tmp_dir: tmp_dir} do
    assert Target.input_format(EtfDemoTarget) == :etf
    assert Target.custom_mutate_fun(EtfDemoTarget) == (&TermMutator.mutate/3)
    assert Target.crossover_fun(EtfDemoTarget) == (&TermMutator.crossover/3)
    assert Target.custom_mutate_rate(EtfDemoTarget) == 0.8

    assert {:crashes, [summary]} =
             Engine.run([EtfDemoTarget],
               max_runs: 10_000,
               time_ms: 0,
               seed: 7,
               check_atoms: true,
               corpus_dir: Path.join(tmp_dir, "c_etf"),
               crashes_dir: Path.join(tmp_dir, "cr_etf"),
               status_interval_ms: 0,
               io: false
             )

    assert [crash] = summary.crashes
    assert {:crash, :error, %RuntimeError{message: "etf admin level crash"}, _} = crash.reason
    assert Map.has_key?(summary.op_stats, :custom_mutate)
  end

  @tag :tmp_dir
  test "custom mutate/3 and crossover/3 callbacks are invoked deterministically", %{
    tmp_dir: tmp_dir
  } do
    assert Target.custom_mutate_fun(CustomMutatorTarget) == (&CustomMutatorTarget.mutate/3)
    assert Target.crossover_fun(CustomMutatorTarget) == (&CustomMutatorTarget.crossover/3)
    assert Target.custom_mutate_rate(CustomMutatorTarget) == 1.0

    run = fn tag ->
      {:ok, [sum]} =
        Engine.run([CustomMutatorTarget],
          max_runs: 300,
          time_ms: 0,
          seed: 55,
          corpus_dir: Path.join(tmp_dir, "c_#{tag}"),
          crashes_dir: Path.join(tmp_dir, "cr_#{tag}"),
          status_interval_ms: 0,
          io: false
        )

      sum
    end

    s1 = run.(1)
    s2 = run.(2)
    assert s1.op_stats == s2.op_stats
    assert s1.features == s2.features
    assert Map.has_key?(s1.op_stats, :custom_mutate)
    assert Map.has_key?(s1.op_stats, :custom_crossover)
  end
end
