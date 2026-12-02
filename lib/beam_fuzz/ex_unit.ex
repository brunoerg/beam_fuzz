defmodule BeamFuzz.ExUnit do
  @moduledoc """
  ExUnit helper for replaying fuzz seeds, external corpora, crash regressions,
  and bounded deterministic mutation checks in CI.

  ## Usage

      defmodule MyApp.ParserFuzzTest do
        use ExUnit.Case, async: true

        use BeamFuzz.ExUnit,
          target: MyApp.Fuzz.Parser,
          mutations: 100
      end

  ## Options

    * `:target` (required) — a `BeamFuzz.Target` module.
    * `:mutations` — number of deterministic mutated inputs to evaluate per test
      run (default `50`; set `0` to disable).
    * `:seed` — integer seed for the mutation pass (default `42`, or `$FUZZ_SEED`).
    * `:corpus_dir` — optional corpus directory override (defaults to `$FUZZ_CORPUS_DIR`
      when set; skipped if unset or directory doesn't exist).
    * `:regressions_dir` — optional directory of checked-in regression `.bin` files
      to always replay.
    * `:check_atoms` — whether to enforce `:no_atom_leak` inside ExUnit (default
      `false` because `async: true` tests can lazily load modules concurrently;
      set `true` inside an `async: false` test module).
  """

  defmacro __using__(opts) do
    quote bind_quoted: [opts: opts] do
      @beam_fuzz_target Keyword.fetch!(opts, :target)
      @beam_fuzz_mutations Keyword.get(opts, :mutations, 50)
      @beam_fuzz_seed Keyword.get(opts, :seed, 42)
      @beam_fuzz_corpus_dir Keyword.get(opts, :corpus_dir)
      @beam_fuzz_regressions_dir Keyword.get(opts, :regressions_dir)
      @beam_fuzz_check_atoms Keyword.get(opts, :check_atoms, false)

      @beam_fuzz_target_name BeamFuzz.Target.name(@beam_fuzz_target)

      test "[BeamFuzz] #{@beam_fuzz_target_name} seeds pass all invariants" do
        BeamFuzz.Target.warmup(@beam_fuzz_target)
        seeds = BeamFuzz.Target.seeds(@beam_fuzz_target)
        assert [_ | _] = seeds

        for {seed, idx} <- Enum.with_index(seeds) do
          assert :ok ==
                   BeamFuzz.Oracle.check(@beam_fuzz_target, seed,
                     check_atoms: @beam_fuzz_check_atoms
                   ),
                 "seed ##{idx} (#{byte_size(seed)}B) failed for #{@beam_fuzz_target_name}"
        end
      end

      test "[BeamFuzz] #{@beam_fuzz_target_name} corpus and regressions replay cleanly" do
        BeamFuzz.Target.warmup(@beam_fuzz_target)

        corpus_dir = @beam_fuzz_corpus_dir || System.get_env("FUZZ_CORPUS_DIR")

        corpus_files =
          if is_binary(corpus_dir) and corpus_dir != "" do
            BeamFuzz.Corpus.load_with_paths(corpus_dir, @beam_fuzz_target)
          else
            []
          end

        regression_files =
          if is_binary(@beam_fuzz_regressions_dir) and File.dir?(@beam_fuzz_regressions_dir) do
            @beam_fuzz_regressions_dir
            |> File.ls!()
            |> Enum.filter(&String.ends_with?(&1, ".bin"))
            |> Enum.sort()
            |> Enum.map(fn file ->
              path = Path.join(@beam_fuzz_regressions_dir, file)
              {path, File.read!(path)}
            end)
          else
            []
          end

        for {path, bin} <- corpus_files ++ regression_files do
          assert :ok ==
                   BeamFuzz.Oracle.check(@beam_fuzz_target, bin,
                     check_atoms: @beam_fuzz_check_atoms
                   ),
                 "reproducer #{path} (#{byte_size(bin)}B) failed for #{@beam_fuzz_target_name}"
        end
      end

      if @beam_fuzz_mutations > 0 do
        test "[BeamFuzz] #{@beam_fuzz_target_name} survives #{@beam_fuzz_mutations} deterministic mutations" do
          BeamFuzz.Target.warmup(@beam_fuzz_target)

          seed_int =
            case System.get_env("FUZZ_SEED") do
              nil -> @beam_fuzz_seed
              str -> String.to_integer(str)
            end

          seeds =
            case BeamFuzz.Target.seeds(@beam_fuzz_target) do
              [] -> [<<>>]
              list -> list
            end

          corpus_tuple = List.to_tuple(seeds)
          dict_tuple = List.to_tuple(BeamFuzz.Target.dictionary(@beam_fuzz_target))
          max_bytes = BeamFuzz.Target.max_input_bytes(@beam_fuzz_target)
          repair = BeamFuzz.Target.repair_fun(@beam_fuzz_target)
          repair_rate = BeamFuzz.Target.repair_rate(@beam_fuzz_target)
          custom_mutate = BeamFuzz.Target.custom_mutate_fun(@beam_fuzz_target)
          custom_rate = BeamFuzz.Target.custom_mutate_rate(@beam_fuzz_target)
          crossover = BeamFuzz.Target.crossover_fun(@beam_fuzz_target)

          rng = BeamFuzz.Mutator.seed_rng(seed_int)

          Enum.reduce(1..@beam_fuzz_mutations, rng, fn iter, r ->
            {idx, r} = :rand.uniform_s(tuple_size(corpus_tuple), r)
            base = elem(corpus_tuple, idx - 1)

            {cand, r} =
              BeamFuzz.ExUnit.mutate_candidate(base, r,
                corpus: corpus_tuple,
                dictionary: dict_tuple,
                max_bytes: max_bytes,
                repair: repair,
                repair_rate: repair_rate,
                custom_mutate: custom_mutate,
                custom_mutate_rate: custom_rate,
                crossover: crossover
              )

            assert :ok ==
                     BeamFuzz.Oracle.check(@beam_fuzz_target, cand,
                       check_atoms: @beam_fuzz_check_atoms
                     ),
                   "mutation ##{iter} (seed=#{seed_int}, #{byte_size(cand)}B) failed for #{@beam_fuzz_target_name}"

            r
          end)
        end
      end
    end
  end

  @doc false
  @spec mutate_candidate(binary(), :rand.state(), keyword()) :: {binary(), :rand.state()}
  def mutate_candidate(base, rng, opts) do
    corpus = Keyword.fetch!(opts, :corpus)
    dict = Keyword.fetch!(opts, :dictionary)
    max_bytes = Keyword.fetch!(opts, :max_bytes)
    repair = Keyword.get(opts, :repair)
    repair_rate = Keyword.get(opts, :repair_rate, 0.25)
    custom_mutate = Keyword.get(opts, :custom_mutate)
    custom_rate = Keyword.get(opts, :custom_mutate_rate, 0.0)
    crossover = Keyword.get(opts, :crossover)

    use_custom? =
      if custom_mutate != nil and custom_rate > 0.0 do
        {roll, rng2} = :rand.uniform_s(rng)
        {roll <= custom_rate, rng2}
      else
        {false, rng}
      end

    case use_custom? do
      {true, rng2} ->
        {do_xover?, rng2} =
          if crossover != nil and tuple_size(corpus) >= 2 do
            {xroll, r3} = BeamFuzz.Mutator.rand_range(rng2, 1, 5)
            {xroll == 1, r3}
          else
            {false, rng2}
          end

        {cand, rng3} =
          if do_xover? do
            {cidx, r3} = BeamFuzz.Mutator.rand_range(rng2, 0, tuple_size(corpus) - 1)
            {seed, r4} = :rand.uniform_s(0xFFFFFFFF, r3)
            {crossover.(base, elem(corpus, cidx), seed), r4}
          else
            {seed, r3} = :rand.uniform_s(0xFFFFFFFF, rng2)
            {custom_mutate.(base, seed, max_bytes), r3}
          end

        cand =
          if byte_size(cand) > max_bytes, do: binary_part(cand, 0, max_bytes), else: cand

        BeamFuzz.Mutator.maybe_repair(cand, repair, repair_rate, max_bytes, rng3)

      {false, rng2} ->
        BeamFuzz.Mutator.mutate(base, rng2,
          corpus: corpus,
          dictionary: dict,
          max_bytes: max_bytes,
          repair: repair,
          repair_rate: repair_rate
        )
    end
  end
end
