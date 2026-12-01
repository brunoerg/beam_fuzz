defmodule BeamFuzz do
  @moduledoc """
  Zero-dependency, pure-Elixir coverage-guided fuzzer powered by Erlang/OTP 27+
  native JIT `:line_counters` and BEAM-specific security invariants.

  ## Quick start

  Define a fuzz target by implementing `BeamFuzz.Target`:

      defmodule MyApp.Fuzz.Parser do
        use BeamFuzz.Target,
          modules: [MyApp.Parser],
          invariants: [
            :no_crash,
            :no_atom_leak,
            {:reductions, floor: 50_000, per_byte: 500}
          ]

        @impl true
        def seeds, do: [<<>>, <<0, 1, 2, 3>>]

        @impl true
        def run(input) do
          _ = MyApp.Parser.decode(input)
          :ok
        end
      end

  Then fuzz it from the CLI:

      mix fuzz MyApp.Fuzz.Parser --time 30 --save-corpus
      mix fuzz MyApp.Fuzz.Parser --time 0 --save-corpus   # continuous until Ctrl+C
      mix fuzz.cov MyApp.Fuzz.Parser --uncovered
      mix fuzz.cmin MyApp.Fuzz.Parser

  Or invoke programmatically via `BeamFuzz.run/2`, `BeamFuzz.check/3`,
  `BeamFuzz.coverage_report/2`, and `BeamFuzz.minimize_corpus/3`.
  """

  alias BeamFuzz.{Corpus, Engine, Minimizer, Oracle, Report}

  @doc """
  Runs a coverage-guided fuzzing campaign across one or more target modules.

  See `BeamFuzz.Engine.run/2` for all supported options.
  """
  @spec run(module() | [module()], keyword()) :: {:ok, [map()]} | {:crashes, [map()]}
  def run(targets, opts \\ []) do
    Engine.run(List.wrap(targets), opts)
  end

  @doc """
  Evaluates a single binary input against a target (or 1-arity function) under
  configured BEAM invariants.
  """
  @spec check(module() | (binary() -> any()), binary(), keyword()) :: :ok | {:fail, term()}
  def check(target, input, opts \\ []) do
    Oracle.check(target, input, opts)
  end

  @doc """
  Replays a target's seeds and corpus files to generate a per-module line
  coverage report.
  """
  @spec coverage_report(module(), keyword()) :: Report.t()
  def coverage_report(target, opts \\ []) do
    Report.collect(target, opts)
  end

  @doc """
  Minimizes a failing binary input via delta debugging while preserving the failure.
  """
  @spec minimize(binary(), (binary() -> boolean()), keyword()) :: binary()
  def minimize(input, fails?, opts \\ []) do
    Minimizer.minimize(input, fails?, opts)
  end

  @doc """
  Minimizes an on-disk corpus directory for `target` via greedy set-cover over
  covered source lines.
  """
  @spec minimize_corpus(module(), Path.t(), keyword()) :: map()
  def minimize_corpus(target, corpus_dir \\ Corpus.default_dir(), opts \\ []) do
    Corpus.minimize(target, corpus_dir, opts)
  end
end
