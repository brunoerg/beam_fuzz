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

  alias BeamFuzz.{Corpus, Engine, Minimizer, Oracle, Pool, Report, Repro}

  @doc """
  Runs a coverage-guided fuzzing campaign across one or more target modules.

  When `jobs: n` (`n > 1`) is passed, delegates to `BeamFuzz.Pool.run/2` to
  spawn `n` separate OS BEAM worker processes sharing a corpus directory.
  Otherwise runs in-process via `BeamFuzz.Engine.run/2`.
  """
  @spec run(module() | [module()], keyword()) :: {:ok, any()} | {:crashes, any()}
  def run(targets, opts \\ []) do
    list = List.wrap(targets)

    if Keyword.get(opts, :jobs, 1) > 1 do
      Pool.run(list, opts)
    else
      Engine.run(list, opts)
    end
  end

  @doc """
  Replays saved crash reproducer file(s) or directories against `target`.
  """
  @spec replay(module(), [Path.t()], keyword()) :: map()
  def replay(target, paths \\ [], opts \\ []) do
    Repro.replay(target, paths, opts)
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
