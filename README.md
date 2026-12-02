# BeamFuzz

Zero-dependency, pure-Elixir coverage-guided fuzzer powered by Erlang/OTP 27+
native JIT `:line_counters` and BEAM-specific security invariants.

## Why BeamFuzz?

- **Zero external dependencies** — pure Elixir + OTP stdlib/kernel. No Rust toolchain, no C NIFs, no `mix.exs` compiler changes.
- **Near-native JIT coverage & dynamic energy scheduling** — recompiles target BEAM modules in memory from `:debug_info` with `:line_coverage` under `:code.set_coverage_mode(:line_counters)`, driving 8 AFL/libFuzzer hit-count buckets (`1, 2, 3, 4–7, 8–15, 16–31, 32–127, 128+`), feature-level rarity, an AFL++-style favored set, execution-based recency, and fuzz-level energy decay.
- **AFL++/libFuzzer-inspired mutator** — weighted operator table with per-step evaluation (`exec_each_step` / `MutateDepth`), AFL block-length distributions, aligned splicing, `CopyPart`, 8/16/32/64-bit LE/BE arithmetic & interesting values, `ChangeASCIIInteger`, window shuffling, and opt-in MOpt-lite adaptive operator weights (`--adaptive-ops`).
- **Multi-pool dictionaries** — keeps manual (`dictionary:`), automatic BEAM bytecode (`LitT` + `:debug_info`), promoted persistent (`pdict`), and CmpLog TORC dictionaries in separate pools, zero-weighting empty pools and promoting tokens that yield new coverage.
- **Comparison feedback (`--cmplog`)** — opt-in Erlang abstract-forms instrumentation for function-body comparisons, stdlib binary/map/list matching calls, and `case` literals, powering a RedQueen-lite input-to-state replacement stage and short-lived TORC pool to crack runtime-constructed magic bytes, binary integers, and ASCII numbers.
- **Online corpus trimming & delta-debugging** — trims newly discovered corpus entries on first pick while preserving unique features, replaces existing entries when a strictly smaller input hits the same feature set (`reduce_inputs`), minimizes crash reproducers automatically, and compacts on-disk corpora via `mix fuzz.cmin`.
- **Structured, ETF & custom mutators** — supports LLVM `FuzzedDataProvider`-style typed parsing (`BeamFuzz.DataProvider`), custom `mutate/3` and `crossover/3` target callbacks, and built-in atom-safe Erlang External Term Format mutation (`input_format: :etf` via `BeamFuzz.TermMutator`).
- **BEAM-native security invariants** — catches not just crashes, but also:
  - Atom-table leaks (`:no_atom_leak`)
  - Algorithmic complexity / CPU DoS amplification (`{:reductions, floor: ..., per_byte: ...}`)
  - Process heap amplification (`{:memory, floor: ..., per_byte: ...}`)
  - Sub-binary retention leaks (`BeamFuzz.Oracle.pad_slice/2` + `check_detached/3`)
  - Streaming chunk-boundary bugs (`BeamFuzz.Oracle.deterministic_chunks/1`)
- **First-class ExUnit CI integration** — `use BeamFuzz.ExUnit` replays seeds, external `$FUZZ_CORPUS_DIR` corpora, checked-in regressions, and bounded deterministic mutations.

## Requirements

- Erlang/OTP 27+ (with JIT native coverage support, i.e. `:code.coverage_support() == true`)
- Elixir 1.18+

## Installation

Add `beam_fuzz` to your `mix.exs` dependencies for `:dev` and `:test`:

```elixir
def deps do
  [
    {:beam_fuzz, github: "brunoerg/beam_fuzz", only: [:dev, :test]}
  ]
end
```

## Defining a Fuzz Target

Create a file under `fuzz/` (e.g. `fuzz/parser_target.exs`) or in `test/support/`:

```elixir
defmodule MyApp.Fuzz.Parser do
  use BeamFuzz.Target,
    modules: [MyApp.Parser],
    invariants: [
      :no_crash,
      :no_atom_leak,
      {:reductions, floor: 50_000, per_byte: 500}
    ],
    dictionary: ["MAGIC", <<0x00, 0x01>>]

  @impl true
  def seeds do
    [<<>>, "MAGIC" <> <<0, 1, 2>>]
  end

  @impl true
  def run(input) do
    sliced = BeamFuzz.Oracle.pad_slice(input)

    case MyApp.Parser.decode(sliced) do
      {:ok, payload} -> BeamFuzz.Oracle.check_detached(payload, :payload)
      {:error, _reason} -> :ok
      other -> {:fail, {:unexpected_return, other}}
    end
  end
end
```

### Structure-Aware, ETF, and Custom Mutators

For targets that accept Erlang External Term Format binaries (`:erlang.binary_to_term(bin, [:safe])`), set `input_format: :etf` to automatically enable `BeamFuzz.TermMutator` (mutates integers, floats, binaries, lists, tuples, maps, and types while only ever reusing atoms already present in the input):

```elixir
defmodule MyApp.Fuzz.EtfProtocol do
  use BeamFuzz.Target,
    modules: [MyApp.Protocol],
    input_format: :etf,
    custom_mutate_rate: 0.7

  @impl true
  def seeds do
    [:erlang.term_to_binary(%{cmd: :ping, seq: 1, tags: ["v1"]})]
  end

  @impl true
  def run(input), do: MyApp.Protocol.handle(input)
end
```

You can also implement custom `mutate/3`, `crossover/3`, and `custom_mutate_rate/0` callbacks on any `BeamFuzz.Target` for domain-specific formats (seeds are derived from the engine's explicit RNG to preserve full determinism):

```elixir
@impl true
def mutate(input, seed, max_bytes) do
  rng = BeamFuzz.Mutator.seed_rng(seed)
  # Return a mutated binary <= max_bytes
end

@impl true
def crossover(input_a, input_b, seed) do
  # Combine two corpus entries deterministically
end
```

## CLI Usage

```bash
# Quick 5s fuzzing smoke test across discovered targets
mix fuzz

# Fuzz a specific target for 60 seconds and save coverage-increasing inputs
mix fuzz MyApp.Fuzz.Parser --time 60 --save-corpus

# Enable CmpLog (RedQueen-lite + TORC) to solve runtime magic/integer comparisons
mix fuzz parser --cmplog --time 60

# Enable MOpt-lite adaptive operator weight updates
mix fuzz parser --adaptive-ops --time 60

# Continuous fuzzing until crash or Ctrl+C (persists new inputs immediately)
mix fuzz parser --time 0 --save-corpus --corpus ../my-corpus

# Multi-core fuzzing across 4 OS BEAM workers sharing a synced corpus
mix fuzz parser --jobs 4 --time 60 --save-corpus --corpus ../my-corpus

# Replay saved crash reproducers with full stacktraces (optionally re-minimizing)
mix fuzz.repro parser
mix fuzz.repro parser tmp/fuzz_crashes/parser/crash-abc123.bin --minimize

# Generate a per-module line coverage report (text, LCOV, or HTML)
mix fuzz.cov parser --corpus ../my-corpus --uncovered
mix fuzz.cov parser --corpus ../my-corpus --format lcov --output lcov.info
mix fuzz.cov parser --corpus ../my-corpus --format html --output tmp/coverage.html

# Minimize an on-disk corpus via greedy set-cover
mix fuzz.cmin parser --corpus ../my-corpus
```

## Benchmarking

A deterministic multi-seed benchmark harness is included in `bench/mutation_bench.exs`:

```bash
MIX_ENV=test mix run bench/mutation_bench.exs
MIX_ENV=test mix run bench/mutation_bench.exs --cmplog
MIX_ENV=test mix run bench/mutation_bench.exs --adaptive-ops --seeds 1..10 --only clean,ascii_number
```

## ExUnit CI Integration

```elixir
defmodule MyApp.ParserFuzzTest do
  use ExUnit.Case, async: true

  use BeamFuzz.ExUnit,
    target: MyApp.Fuzz.Parser,
    mutations: 100
end
```

Set `FUZZ_CORPUS_DIR=/path/to/corpus` in CI to replay an external corpus repository without committing binary corpus blobs into your application repo.

## License

MIT — see [LICENSE](LICENSE).
