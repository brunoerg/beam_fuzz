# BeamFuzz

Zero-dependency, pure-Elixir coverage-guided fuzzer powered by Erlang/OTP 27+
native JIT `:line_counters` and BEAM-specific security invariants.

## Why BeamFuzz?

- **Zero external dependencies** — pure Elixir + OTP stdlib/kernel. No Rust toolchain, no C NIFs, no `mix.exs` compiler changes.
- **Near-native JIT coverage** — recompiles target BEAM modules in memory from their `:debug_info` chunks with `:line_coverage` under `:code.set_coverage_mode(:line_counters)`, driving AFL-style log2 hit-count buckets and energy-weighted corpus scheduling at tens to hundreds of thousands of executions per second.
- **Automatic BEAM bytecode dictionary** — extracts magic bytes, command strings, binary pattern prefixes, and integer constants directly from target `.beam` `LitT` chunks and `:debug_info` forms with zero manual configuration.
- **Structured & stateful fuzzing (`BeamFuzz.DataProvider`)** — LLVM `FuzzedDataProvider`-style typed consumer for fuzzing stateful protocols, GenServers, and multi-step API sequences.
- **BEAM-native security invariants** — catches not just crashes, but also:
  - Atom-table leaks (`:no_atom_leak`)
  - Algorithmic complexity / CPU DoS amplification (`{:reductions, floor: ..., per_byte: ...}`)
  - Process heap amplification (`{:memory, floor: ..., per_byte: ...}`)
  - Sub-binary retention leaks (`BeamFuzz.Oracle.pad_slice/2` + `check_detached/3`)
  - Streaming chunk-boundary bugs (`BeamFuzz.Oracle.deterministic_chunks/1`)
- **Delta-debugging minimizer & corpus set-cover (`cmin`)** — shrinks crash reproducers automatically and compacts on-disk corpora while keeping 100% of covered lines.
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

## CLI Usage

```bash
# Quick 5s fuzzing smoke test across discovered targets
mix fuzz

# Fuzz a specific target for 60 seconds and save coverage-increasing inputs
mix fuzz MyApp.Fuzz.Parser --time 60 --save-corpus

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
