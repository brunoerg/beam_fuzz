defmodule BeamFuzz.Target do
  @moduledoc """
  Behaviour and DSL for defining a `BeamFuzz` fuzz target.

  ## Example

      defmodule MyApp.Fuzz.Frame do
        use BeamFuzz.Target,
          name: "frame",
          modules: [MyApp.Frame, MyApp.Codec],
          invariants: [
            :no_crash,
            :no_atom_leak,
            {:reductions, floor: 50_000, per_byte: 500}
          ],
          dictionary: [<<0xDE, 0xAD, 0xBE, 0xEF>>],
          max_input_bytes: 16_384

        @impl true
        def seeds do
          [<<>>, <<0xDE, 0xAD, 0xBE, 0xEF, 0, 0>>]
        end

        @impl true
        def run(input) do
          case MyApp.Frame.decode(input) do
            {:ok, _frame, _rest} -> :ok
            {:error, _reason} -> :ok
            other -> {:fail, {:unexpected_return, other}}
          end
        end
      end

  ## Return value of `run/1`

  Returning `{:fail, reason}` signals an invariant violation. Any other return
  value (such as `:ok`, `{:ok, _}`, or `{:error, _}`) is treated as a passing
  execution, provided none of the configured BEAM invariants (crash, atom leak,
  reduction budget, memory budget) are violated.
  """

  alias BeamFuzz.{Oracle, TermMutator}

  @default_invariants [
    :no_crash,
    :no_atom_leak,
    {:reductions, floor: 50_000, per_byte: 500}
  ]

  @default_max_input_bytes 65_536
  @default_repair_rate 0.25
  @default_custom_mutate_rate 0.5

  @doc "Short filesystem-safe name for this target (used for corpus and crash directories)."
  @callback name() :: String.t()

  @doc "List of BEAM modules to instrument with OTP native `:line_coverage`."
  @callback modules() :: [module()]

  @doc "Initial seed binaries used to bootstrap the corpus."
  @callback seeds() :: [binary()]

  @doc """
  Executes the target on `input`. Return `{:fail, reason}` to signal a failure;
  any other return value passes unless an invariant triggers.
  """
  @callback run(binary()) :: any()

  @doc "List of `BeamFuzz.Oracle` invariants enforced on every execution."
  @callback invariants() :: [Oracle.invariant()]

  @doc "Optional list of domain-specific byte tokens injected by the mutator."
  @callback dictionary() :: [binary()]

  @doc "Whether to auto-extract literal dictionary tokens from target BEAM bytecode (default `true`)."
  @callback auto_dictionary?() :: boolean()

  @doc "Maximum byte length of mutated inputs generated for this target."
  @callback max_input_bytes() :: pos_integer()

  @doc "Optional post-mutation hook (e.g. to fix length prefixes or checksums)."
  @callback repair(binary()) :: binary()

  @doc "Probability in `0.0..1.0` with which `repair/1` is applied after mutation."
  @callback repair_rate() :: float()

  @doc "Input format for structure-aware mutation (`:binary` default, or `:etf` for `BeamFuzz.TermMutator`)."
  @callback input_format() :: :binary | :etf

  @doc "Optional custom structure-aware mutator `(input, seed, max_bytes) :: binary()`."
  @callback mutate(binary(), non_neg_integer(), pos_integer()) :: binary()

  @doc "Probability in `0.0..1.0` with which custom/term mutation is chosen (default `0.5` when defined)."
  @callback custom_mutate_rate() :: float()

  @doc "Optional custom structure-aware crossover `(a, b, seed) :: binary()`."
  @callback crossover(binary(), binary(), non_neg_integer()) :: binary()

  @doc "Optional one-time warm-up called before atom-count invariant checks begin."
  @callback warmup() :: any()

  @optional_callbacks [
    name: 0,
    invariants: 0,
    dictionary: 0,
    auto_dictionary?: 0,
    max_input_bytes: 0,
    repair: 1,
    repair_rate: 0,
    input_format: 0,
    mutate: 3,
    custom_mutate_rate: 0,
    crossover: 3,
    warmup: 0
  ]

  defmacro __using__(opts) do
    quote bind_quoted: [
            opts: opts,
            default_invariants: @default_invariants,
            default_max_input_bytes: @default_max_input_bytes,
            default_repair_rate: @default_repair_rate
          ] do
      @behaviour BeamFuzz.Target

      @beam_fuzz_name BeamFuzz.Target.normalize_name(Keyword.get(opts, :name), __MODULE__)
      @beam_fuzz_modules Keyword.get(opts, :modules, [])
      @beam_fuzz_invariants Keyword.get(opts, :invariants, default_invariants)
      @beam_fuzz_dictionary Keyword.get(opts, :dictionary, [])
      @beam_fuzz_auto_dictionary Keyword.get(opts, :auto_dictionary, true)
      @beam_fuzz_max_input_bytes Keyword.get(opts, :max_input_bytes, default_max_input_bytes)
      @beam_fuzz_repair_rate Keyword.get(opts, :repair_rate, default_repair_rate)
      @beam_fuzz_input_format Keyword.get(opts, :input_format, :binary)
      @beam_fuzz_custom_mutate_rate Keyword.get(opts, :custom_mutate_rate)

      @impl BeamFuzz.Target
      def name, do: @beam_fuzz_name

      @impl BeamFuzz.Target
      def modules, do: @beam_fuzz_modules

      @impl BeamFuzz.Target
      def invariants, do: @beam_fuzz_invariants

      @impl BeamFuzz.Target
      def dictionary, do: @beam_fuzz_dictionary

      @impl BeamFuzz.Target
      def auto_dictionary?, do: @beam_fuzz_auto_dictionary

      @impl BeamFuzz.Target
      def max_input_bytes, do: @beam_fuzz_max_input_bytes

      @impl BeamFuzz.Target
      def repair_rate, do: @beam_fuzz_repair_rate

      @impl BeamFuzz.Target
      def input_format, do: @beam_fuzz_input_format

      if @beam_fuzz_custom_mutate_rate != nil do
        @impl BeamFuzz.Target
        def custom_mutate_rate, do: @beam_fuzz_custom_mutate_rate

        defoverridable custom_mutate_rate: 0
      end

      @impl BeamFuzz.Target
      def warmup, do: :ok

      defoverridable name: 0,
                     modules: 0,
                     invariants: 0,
                     dictionary: 0,
                     auto_dictionary?: 0,
                     max_input_bytes: 0,
                     repair_rate: 0,
                     input_format: 0,
                     warmup: 0
    end
  end

  @doc "Normalizes an optional target name (`nil`, atom, or binary) into a string."
  @spec normalize_name(nil | atom() | String.t(), module()) :: String.t()
  def normalize_name(nil, mod), do: default_name(mod)
  def normalize_name(atom, _mod) when is_atom(atom), do: Atom.to_string(atom)
  def normalize_name(str, _mod) when is_binary(str), do: str

  @doc "Returns the default filesystem-safe name derived from a target module."
  @spec default_name(module()) :: String.t()
  def default_name(mod) when is_atom(mod) do
    mod
    |> Module.split()
    |> List.last()
    |> Macro.underscore()
  end

  @doc "Returns the normalized string name of `target`."
  @spec name(module()) :: String.t()
  def name(target) when is_atom(target) do
    if exported?(target, :name, 0) do
      case target.name() do
        atom when is_atom(atom) -> Atom.to_string(atom)
        str when is_binary(str) -> str
      end
    else
      default_name(target)
    end
  end

  @doc "Returns the list of modules to instrument for `target`."
  @spec modules(module()) :: [module()]
  def modules(target) when is_atom(target), do: target.modules()

  @doc "Returns the seed binaries for `target`."
  @spec seeds(module()) :: [binary()]
  def seeds(target) when is_atom(target), do: target.seeds()

  @doc "Returns the configured invariants for `target`."
  @spec invariants(module()) :: [Oracle.invariant()]
  def invariants(target) when is_atom(target) do
    if exported?(target, :invariants, 0),
      do: target.invariants(),
      else: @default_invariants
  end

  @doc "Returns the dictionary tokens for `target`."
  @spec dictionary(module()) :: [binary()]
  def dictionary(target) when is_atom(target) do
    if exported?(target, :dictionary, 0), do: target.dictionary(), else: []
  end

  @doc "Returns `true` if automatic BEAM bytecode dictionary extraction is enabled for `target`."
  @spec auto_dictionary?(module()) :: boolean()
  def auto_dictionary?(target) when is_atom(target) do
    if exported?(target, :auto_dictionary?, 0),
      do: target.auto_dictionary?(),
      else: true
  end

  @doc "Returns the maximum mutated input size in bytes for `target`."
  @spec max_input_bytes(module()) :: pos_integer()
  def max_input_bytes(target) when is_atom(target) do
    if exported?(target, :max_input_bytes, 0),
      do: target.max_input_bytes(),
      else: @default_max_input_bytes
  end

  @doc "Returns `&target.repair/1` if implemented, or `nil`."
  @spec repair_fun(module()) :: (binary() -> binary()) | nil
  def repair_fun(target) when is_atom(target) do
    if exported?(target, :repair, 1), do: &target.repair/1, else: nil
  end

  @doc "Returns the repair application rate for `target`."
  @spec repair_rate(module()) :: float()
  def repair_rate(target) when is_atom(target) do
    if exported?(target, :repair_rate, 0),
      do: target.repair_rate(),
      else: @default_repair_rate
  end

  @doc "Returns the declared input format (`:binary` or `:etf`) for `target`."
  @spec input_format(module()) :: :binary | :etf
  def input_format(target) when is_atom(target) do
    if exported?(target, :input_format, 0),
      do: target.input_format(),
      else: :binary
  end

  @doc """
  Returns the custom mutator function `(binary, seed, max_bytes -> binary)` for
  `target` if `mutate/3` is exported or `input_format: :etf` is configured,
  otherwise `nil`.
  """
  @spec custom_mutate_fun(module()) ::
          (binary(), non_neg_integer(), pos_integer() -> binary()) | nil
  def custom_mutate_fun(target) when is_atom(target) do
    cond do
      exported?(target, :mutate, 3) -> &target.mutate/3
      input_format(target) == :etf -> &TermMutator.mutate/3
      true -> nil
    end
  end

  @doc """
  Returns the custom mutation probability for `target` (`0.5` by default when a
  custom mutator or `:etf` input format is active, `0.0` otherwise).
  """
  @spec custom_mutate_rate(module()) :: float()
  def custom_mutate_rate(target) when is_atom(target) do
    cond do
      exported?(target, :custom_mutate_rate, 0) -> target.custom_mutate_rate()
      custom_mutate_fun(target) != nil -> @default_custom_mutate_rate
      true -> 0.0
    end
  end

  @doc """
  Returns the custom crossover function `(a, b, seed -> binary)` for `target` if
  `crossover/3` is exported or `input_format: :etf` is configured, otherwise `nil`.
  """
  @spec crossover_fun(module()) :: (binary(), binary(), non_neg_integer() -> binary()) | nil
  def crossover_fun(target) when is_atom(target) do
    cond do
      exported?(target, :crossover, 3) -> &target.crossover/3
      input_format(target) == :etf -> &TermMutator.crossover/3
      true -> nil
    end
  end

  @doc "Runs `target.warmup/0` and ensures all target modules are loaded."
  @spec warmup(module()) :: :ok
  def warmup(target) when is_atom(target) do
    Code.ensure_loaded!(target)
    Enum.each(modules(target), &Code.ensure_loaded!/1)
    if exported?(target, :warmup, 0), do: target.warmup()
    :ok
  end

  defp exported?(mod, fun, arity) do
    Code.ensure_loaded?(mod) and function_exported?(mod, fun, arity)
  end

  @doc "Returns `true` if `mod` implements the `BeamFuzz.Target` behaviour."
  @spec target?(module()) :: boolean()
  def target?(mod) when is_atom(mod) do
    if Code.ensure_loaded?(mod) do
      attrs = mod.module_info(:attributes)

      attrs
      |> Keyword.get_values(:behaviour)
      |> List.flatten()
      |> Enum.member?(__MODULE__)
    else
      false
    end
  end

  @doc """
  Discovers target modules.

  Checks:
  1. Explicitly required files (`paths:` option, or `"fuzz/**/*.exs"` if `fuzz/` exists).
  2. Application env `Application.get_env(:beam_fuzz, :targets, [])`.
  3. All loaded modules implementing `BeamFuzz.Target`.
  """
  @spec discover(keyword()) :: [module()]
  def discover(opts \\ []) do
    paths =
      case Keyword.get(opts, :paths) do
        nil ->
          if File.dir?("fuzz"), do: Path.wildcard("fuzz/**/*.exs"), else: []

        list when is_list(list) ->
          Enum.flat_map(list, &expand_path/1)

        path when is_binary(path) ->
          expand_path(path)
      end

    Enum.each(Enum.sort(paths), fn file ->
      Code.require_file(file)
    end)

    configured = Application.get_env(:beam_fuzz, :targets, [])

    loaded =
      :code.all_loaded()
      |> Enum.map(&elem(&1, 0))
      |> Enum.filter(&target?/1)

    compiled = discover_compiled_targets()

    (configured ++ loaded ++ compiled)
    |> Enum.uniq()
    |> Enum.filter(&target?/1)
    |> Enum.sort_by(&name/1)
  end

  defp discover_compiled_targets do
    if Code.ensure_loaded?(Mix.Project) and Process.whereis(Mix.ProjectStack) != nil and
         Mix.Project.get() != nil do
      ebin = Mix.Project.compile_path()

      if File.dir?(ebin) do
        ebin
        |> Path.join("*.beam")
        |> Path.wildcard()
        |> Enum.flat_map(&beam_target_module/1)
      else
        []
      end
    else
      []
    end
  end

  defp beam_target_module(beam_path) do
    case :beam_lib.chunks(String.to_charlist(beam_path), [:attributes]) do
      {:ok, {mod, [attributes: attrs]}} ->
        behaviours =
          attrs
          |> Keyword.get_values(:behaviour)
          |> List.flatten()

        if __MODULE__ in behaviours, do: [mod], else: []

      _ ->
        []
    end
  end

  @doc """
  Resolves CLI target arguments (either full module names like `MyApp.Fuzz.Parser`
  or short target names like `parser`) against discovered targets.
  """
  @spec resolve([String.t()], keyword()) :: {:ok, [module()]} | {:error, String.t()}
  def resolve([], opts) do
    case discover(opts) do
      [] ->
        {:error,
         "No BeamFuzz.Target modules found. Pass a target module name, put target files in fuzz/*.exs, or pass --require <path>."}

      targets ->
        {:ok, targets}
    end
  end

  def resolve(args, opts) when is_list(args) do
    discovered = discover(opts)

    Enum.reduce_while(args, {:ok, []}, fn arg, {:ok, acc} ->
      case resolve_one(arg, discovered) do
        {:ok, mod} -> {:cont, {:ok, [mod | acc]}}
        {:error, msg} -> {:halt, {:error, msg}}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, list |> Enum.reverse() |> Enum.uniq()}
      err -> err
    end
  end

  defp resolve_one(arg, discovered) do
    by_name = Enum.find(discovered, fn mod -> name(mod) == arg end)

    cond do
      by_name != nil ->
        {:ok, by_name}

      true ->
        mod = Module.concat([arg])

        if target?(mod) do
          {:ok, mod}
        else
          available =
            case discovered do
              [] -> "none discovered"
              list -> Enum.map_join(list, ", ", &"#{name(&1)} (#{inspect(&1)})")
            end

          {:error, "Unknown fuzz target #{inspect(arg)}. Available targets: #{available}"}
        end
    end
  end

  defp expand_path(path) do
    cond do
      File.dir?(path) -> Path.wildcard(Path.join(path, "**/*.{ex,exs}"))
      File.regular?(path) -> [path]
      true -> Path.wildcard(path)
    end
  end
end
