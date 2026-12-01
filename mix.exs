defmodule BeamFuzz.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/brunoerg/beam_fuzz"

  def project do
    [
      app: :beam_fuzz,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      source_url: @source_url
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    []
  end

  defp description do
    "Zero-dependency, pure-Elixir coverage-guided fuzzer powered by OTP 27/28 native JIT :line_counters and BEAM security oracles."
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      files: ~w(lib .formatter.exs mix.exs README.md LICENSE)
    ]
  end
end
