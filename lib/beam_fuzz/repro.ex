defmodule BeamFuzz.Repro do
  @moduledoc """
  Crash reproducer replay, stacktrace formatting, and optional re-minimization.
  """

  alias BeamFuzz.{Corpus, CrashSig, Minimizer, Oracle, Target}

  @doc """
  Replays one or more binary files (or directories containing `*.bin` files)
  against `target`.

  ## Options

    * `:check_atoms` — enforce `:no_atom_leak` invariant (default `true`).
    * `:minimize` — when `true`, shrinks any failing input in place via
      `BeamFuzz.Minimizer` (default `false`).
    * `:crashes_dir` — default directory used when `paths` is empty
      (default `BeamFuzz.Corpus.default_crashes_dir/0`).
  """
  @spec replay(module(), [Path.t()], keyword()) :: map()
  def replay(target, paths \\ [], opts \\ []) when is_atom(target) and is_list(paths) do
    check_atoms? = Keyword.get(opts, :check_atoms, true)
    minimize? = Keyword.get(opts, :minimize, false)
    crashes_dir = Keyword.get_lazy(opts, :crashes_dir, &Corpus.default_crashes_dir/0)

    Target.warmup(target)

    # Warm one seed so lazy constant/module atoms are loaded before atom checks.
    case Target.seeds(target) do
      [seed | _] -> _ = Oracle.check(target, seed, check_atoms: false)
      [] -> :ok
    end

    target_name = Target.name(target)

    effective_paths =
      case paths do
        [] -> [Corpus.target_dir(crashes_dir, target_name)]
        list -> list
      end

    files = expand_files(effective_paths)

    results =
      Enum.map(files, fn path ->
        bin = File.read!(path)

        case Oracle.check(target, bin, check_atoms: check_atoms?) do
          :ok ->
            %{
              path: path,
              status: :ok,
              byte_size: byte_size(bin),
              minimized_size: nil,
              reason: nil,
              hex_preview: hex_preview(bin)
            }

          {:fail, reason} ->
            {final_bin, min_size} =
              if minimize? do
                sig = CrashSig.of(reason)

                shrunk =
                  Minimizer.minimize(bin, fn cand ->
                    case Oracle.check(target, cand, check_atoms: check_atoms?) do
                      {:fail, cand_reason} -> CrashSig.of(cand_reason) == sig
                      :ok -> false
                    end
                  end)

                if byte_size(shrunk) < byte_size(bin) do
                  File.write!(path, shrunk)
                end

                {shrunk, byte_size(shrunk)}
              else
                {bin, nil}
              end

            %{
              path: path,
              status: :fail,
              byte_size: byte_size(bin),
              minimized_size: min_size,
              reason: reason,
              hex_preview: hex_preview(final_bin)
            }
        end
      end)

    passed = Enum.count(results, &(&1.status == :ok))
    failed = Enum.count(results, &(&1.status == :fail))

    %{
      target: target,
      target_name: target_name,
      files_checked: length(results),
      passed: passed,
      failed: failed,
      results: results
    }
  end

  @doc "Formats a replay report into human-readable lines with full crash traces."
  @spec format(map()) :: String.t()
  def format(%{files_checked: 0, target_name: name}) do
    "No crash/input files found for target #{name}."
  end

  def format(%{target_name: name, results: results, passed: passed, failed: failed}) do
    entries = Enum.map(results, &format_entry/1)

    footer =
      if failed == 0 do
        "\nOK: #{passed}/#{passed} input(s) passed for #{name}."
      else
        "\nFAILED: #{failed}/#{passed + failed} input(s) failed for #{name}."
      end

    Enum.join(entries, "\n\n") <> "\n" <> footer
  end

  defp format_entry(%{status: :ok, path: path, byte_size: size}) do
    "[PASS] #{path} (#{size}B)"
  end

  defp format_entry(%{
         status: :fail,
         path: path,
         byte_size: size,
         minimized_size: min_size,
         reason: reason,
         hex_preview: hex
       }) do
    size_str =
      if min_size != nil and min_size < size do
        "#{size}B -> minimized #{min_size}B"
      else
        "#{size}B"
      end

    header = "[FAIL] #{path} (#{size_str})\n  hex: #{hex}"
    detail = format_reason(reason)
    header <> "\n" <> detail
  end

  defp format_reason({:crash, kind, reason, stacktrace}) when is_list(stacktrace) do
    formatted =
      Exception.format(kind, reason, stacktrace)
      |> String.split("\n")
      |> Enum.map_join("\n", &("  " <> &1))

    formatted
  end

  defp format_reason(reason) do
    "  reason: #{inspect(reason, pretty: true, limit: 20)}"
  end

  defp expand_files(paths) do
    paths
    |> Enum.flat_map(fn path ->
      cond do
        File.regular?(path) ->
          [path]

        File.dir?(path) ->
          path
          |> File.ls!()
          |> Enum.filter(&String.ends_with?(&1, ".bin"))
          |> Enum.sort()
          |> Enum.map(&Path.join(path, &1))

        true ->
          Path.wildcard(path) |> Enum.filter(&File.regular?/1) |> Enum.sort()
      end
    end)
    |> Enum.uniq()
  end

  defp hex_preview(bin) do
    slice = binary_part(bin, 0, min(byte_size(bin), 128))
    Base.encode16(slice, case: :lower)
  end
end
