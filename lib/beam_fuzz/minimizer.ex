defmodule BeamFuzz.Minimizer do
  @moduledoc """
  Greedy delta-debugging minimizer for binary inputs.

  Given an input and a predicate `keep?.(bin) :: boolean()`, shrinks
  the input while preserving the property (crash reproduction or coverage
  features):

  1. Checks the empty binary `<<>>`.
  2. Repeatedly deletes chunks of decreasing size (`div(len, 2)` down to `1`).
  3. Optionally simplifies remaining non-zero bytes to `0x00` for readability.
  """

  @default_max_steps 2_000

  @doc """
  Minimizes `bin` while `fails?.(candidate)` continues returning `true`.

  ## Options

    * `:max_steps` — maximum predicate evaluations (default `2_000`).
    * `:zero_bytes` — whether to simplify non-zero bytes to `0x00` after
      shrinking length (default `true`).
  """
  @spec minimize(binary(), (binary() -> boolean()), keyword()) :: binary()
  def minimize(bin, fails?, opts \\ []) when is_binary(bin) and is_function(fails?, 1) do
    {result, _acc} =
      minimize_stateful(
        bin,
        nil,
        fn cand, acc -> {fails?.(cand), acc} end,
        opts
      )

    result
  end

  @doc """
  Stateful variant of `minimize/3` that threads an accumulator `acc` through
  every predicate evaluation.

  `step_fun.(candidate, acc)` must return:
    * `{true, acc2}` — candidate preserves the property; accept it.
    * `{false, acc2}` — candidate does not preserve the property; reject it.
    * `{:halt, acc2}` — stop minimizing immediately and return the best binary
      found so far alongside `acc2`.

  Supports the same options as `minimize/3` (`:max_steps`, `:zero_bytes`).
  """
  @spec minimize_stateful(
          binary(),
          acc,
          (binary(), acc -> {boolean() | :halt, acc}),
          keyword()
        ) :: {binary(), acc}
        when acc: var
  def minimize_stateful(bin, acc, step_fun, opts \\ [])
      when is_binary(bin) and is_function(step_fun, 2) do
    max_steps = Keyword.get(opts, :max_steps, @default_max_steps)
    zero_bytes? = Keyword.get(opts, :zero_bytes, true)

    cond do
      bin == <<>> or max_steps <= 0 ->
        {bin, acc}

      true ->
        case step_fun.(<<>>, acc) do
          {:halt, acc2} ->
            {bin, acc2}

          {true, acc2} ->
            {<<>>, acc2}

          {false, acc2} ->
            rem_steps = max_steps - 1

            if rem_steps <= 0 do
              {bin, acc2}
            else
              case shrink_chunks(
                     bin,
                     max(div(byte_size(bin), 2), 1),
                     acc2,
                     step_fun,
                     rem_steps
                   ) do
                {:halt, best, acc3} ->
                  {best, acc3}

                {:ok, shrunk, acc3, rem_steps2} ->
                  if zero_bytes? and rem_steps2 > 0 and byte_size(shrunk) > 0 do
                    case zero_pass(shrunk, 0, acc3, step_fun, rem_steps2) do
                      {:halt, best, acc4} -> {best, acc4}
                      {:ok, cleaned, acc4, _} -> {cleaned, acc4}
                    end
                  else
                    {shrunk, acc3}
                  end
              end
            end
        end
    end
  end

  defp shrink_chunks(bin, _chunk, acc, _step_fun, steps) when steps <= 0,
    do: {:ok, bin, acc, 0}

  defp shrink_chunks(bin, 0, acc, _step_fun, steps),
    do: {:ok, bin, acc, steps}

  defp shrink_chunks(bin, chunk, acc, step_fun, steps) do
    case delete_pass(bin, 0, chunk, acc, step_fun, false, steps) do
      {:halt, best, acc2} ->
        {:halt, best, acc2}

      {:ok, bin2, acc2, changed?, steps2} ->
        cond do
          steps2 <= 0 or byte_size(bin2) <= 1 ->
            {:ok, bin2, acc2, steps2}

          changed? ->
            next_chunk = min(chunk, max(div(byte_size(bin2), 2), 1))
            shrink_chunks(bin2, next_chunk, acc2, step_fun, steps2)

          chunk == 1 ->
            {:ok, bin2, acc2, steps2}

          true ->
            shrink_chunks(bin2, div(chunk, 2), acc2, step_fun, steps2)
        end
    end
  end

  defp delete_pass(bin, _offset, _chunk, acc, _step_fun, changed?, steps) when steps <= 0 do
    {:ok, bin, acc, changed?, 0}
  end

  defp delete_pass(bin, offset, chunk, acc, step_fun, changed?, steps) do
    len = byte_size(bin)

    if offset >= len do
      {:ok, bin, acc, changed?, steps}
    else
      del = min(chunk, len - offset)
      <<pre::binary-size(^offset), _::binary-size(^del), post::binary>> = bin
      cand = <<pre::binary, post::binary>>

      case step_fun.(cand, acc) do
        {:halt, acc2} ->
          {:halt, bin, acc2}

        {true, acc2} ->
          delete_pass(cand, offset, chunk, acc2, step_fun, true, steps - 1)

        {false, acc2} ->
          delete_pass(bin, offset + chunk, chunk, acc2, step_fun, changed?, steps - 1)
      end
    end
  end

  defp zero_pass(bin, _offset, acc, _step_fun, steps) when steps <= 0 do
    {:ok, bin, acc, 0}
  end

  defp zero_pass(bin, offset, acc, step_fun, steps) do
    if offset >= byte_size(bin) do
      {:ok, bin, acc, steps}
    else
      <<pre::binary-size(^offset), byte, post::binary>> = bin

      if byte == 0 do
        zero_pass(bin, offset + 1, acc, step_fun, steps)
      else
        cand = <<pre::binary, 0, post::binary>>

        case step_fun.(cand, acc) do
          {:halt, acc2} ->
            {:halt, bin, acc2}

          {true, acc2} ->
            zero_pass(cand, offset + 1, acc2, step_fun, steps - 1)

          {false, acc2} ->
            zero_pass(bin, offset + 1, acc2, step_fun, steps - 1)
        end
      end
    end
  end
end
