defmodule BeamFuzz.Minimizer do
  @moduledoc """
  Greedy delta-debugging minimizer for failing binary inputs.

  Given a failing input and a predicate `fails?.(bin) :: boolean()`, shrinks
  the input while preserving the failure:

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
    max_steps = Keyword.get(opts, :max_steps, @default_max_steps)
    zero_bytes? = Keyword.get(opts, :zero_bytes, true)

    cond do
      bin == <<>> ->
        <<>>

      fails?.(<<>>) ->
        <<>>

      true ->
        {shrunk, rem_steps} =
          shrink_chunks(bin, max(div(byte_size(bin), 2), 1), fails?, max_steps)

        if zero_bytes? and rem_steps > 0 and byte_size(shrunk) > 0 do
          {cleaned, _} = zero_pass(shrunk, 0, fails?, rem_steps)
          cleaned
        else
          shrunk
        end
    end
  end

  defp shrink_chunks(bin, _chunk, _fails?, steps) when steps <= 0, do: {bin, 0}
  defp shrink_chunks(bin, 0, _fails?, steps), do: {bin, steps}

  defp shrink_chunks(bin, chunk, fails?, steps) do
    {bin2, changed?, steps2} = delete_pass(bin, 0, chunk, fails?, false, steps)

    cond do
      steps2 <= 0 or byte_size(bin2) <= 1 ->
        {bin2, steps2}

      changed? ->
        next_chunk = min(chunk, max(div(byte_size(bin2), 2), 1))
        shrink_chunks(bin2, next_chunk, fails?, steps2)

      chunk == 1 ->
        {bin2, steps2}

      true ->
        shrink_chunks(bin2, div(chunk, 2), fails?, steps2)
    end
  end

  defp delete_pass(bin, _offset, _chunk, _fails?, changed?, steps) when steps <= 0 do
    {bin, changed?, 0}
  end

  defp delete_pass(bin, offset, chunk, fails?, changed?, steps) do
    len = byte_size(bin)

    if offset >= len do
      {bin, changed?, steps}
    else
      del = min(chunk, len - offset)
      <<pre::binary-size(^offset), _::binary-size(^del), post::binary>> = bin
      cand = <<pre::binary, post::binary>>

      if fails?.(cand) do
        delete_pass(cand, offset, chunk, fails?, true, steps - 1)
      else
        delete_pass(bin, offset + chunk, chunk, fails?, changed?, steps - 1)
      end
    end
  end

  defp zero_pass(bin, _offset, _fails?, steps) when steps <= 0, do: {bin, 0}

  defp zero_pass(bin, offset, fails?, steps) do
    if offset >= byte_size(bin) do
      {bin, steps}
    else
      <<pre::binary-size(^offset), byte, post::binary>> = bin

      if byte == 0 do
        zero_pass(bin, offset + 1, fails?, steps)
      else
        cand = <<pre::binary, 0, post::binary>>

        if fails?.(cand) do
          zero_pass(cand, offset + 1, fails?, steps - 1)
        else
          zero_pass(bin, offset + 1, fails?, steps - 1)
        end
      end
    end
  end
end
