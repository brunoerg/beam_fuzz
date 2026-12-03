defmodule BeamFuzz.CmpLog.Transform do
  @moduledoc """
  Erlang abstract-forms transform that instruments function bodies for
  comparison feedback (`BeamFuzz.CmpLog`).

  Rewrites, in **function bodies only** (never in patterns or guards):
    * Comparison operators (`==`, `=:=`, `/=`, `=/=`, `<`, `>`, `=<`, `>=`) to
      `BeamFuzz.CmpLog.cmp/3` while preserving exact operand evaluation order.
    * Selected standard-library matching/lookup remote calls (`:binary.match/2,3`,
      `:binary.matches/2,3`, `:string.prefix/2`, `:lists.member/2`,
      `:maps.get/2,3`, `:maps.find/2`, `:erlang.binary_to_integer/1,2`,
      `:erlang.binary_to_atom/2`, `:erlang.binary_to_existing_atom/2`,
      `String.starts_with?/2`, `String.ends_with?/2`, `String.contains?/2`) to
      log operands via `BeamFuzz.CmpLog.log_call/3` before calling the original.
    * `case` expressions and multi-clause function heads whose clause patterns
      contain binary or integer literals to log `{subject, literals}` via
      `BeamFuzz.CmpLog.log_case/2`.
  """

  @cmp_ops [:==, :"=:=", :"/=", :"=/=", :<, :>, :"=<", :>=]
  @skip_head_functions [:__info__, :module_info, :behaviour_info]

  @hooked_calls MapSet.new([
                  {:binary, :match, 2},
                  {:binary, :match, 3},
                  {:binary, :matches, 2},
                  {:binary, :matches, 3},
                  {:string, :prefix, 2},
                  {:lists, :member, 2},
                  {:maps, :get, 2},
                  {:maps, :get, 3},
                  {:maps, :find, 2},
                  {:erlang, :binary_to_integer, 1},
                  {:erlang, :binary_to_integer, 2},
                  {:erlang, :binary_to_atom, 2},
                  {:erlang, :binary_to_existing_atom, 2},
                  {String, :starts_with?, 2},
                  {String, :ends_with?, 2},
                  {String, :contains?, 2}
                ])

  @doc "Transforms a list of Erlang abstract forms, instrumenting all function bodies."
  @spec transform_forms([tuple()]) :: [tuple()]
  def transform_forms(forms) when is_list(forms) do
    mod =
      Enum.find_value(forms, :unknown, fn
        {:attribute, _, :module, m} -> m
        _ -> nil
      end)

    {new_forms, _state} = Enum.map_reduce(forms, {0, mod}, &transform_top_form/2)
    new_forms
  end

  defp transform_top_form({:function, anno, name, arity, clauses}, state) do
    {clauses2, state2} = transform_clauses(clauses, state)

    if arity > 0 and name not in @skip_head_functions do
      pos_lits = extract_head_literals(clauses2, arity)

      if pos_lits == [] do
        {{:function, anno, name, arity, clauses2}, state2}
      else
        wrap_function_heads(anno, name, arity, clauses2, pos_lits, state2)
      end
    else
      {{:function, anno, name, arity, clauses2}, state2}
    end
  end

  defp transform_top_form(other, state), do: {other, state}

  defp wrap_function_heads(anno, name, arity, clauses, pos_lits, state) do
    gen_anno = :erl_anno.set_generated(true, anno)
    line = :erl_anno.line(anno)

    {arg_vars, state} =
      Enum.map_reduce(1..arity, state, fn _, s -> fresh_var(gen_anno, s) end)

    {log_calls, state} =
      Enum.map_reduce(pos_lits, state, fn {arg_idx, lits}, s ->
        {site_id, s2} = next_site_id(s)
        arg_var = Enum.at(arg_vars, arg_idx)
        lits_form = :erl_parse.abstract(lits, line: line)

        call =
          remote_call(gen_anno, BeamFuzz.CmpLog, :log_case, [
            {:integer, gen_anno, site_id},
            arg_var,
            lits_form
          ])

        {call, s2}
      end)

    {subject, case_clauses} =
      if arity == 1 do
        {hd(arg_vars), clauses}
      else
        tupled =
          Enum.map(clauses, fn {:clause, c_anno, pats, guards, body} ->
            {:clause, c_anno, [{:tuple, c_anno, pats}], guards, body}
          end)

        {{:tuple, gen_anno, arg_vars}, tupled}
      end

    case_clauses =
      if catch_all_clause?(List.last(clauses)) do
        case_clauses
      else
        fallback_call =
          remote_call(gen_anno, :erlang, :error, [
            {:atom, gen_anno, :function_clause},
            build_list_form(gen_anno, arg_vars)
          ])

        case_clauses ++ [{:clause, gen_anno, [{:var, gen_anno, :_}], [], [fallback_call]}]
      end

    wrapped_clause =
      {:clause, gen_anno, arg_vars, [], log_calls ++ [{:case, gen_anno, subject, case_clauses}]}

    {{:function, anno, name, arity, [wrapped_clause]}, state}
  end

  defp extract_head_literals(clauses, arity) do
    for arg_idx <- 0..(arity - 1) do
      lits =
        clauses
        |> Enum.flat_map(fn {:clause, _, pats, _, _} ->
          extract_pat_literals(Enum.at(pats, arg_idx))
        end)
        |> Enum.uniq()

      {arg_idx, lits}
    end
    |> Enum.reject(fn {_idx, lits} -> lits == [] end)
  end

  defp catch_all_clause?({:clause, _, pats, [], _body}) do
    Enum.all?(pats, &match?({:var, _, _}, &1))
  end

  defp catch_all_clause?(_), do: false

  defp transform_clauses(clauses, counter) do
    Enum.map_reduce(clauses, counter, fn {:clause, anno, pats, guards, body}, c ->
      {body2, c2} = transform_exprs(body, c)
      {{:clause, anno, pats, guards, body2}, c2}
    end)
  end

  defp transform_exprs(exprs, counter) do
    Enum.map_reduce(exprs, counter, &transform_expr/2)
  end

  # --- Expressions -----------------------------------------------------------

  # Comparison operators in function bodies.
  defp transform_expr({:op, anno, op, left, right}, state) when op in @cmp_ops do
    {left2, state} = transform_expr(left, state)
    {right2, state} = transform_expr(right, state)
    {v1, state} = fresh_var(anno, state)
    {v2, state} = fresh_var(anno, state)
    {site_id, state} = next_site_id(state)

    block =
      {:block, anno,
       [
         {:match, anno, v1, left2},
         {:match, anno, v2, right2},
         remote_call(anno, BeamFuzz.CmpLog, :cmp, [
           {:integer, anno, site_id},
           {:atom, anno, op},
           v1,
           v2
         ])
       ]}

    {block, state}
  end

  defp transform_expr({:op, anno, op, left, right}, counter) do
    {left2, counter} = transform_expr(left, counter)
    {right2, counter} = transform_expr(right, counter)
    {{:op, anno, op, left2, right2}, counter}
  end

  defp transform_expr({:op, anno, op, arg}, counter) do
    {arg2, counter} = transform_expr(arg, counter)
    {{:op, anno, op, arg2}, counter}
  end

  # Hooked remote calls.
  defp transform_expr(
         {:call, anno, {:remote, r_anno, {:atom, m_anno, mod}, {:atom, f_anno, fun}}, args},
         counter
       ) do
    {args2, counter} = transform_exprs(args, counter)
    arity = length(args2)

    if MapSet.member?(@hooked_calls, {mod, fun, arity}) do
      {vars, counter} =
        Enum.map_reduce(args2, counter, fn _arg, c -> fresh_var(anno, c) end)

      matches =
        Enum.zip(vars, args2)
        |> Enum.map(fn {var, arg} -> {:match, anno, var, arg} end)

      args_list_form = build_list_form(anno, vars)

      log_expr =
        remote_call(anno, BeamFuzz.CmpLog, :log_call, [
          {:atom, anno, mod},
          {:atom, anno, fun},
          args_list_form
        ])

      orig_call =
        {:call, anno, {:remote, r_anno, {:atom, m_anno, mod}, {:atom, f_anno, fun}}, vars}

      {{:block, anno, matches ++ [log_expr, orig_call]}, counter}
    else
      {{:call, anno, {:remote, r_anno, {:atom, m_anno, mod}, {:atom, f_anno, fun}}, args2},
       counter}
    end
  end

  defp transform_expr({:call, anno, {:remote, r_anno, mod_expr, fun_expr}, args}, counter) do
    {mod2, counter} = transform_expr(mod_expr, counter)
    {fun2, counter} = transform_expr(fun_expr, counter)
    {args2, counter} = transform_exprs(args, counter)
    {{:call, anno, {:remote, r_anno, mod2, fun2}, args2}, counter}
  end

  defp transform_expr({:call, anno, fun_expr, args}, counter) do
    {fun2, counter} = transform_expr(fun_expr, counter)
    {args2, counter} = transform_exprs(args, counter)
    {{:call, anno, fun2, args2}, counter}
  end

  # Case expressions with binary or integer clause-pattern literals.
  defp transform_expr({:case, anno, expr, clauses}, counter) do
    {expr2, counter} = transform_expr(expr, counter)
    {clauses2, counter} = transform_clauses(clauses, counter)
    literals = extract_case_literals(clauses)

    if literals == [] do
      {{:case, anno, expr2, clauses2}, counter}
    else
      {subj_var, counter} = fresh_var(anno, counter)
      {site_id, counter} = next_site_id(counter)
      lits_form = :erl_parse.abstract(literals, line: :erl_anno.line(anno))

      block =
        {:block, anno,
         [
           {:match, anno, subj_var, expr2},
           remote_call(anno, BeamFuzz.CmpLog, :log_case, [
             {:integer, anno, site_id},
             subj_var,
             lits_form
           ]),
           {:case, anno, subj_var, clauses2}
         ]}

      {block, counter}
    end
  end

  defp transform_expr({:match, anno, pat, rhs}, counter) do
    {rhs2, counter} = transform_expr(rhs, counter)
    {{:match, anno, pat, rhs2}, counter}
  end

  defp transform_expr({:block, anno, exprs}, counter) do
    {exprs2, counter} = transform_exprs(exprs, counter)
    {{:block, anno, exprs2}, counter}
  end

  defp transform_expr({:if, anno, clauses}, counter) do
    {clauses2, counter} = transform_clauses(clauses, counter)
    {{:if, anno, clauses2}, counter}
  end

  defp transform_expr({:receive, anno, clauses}, counter) do
    {clauses2, counter} = transform_clauses(clauses, counter)
    {{:receive, anno, clauses2}, counter}
  end

  defp transform_expr({:receive, anno, clauses, after_expr, after_body}, counter) do
    {clauses2, counter} = transform_clauses(clauses, counter)
    {after_expr2, counter} = transform_expr(after_expr, counter)
    {after_body2, counter} = transform_exprs(after_body, counter)
    {{:receive, anno, clauses2, after_expr2, after_body2}, counter}
  end

  defp transform_expr({:try, anno, body, case_clauses, catch_clauses, after_body}, counter) do
    {body2, counter} = transform_exprs(body, counter)
    {case_clauses2, counter} = transform_clauses(case_clauses, counter)
    {catch_clauses2, counter} = transform_clauses(catch_clauses, counter)
    {after_body2, counter} = transform_exprs(after_body, counter)
    {{:try, anno, body2, case_clauses2, catch_clauses2, after_body2}, counter}
  end

  defp transform_expr({:catch, anno, expr}, counter) do
    {expr2, counter} = transform_expr(expr, counter)
    {{:catch, anno, expr2}, counter}
  end

  defp transform_expr({:fun, anno, {:clauses, clauses}}, counter) do
    {clauses2, counter} = transform_clauses(clauses, counter)
    {{:fun, anno, {:clauses, clauses2}}, counter}
  end

  defp transform_expr({:named_fun, anno, name, clauses}, counter) do
    {clauses2, counter} = transform_clauses(clauses, counter)
    {{:named_fun, anno, name, clauses2}, counter}
  end

  defp transform_expr({:tuple, anno, elems}, counter) do
    {elems2, counter} = transform_exprs(elems, counter)
    {{:tuple, anno, elems2}, counter}
  end

  defp transform_expr({:cons, anno, head, tail}, counter) do
    {head2, counter} = transform_expr(head, counter)
    {tail2, counter} = transform_expr(tail, counter)
    {{:cons, anno, head2, tail2}, counter}
  end

  defp transform_expr({:bin, anno, elems}, counter) do
    {elems2, counter} =
      Enum.map_reduce(elems, counter, fn {:bin_element, b_anno, expr, size, tsl}, c ->
        {expr2, c2} = transform_expr(expr, c)
        {{:bin_element, b_anno, expr2, size, tsl}, c2}
      end)

    {{:bin, anno, elems2}, counter}
  end

  defp transform_expr({:map, anno, assocs}, counter) do
    {assocs2, counter} = transform_map_assocs(assocs, counter)
    {{:map, anno, assocs2}, counter}
  end

  defp transform_expr({:map, anno, base, assocs}, counter) do
    {base2, counter} = transform_expr(base, counter)
    {assocs2, counter} = transform_map_assocs(assocs, counter)
    {{:map, anno, base2, assocs2}, counter}
  end

  defp transform_expr({comp, anno, expr, quals}, counter) when comp in [:lc, :bc, :mc] do
    {expr2, counter} = transform_expr(expr, counter)
    {quals2, counter} = Enum.map_reduce(quals, counter, &transform_qualifier/2)
    {{comp, anno, expr2, quals2}, counter}
  end

  defp transform_expr({:maybe, anno, body}, counter) do
    {body2, counter} = transform_exprs(body, counter)
    {{:maybe, anno, body2}, counter}
  end

  defp transform_expr({:maybe, anno, body, {:else, e_anno, clauses}}, counter) do
    {body2, counter} = transform_exprs(body, counter)
    {clauses2, counter} = transform_clauses(clauses, counter)
    {{:maybe, anno, body2, {:else, e_anno, clauses2}}, counter}
  end

  defp transform_expr({:maybe_match, anno, pat, rhs}, counter) do
    {rhs2, counter} = transform_expr(rhs, counter)
    {{:maybe_match, anno, pat, rhs2}, counter}
  end

  defp transform_expr({:record, anno, name, fields}, counter) do
    {fields2, counter} = transform_record_fields(fields, counter)
    {{:record, anno, name, fields2}, counter}
  end

  defp transform_expr({:record, anno, base, name, fields}, counter) do
    {base2, counter} = transform_expr(base, counter)
    {fields2, counter} = transform_record_fields(fields, counter)
    {{:record, anno, base2, name, fields2}, counter}
  end

  defp transform_expr({:record_field, anno, base, name, field}, counter) do
    {base2, counter} = transform_expr(base, counter)
    {{:record_field, anno, base2, name, field}, counter}
  end

  defp transform_expr(other, counter), do: {other, counter}

  defp transform_map_assocs(assocs, counter) do
    Enum.map_reduce(assocs, counter, fn {tag, anno, k, v}, c ->
      {k2, c} = transform_expr(k, c)
      {v2, c} = transform_expr(v, c)
      {{tag, anno, k2, v2}, c}
    end)
  end

  defp transform_record_fields(fields, counter) do
    Enum.map_reduce(fields, counter, fn {:record_field, anno, field, val}, c ->
      {val2, c} = transform_expr(val, c)
      {{:record_field, anno, field, val2}, c}
    end)
  end

  defp transform_qualifier({gen, anno, pat, rhs}, counter)
       when gen in [
              :generate,
              :b_generate,
              :m_generate,
              :generate_strict,
              :b_generate_strict,
              :m_generate_strict
            ] do
    {rhs2, counter} = transform_expr(rhs, counter)
    {{gen, anno, pat, rhs2}, counter}
  end

  defp transform_qualifier({:zip, anno, gens}, counter) do
    {gens2, counter} = Enum.map_reduce(gens, counter, &transform_qualifier/2)
    {{:zip, anno, gens2}, counter}
  end

  defp transform_qualifier(filter_expr, counter) do
    transform_expr(filter_expr, counter)
  end

  # --- Case clause literal extraction ----------------------------------------

  defp extract_case_literals(clauses) do
    clauses
    |> Enum.flat_map(fn
      {:clause, _, [pat], _, _} -> extract_pat_literals(pat)
      _ -> []
    end)
    |> Enum.uniq()
  end

  defp extract_pat_literals({:integer, _, n}) when is_integer(n), do: [n]
  defp extract_pat_literals({:op, _, :-, {:integer, _, n}}) when is_integer(n), do: [-n]

  defp extract_pat_literals({:bin, _, elements}) when is_list(elements) do
    {lits, buf} =
      Enum.reduce(elements, {[], <<>>}, fn elem, {acc, buf} ->
        case bin_element_literal(elem) do
          {:ok, bytes} ->
            {acc, <<buf::binary, bytes::binary>>}

          :dynamic ->
            acc = if byte_size(buf) in 1..64, do: [buf | acc], else: acc
            {acc, <<>>}
        end
      end)

    lits = if byte_size(buf) in 1..64, do: [buf | lits], else: lits
    Enum.reverse(lits)
  end

  defp extract_pat_literals({:match, _, p1, p2}) do
    extract_pat_literals(p1) ++ extract_pat_literals(p2)
  end

  defp extract_pat_literals(_), do: []

  defp bin_element_literal({:bin_element, _, {:string, _, chars}, :default, types})
       when is_list(chars) and (types == :default or is_list(types)) do
    try do
      {:ok, IO.iodata_to_binary(chars)}
    rescue
      _ -> :dynamic
    end
  end

  defp bin_element_literal({:bin_element, _, {:integer, _, n}, :default, types})
       when is_integer(n) and n >= 0 and n <= 255 and (types == :default or is_list(types)) do
    if is_list(types) and Enum.any?(types, &(&1 in [:utf8, :utf16, :utf32, :float])) do
      :dynamic
    else
      {:ok, <<n>>}
    end
  end

  defp bin_element_literal({:bin_element, _, {:integer, _, n}, {:integer, _, bits}, types})
       when is_integer(n) and bits in [8, 16, 32, 64] do
    endian = if is_list(types) and :little in types, do: :little, else: :big

    case {bits, endian} do
      {8, _} -> {:ok, <<n::8>>}
      {16, :little} -> {:ok, <<n::little-16>>}
      {16, :big} -> {:ok, <<n::big-16>>}
      {32, :little} -> {:ok, <<n::little-32>>}
      {32, :big} -> {:ok, <<n::big-32>>}
      {64, :little} -> {:ok, <<n::little-64>>}
      {64, :big} -> {:ok, <<n::big-64>>}
    end
  end

  defp bin_element_literal(_), do: :dynamic

  # --- Helpers ---------------------------------------------------------------

  defp fresh_var(anno, {counter, mod}) do
    name = String.to_atom("_@bf_cmp_#{counter}")
    {{:var, anno, name}, {counter + 1, mod}}
  end

  defp next_site_id({counter, mod}) do
    site_id = :erlang.phash2({mod, counter}, 65_536)
    {site_id, {counter + 1, mod}}
  end

  defp remote_call(anno, mod, fun, args) do
    {:call, anno, {:remote, anno, {:atom, anno, mod}, {:atom, anno, fun}}, args}
  end

  defp build_list_form(anno, []), do: {nil, anno}

  defp build_list_form(anno, [h | t]) do
    {:cons, anno, h, build_list_form(anno, t)}
  end
end
