defmodule BeamFuzz.EdgeCoverage.Transform do
  @moduledoc """
  Erlang abstract-forms transform that instruments function clauses and branch
  arms (`case`, `if`, `receive`, `try`, `fun`, `named_fun`, `maybe`) with
  deterministic compile-time location IDs for AFL++-style `prev XOR cur` edge
  transition coverage (`BeamFuzz.EdgeCoverage.hit/1`).
  """

  @skip_functions [:__info__, :module_info, :behaviour_info]

  @doc "Transforms a list of Erlang abstract forms, inserting `EdgeCoverage.hit/1` probes."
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

  defp transform_top_form({:function, anno, name, arity, clauses}, state)
       when name not in @skip_functions do
    {clauses2, state2} = transform_clauses(clauses, state)
    {{:function, anno, name, arity, clauses2}, state2}
  end

  defp transform_top_form(other, state), do: {other, state}

  defp transform_clauses(clauses, state) do
    Enum.map_reduce(clauses, state, fn {:clause, anno, pats, guards, body}, st ->
      {loc_id, st} = next_loc_id(st)
      {body2, st} = transform_exprs(body, st)
      gen_anno = :erl_anno.set_generated(true, anno)

      hit_call =
        remote_call(gen_anno, BeamFuzz.EdgeCoverage, :hit, [{:integer, gen_anno, loc_id}])

      {{:clause, anno, pats, guards, [hit_call | body2]}, st}
    end)
  end

  defp transform_exprs(exprs, state) do
    Enum.map_reduce(exprs, state, &transform_expr/2)
  end

  defp transform_expr({:case, anno, expr, clauses}, state) do
    {expr2, state} = transform_expr(expr, state)
    {clauses2, state} = transform_clauses(clauses, state)
    {{:case, anno, expr2, clauses2}, state}
  end

  defp transform_expr({:if, anno, clauses}, state) do
    {clauses2, state} = transform_clauses(clauses, state)
    {{:if, anno, clauses2}, state}
  end

  defp transform_expr({:receive, anno, clauses}, state) do
    {clauses2, state} = transform_clauses(clauses, state)
    {{:receive, anno, clauses2}, state}
  end

  defp transform_expr({:receive, anno, clauses, after_expr, after_body}, state) do
    {clauses2, state} = transform_clauses(clauses, state)
    {after_expr2, state} = transform_expr(after_expr, state)
    {after_body2, state} = transform_exprs(after_body, state)
    {{:receive, anno, clauses2, after_expr2, after_body2}, state}
  end

  defp transform_expr({:try, anno, body, case_clauses, catch_clauses, after_body}, state) do
    {body2, state} = transform_exprs(body, state)
    {case_clauses2, state} = transform_clauses(case_clauses, state)
    {catch_clauses2, state} = transform_clauses(catch_clauses, state)
    {after_body2, state} = transform_exprs(after_body, state)
    {{:try, anno, body2, case_clauses2, catch_clauses2, after_body2}, state}
  end

  defp transform_expr({:fun, anno, {:clauses, clauses}}, state) do
    {clauses2, state} = transform_clauses(clauses, state)
    {{:fun, anno, {:clauses, clauses2}}, state}
  end

  defp transform_expr({:named_fun, anno, name, clauses}, state) do
    {clauses2, state} = transform_clauses(clauses, state)
    {{:named_fun, anno, name, clauses2}, state}
  end

  defp transform_expr({:match, anno, pat, rhs}, state) do
    {rhs2, state} = transform_expr(rhs, state)
    {{:match, anno, pat, rhs2}, state}
  end

  defp transform_expr({:block, anno, exprs}, state) do
    {exprs2, state} = transform_exprs(exprs, state)
    {{:block, anno, exprs2}, state}
  end

  defp transform_expr({:op, anno, op, left, right}, state) do
    {left2, state} = transform_expr(left, state)
    {right2, state} = transform_expr(right, state)
    {{:op, anno, op, left2, right2}, state}
  end

  defp transform_expr({:op, anno, op, arg}, state) do
    {arg2, state} = transform_expr(arg, state)
    {{:op, anno, op, arg2}, state}
  end

  defp transform_expr({:call, anno, {:remote, r_anno, mod_expr, fun_expr}, args}, state) do
    {mod2, state} = transform_expr(mod_expr, state)
    {fun2, state} = transform_expr(fun_expr, state)
    {args2, state} = transform_exprs(args, state)
    {{:call, anno, {:remote, r_anno, mod2, fun2}, args2}, state}
  end

  defp transform_expr({:call, anno, fun_expr, args}, state) do
    {fun2, state} = transform_expr(fun_expr, state)
    {args2, state} = transform_exprs(args, state)
    {{:call, anno, fun2, args2}, state}
  end

  defp transform_expr({:catch, anno, expr}, state) do
    {expr2, state} = transform_expr(expr, state)
    {{:catch, anno, expr2}, state}
  end

  defp transform_expr({:tuple, anno, elems}, state) do
    {elems2, state} = transform_exprs(elems, state)
    {{:tuple, anno, elems2}, state}
  end

  defp transform_expr({:cons, anno, head, tail}, state) do
    {head2, state} = transform_expr(head, state)
    {tail2, state} = transform_expr(tail, state)
    {{:cons, anno, head2, tail2}, state}
  end

  defp transform_expr({:bin, anno, elems}, state) do
    {elems2, state} =
      Enum.map_reduce(elems, state, fn {:bin_element, b_anno, expr, size, tsl}, st ->
        {expr2, st2} = transform_expr(expr, st)
        {{:bin_element, b_anno, expr2, size, tsl}, st2}
      end)

    {{:bin, anno, elems2}, state}
  end

  defp transform_expr({:map, anno, assocs}, state) do
    {assocs2, state} = transform_map_assocs(assocs, state)
    {{:map, anno, assocs2}, state}
  end

  defp transform_expr({:map, anno, base, assocs}, state) do
    {base2, state} = transform_expr(base, state)
    {assocs2, state} = transform_map_assocs(assocs, state)
    {{:map, anno, base2, assocs2}, state}
  end

  defp transform_expr({comp, anno, expr, quals}, state) when comp in [:lc, :bc, :mc] do
    {expr2, state} = transform_expr(expr, state)
    {quals2, state} = Enum.map_reduce(quals, state, &transform_qualifier/2)
    {{comp, anno, expr2, quals2}, state}
  end

  defp transform_expr({:maybe, anno, body}, state) do
    {body2, state} = transform_exprs(body, state)
    {{:maybe, anno, body2}, state}
  end

  defp transform_expr({:maybe, anno, body, {:else, e_anno, clauses}}, state) do
    {body2, state} = transform_exprs(body, state)
    {clauses2, state} = transform_clauses(clauses, state)
    {{:maybe, anno, body2, {:else, e_anno, clauses2}}, state}
  end

  defp transform_expr({:maybe_match, anno, pat, rhs}, state) do
    {rhs2, state} = transform_expr(rhs, state)
    {{:maybe_match, anno, pat, rhs2}, state}
  end

  defp transform_expr(other, state), do: {other, state}

  defp transform_map_assocs(assocs, state) do
    Enum.map_reduce(assocs, state, fn {tag, anno, k, v}, st ->
      {k2, st} = transform_expr(k, st)
      {v2, st} = transform_expr(v, st)
      {{tag, anno, k2, v2}, st}
    end)
  end

  defp transform_qualifier({gen, anno, pat, rhs}, state)
       when gen in [
              :generate,
              :b_generate,
              :m_generate,
              :generate_strict,
              :b_generate_strict,
              :m_generate_strict
            ] do
    {rhs2, state} = transform_expr(rhs, state)
    {{gen, anno, pat, rhs2}, state}
  end

  defp transform_qualifier({:zip, anno, gens}, state) do
    {gens2, state} = Enum.map_reduce(gens, state, &transform_qualifier/2)
    {{:zip, anno, gens2}, state}
  end

  defp transform_qualifier(filter_expr, state), do: transform_expr(filter_expr, state)

  defp next_loc_id({counter, mod}) do
    loc_id = :erlang.phash2({mod, counter}, 65_536)
    {loc_id, {counter + 1, mod}}
  end

  defp remote_call(anno, mod, fun, args) do
    {:call, anno, {:remote, anno, {:atom, anno, mod}, {:atom, anno, fun}}, args}
  end
end
