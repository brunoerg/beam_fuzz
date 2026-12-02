defmodule BeamFuzz.OracleTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.Oracle
  alias BeamFuzz.Test.DemoParser

  test "no_crash catches exceptions, throws, and exits" do
    assert {:fail, {:crash, :error, %RuntimeError{message: "boom"}, _}} =
             Oracle.check(fn _ -> raise "boom" end, <<>>, invariants: [:no_crash])

    assert {:fail, {:crash, :throw, :oops, _}} =
             Oracle.check(fn _ -> throw(:oops) end, <<>>, invariants: [:no_crash])

    assert {:fail, {:crash, :exit, :bye, _}} =
             Oracle.check(fn _ -> exit(:bye) end, <<>>, invariants: [:no_crash])
  end

  test "explicit {:fail, reason} return fails check" do
    assert {:fail, :bad_invariant} ==
             Oracle.check(fn _ -> {:fail, :bad_invariant} end, <<>>, invariants: [:no_crash])
  end

  test "no_atom_leak catches newly created atoms and respects check_atoms: false" do
    unique = "beam_fuzz_test_atom_#{System.unique_integer([:positive])}"

    assert {:fail, {:atom_leak, count}} =
             Oracle.check(
               fn _ -> String.to_atom(unique) end,
               <<>>,
               invariants: [:no_crash, :no_atom_leak],
               check_atoms: true
             )

    assert count >= 1

    unique2 = "beam_fuzz_test_atom_ignored_#{System.unique_integer([:positive])}"

    assert :ok ==
             Oracle.check(
               fn _ -> String.to_atom(unique2) end,
               <<>>,
               invariants: [:no_crash, :no_atom_leak],
               check_atoms: false
             )
  end

  test "reductions invariant catches CPU amplification" do
    busy = fn _ -> Enum.reduce(1..50_000, 0, &+/2) end

    assert {:fail, {:reduction_budget_exceeded, %{used: used, budget: budget}}} =
             Oracle.check(busy, <<1>>, invariants: [{:reductions, floor: 500, per_byte: 10}])

    assert used > budget

    assert :ok ==
             Oracle.check(fn _ -> :ok end, <<1>>,
               invariants: [{:reductions, floor: 5_000, per_byte: 100}]
             )
  end

  test "memory invariant catches heap amplification" do
    # Hold a large list across return via Process.put so GC cannot reclaim it
    key = {:beam_fuzz_mem_test, make_ref()}

    try do
      leaky = fn _ ->
        Process.put(key, :lists.seq(1, 50_000))
        :ok
      end

      assert {:fail, {:memory_budget_exceeded, %{delta_bytes: delta, budget: budget}}} =
               Oracle.check(leaky, <<1>>, invariants: [{:memory, floor: 10_000, per_byte: 10}])

      assert delta > budget
    after
      Process.delete(key)
    end
  end

  test "pad_slice and check_detached detect sub-binary retention leaks" do
    payload = :binary.copy(<<0xAB>>, 128)
    raw = <<1, payload::binary>>
    sliced = Oracle.pad_slice(raw)

    assert sliced == raw

    {:ok, retained} = DemoParser.decode_leaky(sliced)

    assert {:fail, {:retention_leak, :leaky_payload, info}} =
             Oracle.check_detached(retained, :leaky_payload)

    assert info.byte_size == 128
    assert info.referenced_byte_size >= 65_536

    copied = :binary.copy(retained)
    assert :ok == Oracle.check_detached(copied, :copied_payload)
  end

  test "check_own_rest detects large parent retention while allowing copied remainders" do
    raw = :binary.copy(<<1>>, 200)
    sliced = Oracle.pad_slice(raw)
    assert {:fail, {:retention_leak, :rem, _}} = Oracle.check_own_rest(sliced, :rem)
    assert :ok == Oracle.check_own_rest(:binary.copy(sliced), :rem)
  end

  test "deterministic_chunks splits reproducibly and preserves exact bytes" do
    bin = :crypto.strong_rand_bytes(300)
    c1 = Oracle.deterministic_chunks(bin)
    c2 = Oracle.deterministic_chunks(bin)
    assert c1 == c2
    assert IO.iodata_to_binary(c1) == bin
    assert length(c1) > 1
    assert Oracle.deterministic_chunks(<<>>) == [<<>>]
  end

  test "no_process_leak catches orphaned processes and passes when cleaned up" do
    parent = self()

    assert {:fail, {:process_leak, delta}} =
             Oracle.check(
               fn _ ->
                 pid =
                   spawn(fn ->
                     receive do
                       :stop -> :ok
                     end
                   end)

                 send(parent, {:leaked_pid, pid})
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_process_leak]
             )

    assert delta >= 1

    assert_receive {:leaked_pid, pid}
    send(pid, :stop)
    Process.sleep(10)

    assert :ok ==
             Oracle.check(
               fn _ -> :ok end,
               <<>>,
               invariants: [:no_crash, :no_process_leak]
             )
  end

  test "no_ets_leak catches leaked ETS tables and passes when deleted" do
    parent = self()

    assert {:fail, {:ets_leak, delta}} =
             Oracle.check(
               fn _ ->
                 tid = :ets.new(:leaked_test_table, [:set, :private])
                 send(parent, {:leaked_tid, tid})
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_ets_leak]
             )

    assert delta >= 1
    assert_receive {:leaked_tid, tid}
    :ets.delete(tid)

    assert :ok ==
             Oracle.check(
               fn _ ->
                 tid = :ets.new(:clean_test_table, [:set, :private])
                 :ets.delete(tid)
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_ets_leak]
             )
  end

  test "no_port_leak catches unclosed ports and passes when closed" do
    parent = self()
    {:ok, sock} = :gen_udp.open(0)
    :gen_udp.close(sock)

    assert {:fail, {:port_leak, delta}} =
             Oracle.check(
               fn _ ->
                 {:ok, s} = :gen_udp.open(0)
                 send(parent, {:leaked_sock, s})
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_port_leak]
             )

    assert delta >= 1
    assert_receive {:leaked_sock, s}
    :gen_udp.close(s)

    assert :ok ==
             Oracle.check(
               fn _ ->
                 {:ok, s} = :gen_udp.open(0)
                 :gen_udp.close(s)
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_port_leak]
             )
  end

  test "check_resources: false skips VM-global resource leak checks" do
    parent = self()

    assert :ok ==
             Oracle.check(
               fn _ ->
                 tid = :ets.new(:ignored_leak, [:set, :private])
                 send(parent, {:ignored_tid, tid})
                 :ok
               end,
               <<>>,
               invariants: [:no_crash, :no_ets_leak],
               check_resources: false
             )

    assert_receive {:ignored_tid, tid}
    :ets.delete(tid)
  end
end
