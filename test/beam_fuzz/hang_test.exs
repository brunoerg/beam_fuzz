defmodule BeamFuzz.HangTest do
  use ExUnit.Case, async: false

  alias BeamFuzz.{Engine, Oracle}
  alias BeamFuzz.Test.BenchParser

  defmodule HangTarget do
    use BeamFuzz.Target,
      name: "test_hang_target",
      modules: [BenchParser],
      invariants: [:no_crash, {:timeout, 50}],
      dictionary: ["HANG"],
      max_input_bytes: 32

    @impl true
    def seeds, do: [<<0, 0, 0, 0>>]

    @impl true
    def run(input), do: BenchParser.decode_hang(input)
  end

  test "Oracle catches blocking receive and infinite recursion hangs and kills the worker process" do
    procs_before = :erlang.system_info(:process_count)

    assert {:fail, {:timeout, 30}} =
             Oracle.check(
               fn _bin ->
                 receive do
                   :never -> :ok
                 end
               end,
               <<"x">>,
               invariants: [:no_crash, {:timeout, 30}],
               check_atoms: false
             )

    loop = fn f -> f.(f) end

    assert {:fail, {:timeout, 30}} =
             Oracle.check(
               fn _bin -> loop.(loop) end,
               <<"x">>,
               invariants: [:no_crash],
               timeout_ms: 30,
               check_atoms: false
             )

    # Passing fast function still succeeds cleanly with timeout enabled
    assert :ok ==
             Oracle.check(
               fn _bin -> :ok end,
               <<"x">>,
               invariants: [:no_crash, {:timeout, 200}],
               check_atoms: false
             )

    # Ensure killed worker processes do not leak
    Process.sleep(10)
    assert :erlang.system_info(:process_count) <= procs_before + 2
  end

  @tag :tmp_dir
  test "Engine discovers hang, kills hung target, and persists reproducer under hangs_dir", %{
    tmp_dir: tmp_dir
  } do
    hangs_dir = Path.join(tmp_dir, "hangs")
    crashes_dir = Path.join(tmp_dir, "crashes")

    assert {:crashes, [summary]} =
             Engine.run([HangTarget],
               max_runs: 5_000,
               time_ms: 0,
               seed: 1,
               corpus_dir: Path.join(tmp_dir, "corpus"),
               crashes_dir: crashes_dir,
               hangs_dir: hangs_dir,
               status_interval_ms: 0,
               check_atoms: false,
               io: false
             )

    assert [hang] = summary.crashes
    assert {:timeout, 50} == hang.reason
    assert String.starts_with?(hang.path, hangs_dir)
    assert String.contains?(Path.basename(hang.path), "hang-")
    assert File.exists?(hang.path)
    assert String.starts_with?(File.read!(hang.path), "HANG")
  end
end
