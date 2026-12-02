defmodule BeamFuzz.Scheduler do
  @moduledoc """
  Energy-weighted corpus scheduler for coverage-guided fuzzing.

  Prioritizes corpus entries that:
    * Cover rare probes (lines/branches hit by very few corpus entries)
    * Are compact in byte size (faster execution & cleaner mutations)
    * Were recently discovered with new coverage (frontier exploration burst)

  Precomputes a flat O(1) index tuple (`schedule_tuple`) on corpus updates so
  the hot fuzzing loop pays zero allocation or sorting overhead per execution.
  """

  @type probe_key :: {module(), non_neg_integer()}

  @type entry :: %{
          bin: binary(),
          size: non_neg_integer(),
          probes: [probe_key()],
          new_line?: boolean(),
          seq: non_neg_integer()
        }

  defstruct entries: [],
            corpus_tuple: {},
            schedule_tuple: {},
            probe_freq: %{},
            hashes: MapSet.new(),
            next_seq: 0,
            max_corpus: 512

  @type t :: %__MODULE__{
          entries: [entry()],
          corpus_tuple: tuple(),
          schedule_tuple: tuple(),
          probe_freq: %{optional(probe_key()) => pos_integer()},
          hashes: MapSet.t(binary()),
          next_seq: non_neg_integer(),
          max_corpus: pos_integer()
        }

  @doc "Creates a new empty scheduler with a `max_corpus` capacity."
  @spec new(pos_integer()) :: t()
  def new(max_corpus \\ 512) when is_integer(max_corpus) and max_corpus > 0 do
    %__MODULE__{max_corpus: max_corpus}
  end

  @doc "Returns the number of corpus entries currently held."
  @spec size(t()) :: non_neg_integer()
  def size(%__MODULE__{corpus_tuple: t}), do: tuple_size(t)

  @doc "Returns the total byte size of all corpus entries currently held."
  @spec total_bytes(t()) :: non_neg_integer()
  def total_bytes(%__MODULE__{entries: entries}) do
    Enum.reduce(entries, 0, fn entry, acc -> acc + entry.size end)
  end

  @doc "Returns `true` if `hash` (SHA-256) is already in the corpus."
  @spec member?(t(), binary()) :: boolean()
  def member?(%__MODULE__{hashes: hashes}, hash), do: MapSet.member?(hashes, hash)

  @doc """
  Adds a new corpus binary with its hit `probes` and `new_line?` flag.
  Returns `{:added, scheduler}` or `{:duplicate, scheduler}`.
  """
  @spec add(t(), binary(), [probe_key()], boolean()) :: {:added | :duplicate, t()}
  def add(%__MODULE__{} = sched, bin, probes, new_line?) when is_binary(bin) do
    h = :crypto.hash(:sha256, bin)

    if MapSet.member?(sched.hashes, h) do
      {:duplicate, sched}
    else
      entry = %{
        bin: bin,
        size: byte_size(bin),
        probes: probes,
        new_line?: new_line?,
        seq: sched.next_seq
      }

      entries =
        if length(sched.entries) >= sched.max_corpus do
          # Keep the highest-value / most compact entries when evicting.
          [entry | evict_one(sched.entries, sched.probe_freq)]
        else
          [entry | sched.entries]
        end

      probe_freq = recompute_probe_freq(entries)
      corpus_tuple = entries |> Enum.map(& &1.bin) |> List.to_tuple()
      schedule_tuple = build_schedule_tuple(entries, probe_freq, sched.next_seq)

      {:added,
       %{
         sched
         | entries: entries,
           corpus_tuple: corpus_tuple,
           schedule_tuple: schedule_tuple,
           probe_freq: probe_freq,
           hashes: MapSet.put(sched.hashes, h),
           next_seq: sched.next_seq + 1
       }}
    end
  end

  @doc """
  Selects a corpus binary according to the precomputed energy-weighted schedule
  in O(1) time. Returns `{bin, rng2}`.
  """
  @spec pick(t(), :rand.state()) :: {binary(), :rand.state()}
  def pick(%__MODULE__{corpus_tuple: ct, schedule_tuple: st}, rng) do
    {slot, rng2} = :rand.uniform_s(tuple_size(st), rng)
    idx = elem(st, slot - 1)
    {elem(ct, idx), rng2}
  end

  @doc "Computes an integer energy weight (`1..8`) for an entry."
  @spec entry_weight(entry(), %{optional(probe_key()) => pos_integer()}, non_neg_integer()) ::
          pos_integer()
  def entry_weight(entry, probe_freq, latest_seq) do
    min_freq =
      case entry.probes do
        [] ->
          999

        probes ->
          probes
          |> Enum.map(&Map.get(probe_freq, &1, 1))
          |> Enum.min()
      end

    rarity_bonus =
      cond do
        min_freq <= 1 -> 3
        min_freq == 2 -> 2
        min_freq <= 4 -> 1
        true -> 0
      end

    compact_bonus =
      cond do
        entry.size <= 64 -> 1
        entry.size <= 512 -> 1
        true -> 0
      end

    recency_bonus =
      if entry.new_line? and latest_seq - entry.seq < 16 do
        2
      else
        0
      end

    base = 1 + rarity_bonus + compact_bonus + recency_bonus
    min(max(base, 1), 8)
  end

  defp build_schedule_tuple(entries, probe_freq, latest_seq) do
    entries
    |> Enum.with_index()
    |> Enum.flat_map(fn {entry, idx} ->
      w = entry_weight(entry, probe_freq, latest_seq)
      List.duplicate(idx, w)
    end)
    |> List.to_tuple()
  end

  defp recompute_probe_freq(entries) do
    Enum.reduce(entries, %{}, fn entry, acc ->
      Enum.reduce(entry.probes, acc, fn probe, a ->
        Map.update(a, probe, 1, &(&1 + 1))
      end)
    end)
  end

  # Evicts the lowest-priority (largest, least-rare) entry when at max_corpus.
  defp evict_one(entries, probe_freq) do
    victim =
      Enum.max_by(entries, fn entry ->
        min_freq =
          case entry.probes do
            [] -> 999
            probes -> probes |> Enum.map(&Map.get(probe_freq, &1, 1)) |> Enum.min()
          end

        {min_freq, entry.size, -entry.seq}
      end)

    List.delete(entries, victim)
  end
end
