using System.Buffers.Binary;

namespace BatterMC.Protocol;

/// <summary>A packet handed on by the hole; valid only during the call.</summary>
public delegate void PacketSink(ReadOnlySpan<byte> packet);

/// <summary>A packet out of the code, and whose it is; valid only during the call.</summary>
public delegate void DecodedSink(ReadOnlySpan<byte> packet, bool media);

/// <summary>
/// Sliding-window erasure code (random linear code over GF(256), the idea of RFC 8681).
///
/// Packets go out untouched and at once. In between go repair packets, each a random combination of
/// the last <see cref="Span"/> packets, so any repair can replace any lost packet still in the
/// window. Compared with block Reed-Solomon there are no block borders: at the same extra traffic
/// it survives longer runs of loss, and nothing waits for a block to fill.
/// </summary>
public static class WindowCode
{
    /// <summary>Packets one repair covers at most.</summary>
    public const int Span = 128;

    /// <summary>Largest packet that can be protected.</summary>
    public const int MaxPacket = 1220;

    /// <summary>
    /// What is combined: two bytes of length, then the packet (shorter ones count as zero-filled). The
    /// length's top bit says whose packet it is, so that a restored one finds its way too.
    /// </summary>
    public const int MaxSymbol = MaxPacket + 2;

    private const int MediaBit = 0x8000;

    internal static void WritePrefix(Span<byte> symbol, int length, bool media) =>
        BinaryPrimitives.WriteUInt16BigEndian(symbol, (ushort)(length | (media ? MediaBit : 0)));

    internal static (int Length, bool Media) ReadPrefix(ReadOnlySpan<byte> symbol)
    {
        var prefix = BinaryPrimitives.ReadUInt16BigEndian(symbol);
        return (prefix & ~MediaBit, (prefix & MediaBit) != 0);
    }

    /// <summary>The factor (1..255) of packet <paramref name="seq"/> in repair <paramref name="id"/>; both ends compute it.</summary>
    public static byte Factor(uint id, uint seq)
    {
        var x = id * 0x9E3779B1u ^ (seq * 0x85EBCA6Bu + 0x27D4EB2Fu);
        x ^= x >> 15;
        x *= 0x2C1B3C6Du;
        x ^= x >> 12;
        x *= 0x297A2D39u;
        x ^= x >> 15;
        return (byte)(1 + x % 255);
    }
}

public sealed class WindowEncoder
{
    private readonly byte[] _store = new byte[WindowCode.Span * WindowCode.MaxSymbol];
    private readonly int[] _length = new int[WindowCode.Span];
    private readonly double[] _sent = new double[WindowCode.Span];
    private int _count;

    /// <summary>Number of the next packet.</summary>
    public uint Next { get; private set; }

    private Span<byte> Symbol(uint seq) =>
        _store.AsSpan((int)(seq % WindowCode.Span) * WindowCode.MaxSymbol, WindowCode.MaxSymbol);

    /// <summary>Remember a packet that is being sent; returns its number.</summary>
    public uint Add(ReadOnlySpan<byte> packet, double now, bool media = false)
    {
        if (packet.Length > WindowCode.MaxPacket) throw new ArgumentException("packet too large", nameof(packet));
        var seq = Next++;
        var symbol = Symbol(seq);
        WindowCode.WritePrefix(symbol, packet.Length, media);
        packet.CopyTo(symbol[2..]);
        _length[seq % WindowCode.Span] = packet.Length + 2;
        _sent[seq % WindowCode.Span] = now;
        _count = Math.Min(_count + 1, WindowCode.Span);
        return seq;
    }

    /// <summary>
    /// Combine what was sent within <paramref name="reach"/> seconds (always at least the newest
    /// packet) into <paramref name="target"/>. Returns the bytes written, 0 when nothing was sent yet.
    /// </summary>
    public int Repair(uint id, double now, double reach, Span<byte> target, out uint first, out byte count)
    {
        while (_count > 1 && now - _sent[(Next - (uint)_count) % WindowCode.Span] > reach) _count--;
        first = Next - (uint)_count;
        count = (byte)_count;
        if (_count == 0) return 0;
        var size = 0;
        for (var i = 0; i < _count; i++) size = Math.Max(size, _length[(first + (uint)i) % WindowCode.Span]);
        target = target[..size];
        target.Clear();
        for (var i = 0; i < _count; i++)
        {
            var seq = first + (uint)i;
            Gf256.MulAdd(target, Symbol(seq)[.._length[seq % WindowCode.Span]], WindowCode.Factor(id, seq));
        }
        return size;
    }
}

/// <summary>
/// The receiving half: hands every packet on the moment it arrives and lost ones as soon as the
/// repairs suffice (so a restored packet comes late, never the ones after it). Keeps the repairs
/// that still contain missing packets as a reduced linear system.
/// </summary>
public sealed class WindowDecoder(DecodedSink deliver)
{
    /// <summary>Known packets kept to be subtracted from later repairs.</summary>
    private const int History = 512;

    /// <summary>A packet this far behind the newest is given up: no further repair covers it.</summary>
    private const int Reach = WindowCode.Span + 32;

    private sealed class Row
    {
        public readonly byte[] Factors = new byte[256]; // by seq & 255; everything live is within Reach
        public readonly byte[] Data = new byte[WindowCode.MaxSymbol];
        public byte Pivot;
    }

    private readonly byte[] _store = new byte[History * WindowCode.MaxSymbol];
    private readonly int[] _length = new int[History];
    private readonly uint[] _seq = new uint[History];
    private readonly double[] _at = new double[History];
    private readonly List<Row> _rows = [];
    private readonly Stack<Row> _spare = new();
    private uint _end; // one past the newest number heard of
    private uint _low; // everything before is settled
    private uint _next; // everything before was handed on or no longer waited for

    /// <summary>
    /// Seconds a packet may wait for an earlier one that is missing. QUIC takes a packet for lost
    /// once a few later ones have arrived, and slows down: restored packets have to come in order.
    /// </summary>
    public double Patience { get; set; }

    /// <summary>When <see cref="Release"/> has to be called (infinity: nothing is waiting).</summary>
    public double HeldUntil
    {
        get
        {
            for (var seq = _next; seq != _end; seq++)
                if (Known(seq)) return _at[seq % History] + Patience;
            return double.PositiveInfinity;
        }
    }

    /// <summary>Hand on what has waited long enough, without what is missing before it.</summary>
    public void Release(double now)
    {
        while (_next != _end && HeldUntil <= now)
        {
            while (!Known(_next)) _next++;
            HandOn();
        }
    }

    /// <summary>A packet is known now: hand it on if nothing before it is missing, or if nobody waited for it.</summary>
    private void Arrived(uint seq, double now)
    {
        _at[seq % History] = now;
        if ((int)(seq - _next) < 0) Deliver(seq);
        else if (seq == _next) HandOn();
    }

    private void HandOn()
    {
        for (; _next != _end && Known(_next); _next++) Deliver(_next);
    }

    private void Deliver(uint seq)
    {
        var symbol = Symbol(seq);
        deliver(symbol[2..], WindowCode.ReadPrefix(symbol).Media);
    }

    /// <summary>Packets restored from repairs, and packets lost for good.</summary>
    public long Restored { get; private set; }
    public long Gone { get; private set; }

    /// <summary>Repairs waiting for more.</summary>
    public int Pending => _rows.Count;

    private bool Known(uint seq) => _length[seq % History] > 0 && _seq[seq % History] == seq;

    private Span<byte> Symbol(uint seq) => _store.AsSpan((int)(seq % History) * WindowCode.MaxSymbol, _length[seq % History]);

    public void OnSource(uint seq, ReadOnlySpan<byte> packet, double now, bool media = false)
    {
        if (packet.Length is 0 or > WindowCode.MaxPacket) return;
        var ahead = (int)(seq - _end);
        if (ahead < -History) return;
        if (Known(seq)) return; // restored before it came, or a duplicate
        Advance(seq + 1);
        var slot = seq % History;
        _seq[slot] = seq;
        _length[slot] = packet.Length + 2;
        var symbol = Symbol(seq);
        WindowCode.WritePrefix(symbol, packet.Length, media);
        packet.CopyTo(symbol[2..]);
        // given up already, and now it came after all
        if ((int)(seq - _low) < 0) Gone--;
        Arrived(seq, now);
        if (_rows.Count > 0) Subtract(seq, now);
        Release(now);
    }

    /// <summary>Take a packet that arrived out of the waiting repairs.</summary>
    private void Subtract(uint seq, double now)
    {
        var symbol = Symbol(seq);
        var column = (byte)seq;
        for (var i = _rows.Count - 1; i >= 0; i--)
        {
            var row = _rows[i];
            var factor = row.Factors[column];
            if (factor == 0) continue;
            row.Factors[column] = 0;
            Gf256.MulAdd(row.Data, symbol, factor);
            if (row.Pivot != column) continue;
            Release(i);
            Insert(row); // it needs another leading packet, or has none left
        }
        Harvest(now);
    }

    public void OnRepair(uint id, uint first, int count, ReadOnlySpan<byte> data, double now)
    {
        if (count is 0 or > WindowCode.Span || data.Length is < 3 or > WindowCode.MaxSymbol) return;
        var end = first + (uint)count;
        if ((int)(end - _end) < -(History - WindowCode.Span) || (int)(end - _end) > 1 << 20) return;
        Advance(end);
        var missing = false;
        for (var seq = first; seq != end; seq++)
        {
            if (Known(seq)) continue;
            if ((int)(seq - _low) < 0) return; // covers something given up: no use any more
            missing = true;
        }
        if (!missing) return;

        var row = _spare.Count > 0 ? _spare.Pop() : new Row();
        Array.Clear(row.Factors);
        data.CopyTo(row.Data);
        row.Data.AsSpan(data.Length).Clear();
        for (var seq = first; seq != end; seq++)
        {
            var factor = WindowCode.Factor(id, seq);
            if (Known(seq)) Gf256.MulAdd(row.Data, Symbol(seq), factor);
            else row.Factors[(byte)seq] = factor;
        }
        Insert(row);
        Harvest(now);
        Release(now);
    }

    /// <summary>Reduce a row by the others, give it a leading packet, take that packet out of the others.</summary>
    private void Insert(Row row)
    {
        foreach (var other in _rows) Combine(row, other, row.Factors[other.Pivot]);
        var pivot = row.Factors.AsSpan().IndexOfAnyExcept((byte)0);
        if (pivot < 0)
        {
            _spare.Push(row); // says nothing new
            return;
        }
        row.Pivot = (byte)pivot;
        var scale = Gf256.Inv(row.Factors[pivot]);
        Gf256.Scale(row.Factors, scale);
        Gf256.Scale(row.Data, scale);
        foreach (var other in _rows) Combine(other, row, other.Factors[pivot]);
        _rows.Add(row);
    }

    private static void Combine(Row target, Row source, byte factor)
    {
        if (factor == 0) return;
        Gf256.MulAdd(target.Factors, source.Factors, factor);
        Gf256.MulAdd(target.Data, source.Data, factor);
    }

    private void Release(int index)
    {
        _rows[index] = _rows[^1];
        _rows.RemoveAt(_rows.Count - 1);
    }

    /// <summary>Hand on every packet that is now the only unknown of its row.</summary>
    private void Harvest(double now)
    {
        for (var i = _rows.Count - 1; i >= 0; i--)
        {
            var row = _rows[i];
            if (row.Factors.AsSpan().Count((byte)0) != 255) continue;
            Release(i);
            _spare.Push(row);
            var length = WindowCode.ReadPrefix(row.Data).Length;
            if (length is 0 or > WindowCode.MaxPacket) continue; // damaged on the way
            var seq = _low + (byte)(row.Pivot - (byte)_low);
            var slot = seq % History;
            _seq[slot] = seq;
            _length[slot] = length + 2;
            row.Data.AsSpan(0, length + 2).CopyTo(Symbol(seq));
            Restored++;
            Arrived(seq, now);
        }
    }

    /// <summary>The sender is at <paramref name="end"/>: give up what is too far behind it.</summary>
    private void Advance(uint end)
    {
        if ((int)(end - _end) <= 0) return;
        _end = end;
        var low = end - Reach;
        if ((int)(low - _low) <= 0) return;
        if ((int)(low - _low) > Reach)
        {
            // a long outage: nothing pending can still be solved
            for (var seq = _low; seq != _low + Reach; seq++) if (!Known(seq)) Gone++;
            Gone += (int)(low - _low) - Reach;
            foreach (var row in _rows) _spare.Push(row);
            _rows.Clear();
            _low = low;
            Settle();
            return;
        }
        for (; _low != low; _low++)
        {
            if (Known(_low)) continue;
            Gone++;
            var column = (byte)_low;
            var user = _rows.FindIndex(r => r.Factors[column] != 0);
            if (user < 0) continue;
            // one row is spent on removing it from the rest
            var row = _rows[user];
            Release(user);
            var inverse = Gf256.Inv(row.Factors[column]);
            foreach (var other in _rows)
                if (other.Factors[column] != 0) Combine(other, row, Gf256.Mul(other.Factors[column], inverse));
            _spare.Push(row);
        }
        Settle();
    }

    /// <summary>What was given up is not waited for either.</summary>
    private void Settle()
    {
        for (; (int)(_low - _next) > 0; _next++)
            if (Known(_next)) Deliver(_next);
        HandOn();
    }
}
