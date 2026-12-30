using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BatterMC.Protocol;

/// <summary>
/// Everything that happens to packets in a shared hole, without sockets or clocks: the caller hands
/// in packets and the time (seconds, monotonic) and gets packets back through the sinks. Not
/// thread safe.
///
/// Two kinds of traffic share the hole: QUIC's own packets and media packets. Both go under one
/// sliding-window code, so a lossy path looks clean to either, and any repair helps whichever lost
/// something. One pacer serves both once the path turns out to be full, and this is the only place
/// that decides what the path carries: <see cref="MediaRoom"/> tells the sender of the media.
///
/// <code>
/// [type 1][number 4][clock 4][tag 8] then
///   Source   [seq 4][QUIC packet]
///   Repair   [first seq 4][count 1][combination]
///   Media    [packet]                 not in the code: to a peer that does not know MediaSource
///   MediaSource  [seq 4][media packet]
///   Report   HoleReport [features 4]
///   Probe, ProbeReply  [nonce 8]
/// </code>
/// The first byte has bit 0x40 clear, which neither QUIC packets nor punch packets do.
/// The tag covers the header, the length and the start of the body: enough to keep strangers from
/// forging anything; the contents are protected by QUIC's and the media lane's own encryption.
/// </summary>
public sealed class HoleEngine
{
    public enum Kind : byte { None = 0, Source = 0x91, Repair = 0x92, Media = 0x93, Report = 0x94, Probe = 0x95, ProbeReply = 0x96, MediaSource = 0x97 }

    public const int HeaderSize = 17;
    public const int MaxMedia = WindowCode.MaxPacket;

    /// <summary>In a report: this end understands MediaSource. An older one neither says so nor reads it.</summary>
    private const uint CodesMedia = 1;

    /// <summary>Largest datagram: 1244 bytes with a full repair, below what every known path carries.</summary>
    public const int MaxDatagram = 1280;

    private const int TagInput = 44;
    private const double Reach = 0.4;               // seconds of packets a repair still covers
    private const double FlushAfter = 0.005;        // quiet for so long: protect the last packets now,
    private const double FlushSpread = 0.010;       // over this time, so that one run of loss does not take all of it
    private const int FlushMax = 8;
    private const double Burst = 0.010;
    private const double PatienceMax = 0.030;
    private const double QuicWaitMin = 0.020, QuicWaitMax = 0.080;
    private const double MediaWait = 0.250;         // a key frame takes that long; its sender keeps to MediaRoom

    private readonly byte[] _txKey, _rxKey;
    private readonly PacketSink _wire, _quic, _media;
    private readonly byte[] _out = new byte[MaxDatagram];
    private readonly byte[] _tag = new byte[32];
    private readonly byte[] _signed = new byte[11 + TagInput];

    private readonly WindowEncoder _encoder = new();
    private readonly WindowDecoder _decoder;
    private uint _number;
    private double _credit, _lastSource;
    private int _flushes, _flushed, _batch;

    // pacer
    private readonly record struct Item(byte[] Buffer, int Size, double At);
    private sealed class Flow(double weight)
    {
        public readonly Queue<Item> Items = new();
        public readonly double Weight = weight;
        public double Finish;
        public long Dropped;
    }
    private readonly Flow _quicFlow = new(1), _mediaFlow = new(2);
    private double _quicBytes, _quicAt = double.NegativeInfinity;  // QUIC's bytes, fading over LoadTime
    private const double LoadTime = 0.5;
    private double _virtual, _free, _dropped = double.NegativeInfinity;

    // receiving
    private readonly ulong[] _seen = new ulong[16];
    private uint _highest, _received, _bytes, _echo, _delay;
    private bool _heard, _delayKnown;
    private double _repaired = double.NegativeInfinity;
    private double _echoAt, _lastReport = double.NegativeInfinity;
    private int _unreported;

    public HoleRate Rate { get; } = new();

    /// <summary>The peer takes media out of the code: until it says so (its first report) media goes as it is.</summary>
    public bool MediaCoded { get; private set; }

    /// <summary>
    /// Bytes per second of media packets the hole carries now, next to what QUIC uses and with the repairs
    /// paid for; <see cref="HoleRate.Unlimited"/> while the path shows no limit. QUIC is served first but
    /// cannot push media below its share.
    /// </summary>
    public double MediaRoom(double now)
    {
        if (double.IsPositiveInfinity(Rate.Limit)) return HoleRate.Unlimited;
        var cost = 1.05 * (1 + Rate.RepairShare);
        var quic = QuicBytes(now) / LoadTime * cost;
        var share = _mediaFlow.Weight / (_mediaFlow.Weight + _quicFlow.Weight);
        return Math.Max(share * Rate.Limit, Rate.Limit - quic) / cost;
    }

    private double QuicBytes(double now) => _quicBytes * Math.Exp(-Math.Max(0, now - _quicAt) / LoadTime);

    public long QuicDropped => _quicFlow.Dropped;
    public long MediaDropped => _mediaFlow.Dropped;
    public long Restored => _decoder.Restored;
    public long Gone => _decoder.Gone;
    public long Sent { get; private set; }
    public long SentBytes { get; private set; }
    public long Repairs { get; private set; }

    public HoleEngine(byte[] txKey, byte[] rxKey, PacketSink wire, PacketSink quic, PacketSink media)
    {
        (_txKey, _rxKey, _wire, _quic, _media) = (txKey, rxKey, wire, quic, media);
        _decoder = new WindowDecoder((packet, isMedia) => (isMedia ? _media : _quic)(packet));
    }

    /// <summary>Keys for one punched session; the connecting side is the initiator.</summary>
    public static (byte[] Tx, byte[] Rx) Keys(byte[] secret, ulong session, bool initiator)
    {
        byte[] Derive(byte direction)
        {
            Span<byte> label = stackalloc byte[13 + 8 + 1];
            "muxi-hole-v1:"u8.CopyTo(label);
            BinaryPrimitives.WriteUInt64BigEndian(label[13..], session);
            label[21] = direction;
            return HMACSHA256.HashData(secret, label);
        }
        return initiator ? (Derive(1), Derive(2)) : (Derive(2), Derive(1));
    }

    /// <summary>Could this datagram be one of ours? (Punch packets and plain QUIC are not.)</summary>
    public static bool Resembles(ReadOnlySpan<byte> datagram) =>
        datagram.Length > HeaderSize && datagram[0] is >= (byte)Kind.Source and <= (byte)Kind.MediaSource;

    // ---- sending

    /// <summary>A packet QUIC wants out. Larger ones than fit are dropped: those are only its size probes.</summary>
    public void SendQuic(ReadOnlySpan<byte> packet, double now)
    {
        if (packet.Length is 0 or > WindowCode.MaxPacket) return;
        Offer(_quicFlow, packet, now);
    }

    public void SendMedia(ReadOnlySpan<byte> packet, double now)
    {
        if (packet.Length is 0 or > MaxMedia) return;
        Offer(_mediaFlow, packet, now);
    }

    private void Offer(Flow flow, ReadOnlySpan<byte> packet, double now)
    {
        if (double.IsPositiveInfinity(Rate.Limit) && _quicFlow.Items.Count == 0 && _mediaFlow.Items.Count == 0)
        {
            Emit(flow, packet, now);
            return;
        }
        if (flow == _quicFlow) Signal(now);
        var buffer = ArrayPool<byte>.Shared.Rent(packet.Length);
        packet.CopyTo(buffer);
        flow.Items.Enqueue(new Item(buffer, packet.Length, now));
        Pump(now);
    }

    /// <summary>
    /// QUIC has to notice a full path, so packets are dropped here, before the code would hide it.
    /// One per round trip is all its congestion control needs to back off; more would only have to
    /// be sent again. The oldest goes, so that the news travels fastest.
    /// </summary>
    private void Signal(double now)
    {
        var items = _quicFlow.Items;
        if (items.Count < 8) return;
        var wait = now - items.Peek().At;
        if (wait <= Math.Clamp(Rate.Rtt * 0.4, QuicWaitMin, QuicWaitMax)) return;
        if (wait <= Math.Clamp(Rate.Rtt, 0.1, 0.3) && now - _dropped < Rate.Rtt + wait) return;
        _dropped = now;
        ArrayPool<byte>.Shared.Return(items.Dequeue().Buffer);
        _quicFlow.Dropped++;
    }

    /// <summary>
    /// Send what the limit allows. Fair queueing: whoever uses less than its share goes first, so
    /// keystrokes and requests never wait behind the picture, and a file copy cannot starve it.
    /// </summary>
    private void Pump(double now)
    {
        while (true)
        {
            while (_mediaFlow.Items.Count > 0 && now - _mediaFlow.Items.Peek().At > MediaWait)
            {
                ArrayPool<byte>.Shared.Return(_mediaFlow.Items.Dequeue().Buffer);
                _mediaFlow.Dropped++;
            }
            Flow flow;
            if (_quicFlow.Items.Count == 0 && _mediaFlow.Items.Count == 0) return;
            if (_quicFlow.Items.Count == 0) flow = _mediaFlow;
            else if (_mediaFlow.Items.Count == 0) flow = _quicFlow;
            else flow = Math.Max(_virtual, _quicFlow.Finish) <= Math.Max(_virtual, _mediaFlow.Finish) ? _quicFlow : _mediaFlow;
            if (_free > now) return;
            var item = flow.Items.Dequeue();
            _virtual = Math.Max(_virtual, flow.Finish);
            flow.Finish = _virtual + item.Size / flow.Weight;
            Emit(flow, item.Buffer.AsSpan(0, item.Size), now);
            ArrayPool<byte>.Shared.Return(item.Buffer);
        }
    }

    private void Emit(Flow flow, ReadOnlySpan<byte> packet, double now)
    {
        var body = _out.AsSpan(HeaderSize);
        var media = flow == _mediaFlow;
        if (media && !MediaCoded)
        {
            packet.CopyTo(body);
            Transmit(Kind.Media, packet.Length, now);
            return;
        }
        if (!media) (_quicBytes, _quicAt) = (QuicBytes(now) + packet.Length, now);
        var seq = _encoder.Add(packet, now, media);
        BinaryPrimitives.WriteUInt32BigEndian(body, seq);
        packet.CopyTo(body[4..]);
        Transmit(media ? Kind.MediaSource : Kind.Source, 4 + packet.Length, now);
        _batch = now - _lastSource < FlushAfter ? _batch + 1 : 1;
        _lastSource = now;
        _flushed = 0;
        var share = Rate.RepairShare;
        // nothing follows the end of a batch, so its repairs have to do on their own
        _flushes = share == 0 ? 0 : Rate.Loss <= 0.02 ? 1 : 1 + (int)Math.Clamp(Math.Ceiling(2.5 * Rate.Loss * _batch), 1, FlushMax - 1);
        for (_credit += share; _credit >= 1; _credit--) Repair(now);
    }

    private void Repair(double now)
    {
        var body = _out.AsSpan(HeaderSize);
        var size = _encoder.Repair(_number, now, Reach, body[5..], out var first, out var count);
        if (size == 0) return;
        BinaryPrimitives.WriteUInt32BigEndian(body, first);
        body[4] = count;
        Repairs++;
        Transmit(Kind.Repair, 5 + size, now);
    }

    /// <summary>The body is already in place: number, clock and tag it, and send.</summary>
    private void Transmit(Kind kind, int size, double now)
    {
        var total = Seal(kind, size, now);
        if (Rate.Limit < HoleRate.Unlimited) _free = Math.Max(_free, now - Burst) + (total + 28) / Rate.Limit;
        Sent++;
        SentBytes += total;
        _wire(_out.AsSpan(0, total));
    }

    private int Seal(Kind kind, int size, double now)
    {
        _out[0] = (byte)kind;
        BinaryPrimitives.WriteUInt32BigEndian(_out.AsSpan(1), _number++);
        BinaryPrimitives.WriteUInt32BigEndian(_out.AsSpan(5), Clock(now));
        var total = HeaderSize + size;
        Tag(_txKey, _out.AsSpan(0, total));
        _tag.AsSpan(0, 8).CopyTo(_out.AsSpan(9));
        return total;
    }

    private void Tag(byte[] key, ReadOnlySpan<byte> datagram)
    {
        datagram[..9].CopyTo(_signed);
        BinaryPrimitives.WriteUInt16BigEndian(_signed.AsSpan(9), (ushort)datagram.Length);
        var body = datagram[HeaderSize..];
        body = body[..Math.Min(body.Length, TagInput)];
        body.CopyTo(_signed.AsSpan(11));
        HMACSHA256.HashData(key, _signed.AsSpan(0, 11 + body.Length), _tag);
    }

    /// <summary>Tenths of milliseconds, wrapping.</summary>
    private static uint Clock(double now) => (uint)(long)(now * 10000);

    /// <summary>A probe or its answer, for an address that is not (yet) the peer's.</summary>
    public byte[] BuildProbe(bool reply, ulong nonce, double now)
    {
        BinaryPrimitives.WriteUInt64BigEndian(_out.AsSpan(HeaderSize), nonce);
        return _out.AsSpan(0, Seal(reply ? Kind.ProbeReply : Kind.Probe, 8, now)).ToArray();
    }

    // ---- receiving

    /// <summary>
    /// A datagram from the network. Returns what it was (<see cref="Kind.None"/>: not ours, forged
    /// or a duplicate); <paramref name="newest"/> says that it is the latest the peer sent.
    /// </summary>
    public Kind Receive(ReadOnlySpan<byte> datagram, double now, out bool newest, out ulong nonce)
    {
        newest = false;
        nonce = 0;
        if (!Resembles(datagram) || datagram.Length > MaxDatagram) return Kind.None;
        Tag(_rxKey, datagram);
        if (!CryptographicOperations.FixedTimeEquals(_tag.AsSpan(0, 8), datagram[9..HeaderSize])) return Kind.None;
        var number = BinaryPrimitives.ReadUInt32BigEndian(datagram[1..]);
        if (!Fresh(number, out newest)) return Kind.None;
        var clock = BinaryPrimitives.ReadUInt32BigEndian(datagram[5..]);
        var kind = (Kind)datagram[0];
        var body = datagram[HeaderSize..];

        _received++;
        _bytes += (uint)datagram.Length + 28;
        var delay = Clock(now) - clock;
        if (!_delayKnown || (int)(delay - _delay) < 0) (_delay, _delayKnown) = (delay, true);
        if (newest) (_echo, _echoAt) = (clock, now);
        // reports alone are not answered, or two idle ends would keep each other busy
        if (kind is Kind.Source or Kind.Repair or Kind.Media or Kind.MediaSource) _unreported++;

        // waiting for a missing packet only makes sense while repairs come
        if (kind == Kind.Repair) _repaired = now;
        _decoder.Patience = now - _repaired < 1 ? Math.Clamp(Rate.Rtt / 8, 0.002, PatienceMax) : 0;
        switch (kind)
        {
            case Kind.Source or Kind.MediaSource when body.Length > 4:
                _decoder.OnSource(BinaryPrimitives.ReadUInt32BigEndian(body), body[4..], now, kind == Kind.MediaSource);
                break;
            case Kind.Repair when body.Length > 5:
                _decoder.OnRepair(number, BinaryPrimitives.ReadUInt32BigEndian(body), body[4], body[5..], now);
                break;
            case Kind.Media:
                _media(body);
                break;
            case Kind.Report when body.Length >= 32:
                OnReport(clock, body, now);
                break;
            case Kind.Probe or Kind.ProbeReply when body.Length >= 8:
                nonce = BinaryPrimitives.ReadUInt64BigEndian(body);
                break;
        }
        if (ReportDue() <= now) Report(now);
        return kind;
    }

    private bool Fresh(uint number, out bool newest)
    {
        newest = false;
        const int size = 16 * 64;
        var ahead = _heard ? (int)(number - _highest) : 1;
        if (ahead <= -size) return false;
        if (ahead > 0)
        {
            if (!_heard || ahead >= size) Array.Clear(_seen);
            else for (var n = _highest + 1; n != number; n++) _seen[n / 64 % 16] &= ~(1UL << (int)(n % 64));
            _highest = number;
            _heard = newest = true;
        }
        else if ((_seen[number / 64 % 16] >> (int)(number % 64) & 1) != 0) return false;
        _seen[number / 64 % 16] |= 1UL << (int)(number % 64);
        return true;
    }

    private void OnReport(uint clock, ReadOnlySpan<byte> body, double now)
    {
        uint At(ReadOnlySpan<byte> from, int index) => BinaryPrimitives.ReadUInt32BigEndian(from[(index * 4)..]);
        var report = new HoleReport(clock, At(body, 0) + 1, At(body, 1), At(body, 2), At(body, 3), At(body, 4), At(body, 5),
            At(body, 6), At(body, 7));
        MediaCoded = body.Length >= 36 && (At(body, 8) & CodesMedia) != 0;
        Rate.On(report, now, now - (Clock(now) - report.Echo) / 10000.0, _encoder.Next);
        Pump(now);
    }

    private double ReportDue() => _unreported == 0 ? HoleRate.Unlimited : _lastReport + (_unreported >= 8 ? 0.025 : 0.100);

    private void Report(double now)
    {
        var body = _out.AsSpan(HeaderSize);
        ReadOnlySpan<uint> fields =
            [_highest, _received, _bytes, _echo, (uint)((now - _echoAt) * 10000), _delay, (uint)_decoder.Restored, (uint)_decoder.Gone, CodesMedia];
        for (var i = 0; i < fields.Length; i++) BinaryPrimitives.WriteUInt32BigEndian(body[(i * 4)..], fields[i]);
        _lastReport = now;
        _unreported = 0;
        _delayKnown = false;
        Transmit(Kind.Report, fields.Length * 4, now);
    }

    // ---- time

    /// <summary>When <see cref="Tick"/> wants to be called next (infinity: not before the next packet).</summary>
    public double Due
    {
        get
        {
            var due = Math.Min(ReportDue(), _decoder.HeldUntil);
            if (_flushed < _flushes) due = Math.Min(due, FlushDue);
            if (_quicFlow.Items.Count > 0 || _mediaFlow.Items.Count > 0) due = Math.Min(due, _free);
            return due;
        }
    }

    private double FlushDue => _lastSource + FlushAfter + FlushSpread * _flushed / Math.Max(1, _flushes - 1);

    public void Tick(double now)
    {
        _decoder.Release(now);
        if (ReportDue() <= now) Report(now);
        Pump(now);
        while (_flushed < _flushes && FlushDue <= now + 1e-6)
        {
            _flushed++;
            _credit = Math.Max(-2, _credit - 1);
            Repair(now);
        }
    }
}
