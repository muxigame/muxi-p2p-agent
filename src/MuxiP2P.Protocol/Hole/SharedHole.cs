using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace BatterMC.Protocol;

/// <summary>
/// A punched UDP hole that stays ours: the socket that made it is never closed, and everything goes
/// through it together — QUIC (which talks to this class over loopback instead of owning the port)
/// and media packets, which skip QUIC. See <see cref="HoleEngine"/> for what happens to them.
///
/// Before, QUIC took the port over, so nothing else could use the hole, and a path with 8 % loss
/// left QUIC with under 1 Mbps because it takes every loss for congestion.
/// </summary>
public sealed class SharedHole : IDisposable
{
    /// <summary>What both ends must announce before either uses a shared hole.</summary>
    public const string Tag = "x:hole1";

    /// <summary>QUIC's MTU inside the hole: msquic's minimum, 1220 bytes of UDP payload over IPv4.</summary>
    public const ushort QuicMtu = 1248;

    /// <summary>Keep the hole this long after closing QUIC: its goodbye still has to get through.</summary>
    public static readonly TimeSpan Farewell = TimeSpan.FromMilliseconds(150);

    private static readonly double TickSeconds = 1.0 / Stopwatch.Frequency;

    private readonly Socket _outer, _inner;
    private readonly HoleEngine _engine;
    private readonly object _gate = new();
    private readonly Timer _timer, _journal;
    private long _journaled;
    private readonly Action<string>? _log;
    private double _armed = double.PositiveInfinity;
    private SocketAddress _peer;
    private SocketAddress? _quic;
    private SocketAddress? _candidate;
    private ulong _nonce;
    private double _probed = double.NegativeInfinity;
    private bool _fineClock;
    private volatile bool _closed;
    private bool _started;

    /// <summary>Media packets from the peer; called on the receiving thread, must return at once.</summary>
    public PacketSink? OnMedia { get; set; }

    /// <summary>
    /// For whoever sends media here: what the hole knows about the path, as one JSON object, after every
    /// report while media is being sent. The sender has no other way to tell loss the code repairs from a
    /// full path. Called on the receiving thread, must return at once.
    /// </summary>
    public PacketSink? OnState { get; set; }

    private double _mediaAt = double.NegativeInfinity;

    /// <summary>Switched off with MUXI_SHARED_HOLE=0.</summary>
    public static bool Enabled => Environment.GetEnvironmentVariable("MUXI_SHARED_HOLE") != "0";

    /// <summary>MUXI_SHARED_HOLE=1: also where plain QUIC would do (see <see cref="HoleLoadTest.IsLocal"/>).</summary>
    public static bool Always => Environment.GetEnvironmentVariable("MUXI_SHARED_HOLE") == "1";

    /// <param name="live">The socket that made the hole; this object owns it from now on.</param>
    public SharedHole(Socket live, IPEndPoint peer, byte[] secret, ulong session, bool initiator, Action<string>? log = null)
    {
        _log = log;
        _outer = live;
        _peer = peer.Serialize();
        _inner = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Prepare(_outer);
        Prepare(_inner);
        _inner.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var (tx, rx) = HoleEngine.Keys(secret, session, initiator);
        _engine = new HoleEngine(tx, rx, ToWire, ToQuic, packet => OnMedia?.Invoke(packet));
        _timer = new Timer(static state => ((SharedHole)state!).OnTimer(), this, Timeout.Infinite, Timeout.Infinite);
        _journal = new Timer(static state => ((SharedHole)state!).Journal(), this, JournalEvery, JournalEvery);
    }

    private static readonly TimeSpan JournalEvery = TimeSpan.FromMinutes(5);

    /// <summary>A line in the log now and then while the hole is in real use.</summary>
    private void Journal()
    {
        var sent = _engine.SentBytes;
        if (sent - _journaled < 1 << 20) return;
        _journaled = sent;
        _log?.Invoke($"shared hole: {Describe()}");
    }

    /// <summary>Where the local QUIC client connects to instead of the peer.</summary>
    public IPEndPoint Entrance => (IPEndPoint)_inner.LocalEndPoint!;

    /// <summary>Start moving packets. The serving side names its QUIC listener on loopback.</summary>
    public void Start(IPEndPoint? listener = null)
    {
        _quic = listener?.Serialize();
        // threads of their own: a hop through the thread pool per packet costs more than the packet
        _started = true;
        new Thread(() => Receive(_outer, FromWire)) { IsBackground = true, Name = "hole network" }.Start();
        new Thread(() => Receive(_inner, FromQuic)) { IsBackground = true, Name = "hole quic" }.Start();
    }

    private static double Now => Stopwatch.GetTimestamp() * TickSeconds;

    private static void Prepare(Socket socket)
    {
        // Windows reports a closed port of an earlier packet as an error of the next receive
        if (OperatingSystem.IsWindows())
            try { socket.IOControl(unchecked((int)0x9800000C), [0, 0, 0, 0], null); } catch (SocketException) { }
        foreach (var size in (int[])[4 << 20, 1 << 20])
            try { socket.ReceiveBufferSize = size; socket.SendBufferSize = size; break; } catch (SocketException) { }
    }

    private void Receive(Socket socket, Action<ReadOnlyMemory<byte>, SocketAddress> handle)
    {
        var buffer = new byte[2048];
        var from = new SocketAddress(socket.AddressFamily);
        socket.ReceiveTimeout = 2000; // only in case the wake-up in Dispose gets lost
        while (!_closed)
        {
            try
            {
                var size = socket.ReceiveFrom(buffer, SocketFlags.None, from);
                handle(buffer.AsMemory(0, size), from);
            }
            catch (SocketException error) when (error.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
            {
            }
            catch (SocketException) when (!_closed)
            {
                // a datagram larger than the buffer, a network change: the next one may be fine
                Thread.Sleep(5);
            }
            catch (Exception error) when (error is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                break;
            }
            catch (Exception error)
            {
                _log?.Invoke($"shared hole: {error.GetType().Name}: {error.Message}");
            }
        }
        socket.Dispose();
    }

    // ---- packets from both sides

    private void FromQuic(ReadOnlyMemory<byte> packet, SocketAddress from)
    {
        lock (_gate)
        {
            if (_closed) return;
            // the client's QUIC picks its own port: the first packet tells
            if (_quic is null) _quic = Copy(from);
            else if (!_quic.Equals(from)) return;
            _engine.SendQuic(packet.Span, Now);
            Arm();
        }
    }

    public void SendMedia(ReadOnlySpan<byte> packet)
    {
        lock (_gate)
        {
            if (_closed) return;
            _mediaAt = Now;
            _engine.SendMedia(packet, _mediaAt);
            Arm();
        }
    }

    private void FromWire(ReadOnlyMemory<byte> datagram, SocketAddress from)
    {
        lock (_gate)
        {
            if (_closed) return;
            var now = Now;
            var kind = _engine.Receive(datagram.Span, now, out var newest, out var nonce);
            if (kind == HoleEngine.Kind.None) return;
            if (kind == HoleEngine.Kind.Probe) Send(_engine.BuildProbe(true, nonce, now), from);
            else if (!from.Equals(_peer)) Moved(kind, newest, nonce, from, now);
            if (kind == HoleEngine.Kind.Report && now - _mediaAt < 1) OnState?.Invoke(State(now));
            Arm();
        }
    }

    /// <summary>room: bits per second for media, 0 while the path shows no limit; coded: the peer repairs it.</summary>
    private byte[] State(double now)
    {
        var room = _engine.MediaRoom(now);
        var bits = double.IsPositiveInfinity(room) ? 0 : (long)(room * 8);
        return System.Text.Encoding.ASCII.GetBytes(string.Create(System.Globalization.CultureInfo.InvariantCulture,
            $"{{\"hole\":{{\"coded\":{(_engine.MediaCoded ? "true" : "false")},\"room\":{bits},\"queue_ms\":{_engine.Rate.Queue * 1000:0.0},\"loss\":{_engine.Rate.Loss:0.0000}}}}}"));
    }

    /// <summary>
    /// The peer's packets come from another address (its NAT gave it a new port, it changed
    /// networks). Follow only after the new address answered a question: copied packets sent on by
    /// somebody else must not redirect the tunnel.
    /// </summary>
    private void Moved(HoleEngine.Kind kind, bool newest, ulong nonce, SocketAddress from, double now)
    {
        if (kind == HoleEngine.Kind.ProbeReply && _candidate is not null && from.Equals(_candidate) && nonce == _nonce)
        {
            _log?.Invoke($"shared hole: the peer moved to {Show(from)}");
            _peer = _candidate;
            _candidate = null;
            return;
        }
        if (!newest || now - _probed < 0.1) return;
        _probed = now;
        _nonce = (ulong)Random.Shared.NextInt64();
        _candidate = Copy(from);
        Send(_engine.BuildProbe(false, _nonce, now), from);
    }

    private static SocketAddress Copy(SocketAddress address)
    {
        var copy = new SocketAddress(address.Family, address.Buffer.Length) { Size = address.Size };
        address.Buffer.CopyTo(copy.Buffer);
        return copy;
    }

    private static string Show(SocketAddress address) => new IPEndPoint(IPAddress.Any, 0).Create(address).ToString() ?? "?";

    private void ToWire(ReadOnlySpan<byte> datagram) => Send(datagram, _peer);

    private void Send(ReadOnlySpan<byte> datagram, SocketAddress to)
    {
        try { _outer.SendTo(datagram, SocketFlags.None, to); }
        catch (Exception error) when (error is SocketException or ObjectDisposedException) { } // as good as lost on the way
    }

    private void ToQuic(ReadOnlySpan<byte> packet)
    {
        if (_quic is null) return;
        try { _inner.SendTo(packet, SocketFlags.None, _quic); }
        catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
    }

    // ---- time

    private void Arm()
    {
        var due = _engine.Due;
        if (due >= _armed) return; // it fires earlier anyway and looks again
        _armed = due;
        var wait = Math.Max(0, Math.Ceiling((due - Now) * 1000));
        // Windows wakes timers every 15.6 ms unless asked; pacing and prompt repairs need better
        if (OperatingSystem.IsWindows() && !_fineClock) _fineClock = TimeBeginPeriod(1) == 0;
        _timer.Change((long)wait, Timeout.Infinite);
    }

    private void OnTimer()
    {
        lock (_gate)
        {
            if (_closed) return;
            _armed = double.PositiveInfinity;
            _engine.Tick(Now);
            Arm();
            if (double.IsPositiveInfinity(_armed)) Coarse();
        }
    }

    private void Coarse()
    {
        if (!_fineClock) return;
        _fineClock = false;
        _ = TimeEndPeriod(1);
    }

    [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
    private static extern uint TimeBeginPeriod(uint milliseconds);

    [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
    private static extern uint TimeEndPeriod(uint milliseconds);

    // ----

    /// <summary>One line for the log.</summary>
    public string Describe()
    {
        lock (_gate)
        {
            var rate = _engine.Rate;
            var limit = double.IsPositiveInfinity(rate.Limit) ? "none" : $"{rate.Limit * 8 / 1e6:0.0} Mbps";
            return $"rtt {rate.Rtt * 1000:0} ms, loss {rate.Loss * 100:0.0}%, repairs +{rate.RepairShare * 100:0}%, "
                   + $"queue {rate.Queue * 1000:0} ms, limit {limit}, sent {_engine.SentBytes / 1024} KB in {_engine.Sent} packets, "
                   + $"restored {_engine.Restored}, lost for good {_engine.Gone}, dropped for the limit {_engine.QuicDropped} QUIC / {_engine.MediaDropped} media";
        }
    }

    public HoleEngine Engine => _engine;

    public void Dispose()
    {
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            Coarse();
        }
        _timer.Dispose();
        _journal.Dispose();
        // A thread that waits in a receive keeps its socket alive, and closing the socket would wait for
        // that thread (macOS): wake it instead, it closes the socket itself.
        foreach (var socket in (Socket[])[_outer, _inner])
        {
            if (!_started) { socket.Dispose(); continue; }
            try
            {
                var at = (IPEndPoint)socket.LocalEndPoint!;
                socket.SendTo([0], new IPEndPoint(at.Address.Equals(IPAddress.Any) ? IPAddress.Loopback : at.Address, at.Port));
            }
            catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
        }
    }
}
