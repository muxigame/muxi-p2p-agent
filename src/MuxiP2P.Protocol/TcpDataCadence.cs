using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;

namespace BatterMC.Protocol;

/// <summary>Opt-in Windows TCP data stats only. No sockets are opened or shared here.</summary>
public sealed class TcpDataCadence : IDisposable
{
    private const int SioTcpInfo = unchecked((int)0xD8000027);
    private const int Capacity = 16;
    private static int _sequence;
    private static readonly DateTime ProcessStart = GetProcessStart();
    private static DateTime GetProcessStart()
    {
        using var p = Process.GetCurrentProcess();
        return p.StartTime.ToUniversalTime();
    }
    private static bool Live => DateTime.UtcNow - ProcessStart < TimeSpan.FromMinutes(5);
    private readonly Socket _socket;
    private readonly int _role, _serial;
    private readonly long _origin = Stopwatch.GetTimestamp();
    private readonly TcpInfo0? _before;
    private readonly object _lock = new();
    private readonly Queue<Row>[] _tail = [new(Capacity), new(Capacity)];
    private readonly List<Row>[] _slow = [new(Capacity), new(Capacity)];
    private readonly long[] _bytes = [0, 0];
    private bool _suppressed, _closed;
    private (int Local, int Peer, long At)? _loopback;

    public void BindLocal(Socket socket)
    {
        try
        {
            if (socket.LocalEndPoint is not System.Net.IPEndPoint a ||
                socket.RemoteEndPoint is not System.Net.IPEndPoint b) return;
            static bool Loop(System.Net.IPAddress ip) => System.Net.IPAddress.IsLoopback(
                ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
            if (!Loop(a.Address) || !Loop(b.Address)) return;
            lock (_lock) if (!_closed && !_suppressed && _loopback is null)
                _loopback = (a.Port, b.Port, (long)(Stopwatch.GetTimestamp() * (1000.0 / Stopwatch.Frequency)));
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException) { }
    }
    private readonly record struct Row(long First, long End, long At, long Wait);

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpInfo0
    {
        public uint State, Mss;
        public ulong ConnectionTimeMs;
        public byte TimestampsEnabled;
        public uint RttUs, MinRttUs, BytesInFlight, Cwnd, SndWnd, RcvWnd, RcvBuf;
        public ulong BytesOut, BytesIn;
        public uint BytesReordered, BytesRetrans, FastRetrans, DupAcksIn, TimeoutEpisodes;
        public byte SynRetrans;
    }

    private TcpDataCadence(Socket socket, int role)
    {
        _socket = socket;
        _role = role;
        _serial = Interlocked.Increment(ref _sequence);
        _before = Snapshot();
    }

    // In the signed product this environment variable is absent. Never opt into QUIC or
    // into a process's tunnel control socket. Each caller passes the owned TCP DATA socket.
    public static TcpDataCadence? Open(Socket socket, int role)
        => OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("MUXI_TCP_DATA_CADENCE") == "1"
           && Live && socket.SocketType == SocketType.Stream ? new TcpDataCadence(socket, role) : null;

    public long Mark() => (long)Stopwatch.GetElapsedTime(_origin).TotalMilliseconds;

    public void Observe(int direction, int n, long mark)
    {
        if (n <= 0 || !Live) return;
        var at = Mark();
        lock (_lock)
        {
            if (_closed || _suppressed) return;
            var start = _bytes[direction];
            var end = start + n;
            _bytes[direction] = end;
            var row = new Row(start, end, at, Math.Max(0, at-mark));
            var tail = _tail[direction];
            if (tail.Count == Capacity) tail.Dequeue();
            tail.Enqueue(row);
            if (row.Wait < 250) return;
            var slow = _slow[direction];
            if (slow.Count == Capacity)
            {
                var smallest = 0;
                for (var i=1;i<slow.Count;i++)
                    if (slow[i].Wait < slow[smallest].Wait) smallest=i;
                if (slow[smallest].Wait <= row.Wait) slow[smallest]=row;
            }
            else slow.Add(row);
        }
    }

    public void Suppress()
    {
        lock (_lock) _suppressed = true;
    }

    private TcpInfo0? Snapshot()
    {
        if (Marshal.SizeOf<TcpInfo0>() != 88 ||
            Marshal.OffsetOf<TcpInfo0>(nameof(TcpInfo0.BytesOut)).ToInt32() != 48)
            return null;
        try
        {
            var data = new byte[88];
            var n = _socket.IOControl(SioTcpInfo, new byte[4], data);
            return n >= 84 ? MemoryMarshal.Read<TcpInfo0>(data) : null;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or
                                          PlatformNotSupportedException or InvalidOperationException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_closed) return;
            _closed = true;
            if (_suppressed || (_bytes[0] == 0 && _bytes[1] == 0)) return;
            try
            {
                var end = Snapshot();
                using var buffer = new MemoryStream();
                using (var w = new Utf8JsonWriter(buffer))
                {
                    w.WriteStartObject();
                    w.WriteNumber("v",1);
                    w.WriteNumber("role",_role);
                    w.WriteNumber("stream_serial",_serial);
                    w.WriteNumber("age_ms",Mark());
                    if (_loopback is { } bind)
                    {
                        w.WriteStartArray("local_span");
                        w.WriteNumberValue(bind.Local); w.WriteNumberValue(bind.Peer);
                        w.WriteNumberValue(bind.At);
                        w.WriteNumberValue((long)(Stopwatch.GetTimestamp() * (1000.0 / Stopwatch.Frequency)));
                        w.WriteEndArray();
                    }
                    w.WriteNumber("rx",_bytes[0]);
                    w.WriteNumber("tx",_bytes[1]);
                    if (_before is { } b && end is { } a)
                    {
                        w.WriteStartArray("kernel_delta");
                        WriteDelta(w, a.BytesIn, b.BytesIn);
                        WriteDelta(w, a.BytesOut, b.BytesOut);
                        WriteDelta(w, a.BytesRetrans, b.BytesRetrans);
                        WriteDelta(w, a.TimeoutEpisodes, b.TimeoutEpisodes);
                        w.WriteNumberValue(a.RttUs);
                        w.WriteEndArray();
                    }
                    else w.WriteNull("kernel_delta");
                    WriteRows(w,"rx_tail",_tail[0]); WriteRows(w,"tx_tail",_tail[1]);
                    WriteRows(w,"rx_slow",_slow[0]); WriteRows(w,"tx_slow",_slow[1]);
                    w.WriteEndObject();
                }
                // Numeric JSON only; stdout's CLI protocol remains unchanged.
                Console.Error.WriteLine("tcp-data-cadence " + System.Text.Encoding.UTF8.GetString(buffer.ToArray()));
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
            {
                // The diagnostic must not interfere with exiting the normal stream.
            }
        }
    }

    private static void WriteDelta(Utf8JsonWriter w, ulong end, ulong start)
    {
        if (end >= start) w.WriteNumberValue(end-start);
        else w.WriteNullValue(); // reset or wrap is unknown, not "no retransmissions"
    }

    private static void WriteRows(Utf8JsonWriter w, string name, IEnumerable<Row> rows)
    {
        w.WriteStartArray(name);
        foreach (var r in rows)
        {
            w.WriteStartArray(); w.WriteNumberValue(r.First); w.WriteNumberValue(r.End);
            w.WriteNumberValue(r.At); w.WriteNumberValue(r.Wait); w.WriteEndArray();
        }
        w.WriteEndArray();
    }
}
