using System.Net;
using System.Net.Sockets;

namespace BatterMC.Protocol;

/// <summary>
/// 一条已经建立的端侧隧道。
///
/// 两种实现：TCP 隧道（连到服务端侧工具的监听端口，走 IPv6 直连或中转）和 QUIC
/// 隧道（打洞打通之后在同一个本地端口上起）。代理层只认这个接口，换哪种实现都
/// 不影响游戏那一侧。
/// </summary>
public interface IMuxiTunnel : IAsyncDisposable
{
    /// <summary>隧道还活着吗。断了就该换线而不是继续往里塞数据。</summary>
    bool IsAlive { get; }

    /// <summary>给日志和界面看的对端标识。</summary>
    string Describe { get; }

    /// <summary>The two ends of the connection under the tunnel, as this machine sees them.</summary>
    TunnelEnds Ends { get; }

    /// <summary>
    /// 开一条数据流。返回的流已经接通服务端那侧的 Minecraft，之后就是裸字节。
    /// 调用方负责 Dispose，底层连接随之释放。
    /// </summary>
    Task<Stream> OpenStreamAsync(CancellationToken ct);
}

/// <summary>The address and port on this machine a tunnel runs over, and the peer's.</summary>
public readonly record struct TunnelEnds(IPEndPoint Local, IPEndPoint Peer)
{
    /// <summary>The ends of a tunnel over a UDP port of this machine: the address is the one the system sends to that peer from.</summary>
    public static TunnelEnds Over(int localPort, IPEndPoint peer)
    {
        peer = Plain(peer);
        try
        {
            using var probe = new Socket(peer.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            probe.Connect(peer);  // sends nothing
            return new(new(((IPEndPoint)probe.LocalEndPoint!).Address, localPort), peer);
        }
        catch (SocketException)
        {
            return new(new(peer.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, localPort), peer);
        }
    }

    public static TunnelEnds Of(Socket socket, IPEndPoint peer) => new(Plain((IPEndPoint)socket.LocalEndPoint!), Plain(peer));

    private static IPEndPoint Plain(IPEndPoint end) =>
        end.Address.IsIPv4MappedToIPv6 ? new(end.Address.MapToIPv4(), end.Port) : end;
}

/// <summary>
/// Optional non-head-of-line-blocking datagram channel over an existing tunnel: plain UDP next to
/// QUIC in a <see cref="SharedHole"/>, or independent QUIC unidirectional streams with older peers.
/// </summary>
public interface IDatagramTunnel
{
    bool SupportsDatagrams { get; }

    /// <summary>
    /// The datagrams are plain UDP: lost ones stay lost and QUIC's congestion control does not hold
    /// them back. False: they travel as reliable QUIC streams.
    /// </summary>
    bool RawDatagrams { get; }

    Task SendDatagramAsync(ReadOnlyMemory<byte> payload, CancellationToken ct);
    Task RunDatagramReceiveLoopAsync(Func<ReadOnlyMemory<byte>, ValueTask> onDatagram, CancellationToken ct);
}

/// <summary>Framing helper for [2-byte big-endian length][payload] over unidirectional QUIC streams.</summary>
public static class DatagramWire
{
    public const int MaxDatagramBytes = 4096;

    /// <summary>
    /// The loopback socket to the media process. Room for a whole picture: it arrives as some
    /// hundred packets at once, and Windows keeps only 64 KB by default. And Windows must not turn
    /// "nobody listens on that port yet" into an error of the next receive, which ended the bridge.
    /// </summary>
    public static void PrepareBridge(System.Net.Sockets.Socket bridge)
    {
        if (OperatingSystem.IsWindows())
            try { bridge.IOControl(unchecked((int)0x9800000C), [0, 0, 0, 0], null); }
            catch (System.Net.Sockets.SocketException) { }
        try
        {
            bridge.ReceiveBufferSize = 2 << 20;
            bridge.SendBufferSize = 1 << 20;
        }
        catch (System.Net.Sockets.SocketException) { }
    }

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        if (payload.Length == 0 || payload.Length > MaxDatagramBytes) return;
        var frame = new byte[2 + payload.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)payload.Length);
        payload.CopyTo(frame.AsMemory(2));
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
    }

    public static async Task<byte[]?> ReadAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[2];
        var got = await stream.ReadAtLeastAsync(header, 2, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        if (got < 2) return null;
        var len = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(header);
        if (len == 0 || len > MaxDatagramBytes) return null;
        var payload = new byte[len];
        got = await stream.ReadAtLeastAsync(payload, len, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        return got == len ? payload : null;
    }
}

/// <summary>
/// 把一条流和它底下的资源绑在一起：调用方 Dispose 流的时候，连接也一并关掉。
/// 没有这层的话，TCP 隧道每开一条流就会漏一个 TcpClient。
/// </summary>
public sealed class OwnedStream(Stream inner, IDisposable owner) : Stream
{
    public override bool CanRead => inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => inner.Flush();
    public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        => inner.ReadAsync(buffer, ct);
    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        => inner.WriteAsync(buffer, ct);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing) { try { inner.Dispose(); } catch { } try { owner.Dispose(); } catch { } }
        base.Dispose(disposing);
    }
}
