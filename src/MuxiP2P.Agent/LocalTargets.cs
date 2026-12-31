using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;

namespace MuxiTunnel.Server;

/// <summary>
/// Where the serving half hands over what comes in. Several processes of this machine share one agent: a stream
/// whose first line names a service with a process of its own goes there, every other stream to the default
/// target; a media packet goes to the process its session belongs to (<see cref="MediaSessions"/>). The daemon's
/// <c>targets</c> command changes this while serving: a process that was started again listens elsewhere.
/// </summary>
internal sealed class LocalTargets(string host, int port)
{
    private const int MaxHello = 8192;
    private static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(15);
    private static ReadOnlySpan<byte> Hello => "ANX-REMOTE/"u8;

    private volatile Dictionary<string, IPEndPoint> _services = [];
    private volatile SocketAddress[] _media = [];

    public string Host { get; } = host;
    public int Port { get; } = port;

    /// <summary>The local sockets that may want media packets; all get one whose session nobody has claimed yet.</summary>
    public IReadOnlyList<SocketAddress> Media => _media;

    public LocalTargets With(IEnumerable<IPEndPoint> media, IEnumerable<KeyValuePair<string, IPEndPoint>> services)
    {
        _media = [.. media.Select(x => x.Serialize())];
        _services = new Dictionary<string, IPEndPoint>(services, StringComparer.Ordinal);
        return this;
    }

    /// <summary>
    /// The target of a stream that began with <paramref name="head"/>, and all that was read of it by now: the
    /// target has to get that first.
    /// </summary>
    public async Task<(ReadOnlyMemory<byte> Head, string Host, int Port)> PickAsync(
        Stream stream, ReadOnlyMemory<byte> head, CancellationToken ct)
    {
        var services = _services;
        if (services.Count == 0 || !head.Span.StartsWith(Hello)) return (head, Host, Port);
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
        patience.CancelAfter(HelloTimeout);
        var line = new byte[MaxHello];
        head.CopyTo(line);
        var length = head.Length;
        int end;
        while ((end = Array.IndexOf(line, (byte)'\n', 0, length)) < 0 && length < line.Length)
        {
            var read = await stream.ReadAsync(line.AsMemory(length), patience.Token).ConfigureAwait(false);
            if (read <= 0) break;
            length += read;
        }
        var target = end > 0 && ServiceOf(line.AsMemory(0, end)) is { } service ? services.GetValueOrDefault(service) : null;
        return (line.AsMemory(0, length), target?.Address.ToString() ?? Host, target?.Port ?? Port);
    }

    /// <summary><c>ANX-REMOTE/2 {"service": "desktop", ...}</c> -> <c>desktop</c>.</summary>
    private static string? ServiceOf(ReadOnlyMemory<byte> hello)
    {
        var body = hello.Span.IndexOf((byte)'{');
        if (body < 0) return null;
        try
        {
            using var parsed = JsonDocument.Parse(hello[body..]);
            return parsed.RootElement.TryGetProperty("service", out var service) && service.ValueKind == JsonValueKind.String
                ? service.GetString() : null;
        }
        catch (JsonException) { return null; }
    }
}

/// <summary>
/// Which local process a media session belongs to: the one that sent for it last. A terminal in the core, a desktop
/// in its own process and a login's helper use one tunnel at the same time, each from its own socket; what comes
/// back names its session in the packet's cleartext header (<c>0xA_ type | direction | session, 8 bytes | number</c>).
/// </summary>
internal sealed class MediaSessions
{
    private const int HeaderBytes = 14, MaxSessions = 256;
    private readonly ConcurrentDictionary<ulong, (int Port, SocketAddress Address)> _owners = new();

    private static ulong? SessionOf(ReadOnlySpan<byte> packet) =>
        packet.Length >= HeaderBytes && packet[0] >> 4 == 0xA ? BinaryPrimitives.ReadUInt64BigEndian(packet[2..]) : null;

    public void Sent(ReadOnlySpan<byte> packet, IPEndPoint from)
    {
        if (SessionOf(packet) is not { } session) return;
        if (_owners.TryGetValue(session, out var known) && known.Port == from.Port) return;
        if (_owners.Count >= MaxSessions) _owners.Clear();  // one still in use is back with its next packet
        _owners[session] = (from.Port, from.Serialize());
    }

    public SocketAddress? OwnerOf(ReadOnlySpan<byte> packet) =>
        SessionOf(packet) is { } session && _owners.TryGetValue(session, out var known) ? known.Address : null;
}
