using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using BatterMC.Core;
using BatterMC.Protocol;

namespace MuxiTunnel.Server;

/// <summary>
/// <c>muxi-p2p-agent connect</c>: the connecting side as a local port forwarder.
///
/// Finds the agent through the control plane, tries its direct candidates (IPv6, LAN, mapped
/// port) with the TCP tunnel first and hole punching (UDP + QUIC, then TCP) after, then listens
/// on a loopback port and carries every local connection over the tunnel as one stream.
///
/// Speaks JSON lines on stdout so a host process can drive it: <c>{"event":"ready","port":N,
/// "route":"..."}</c> once usable, <c>{"event":"lost"}</c> when the tunnel dies (exit 4),
/// <c>{"event":"error","error":"..."}</c> when it cannot be built (exit 3). It also exits when its
/// stdin closes, so it never outlives the process that started it.
/// </summary>
internal static class Connect
{
    public static async Task<int> RunAsync(string[] args)
    {
        var controlPlane = Program.Value(args, "--control-plane") ?? Environment.GetEnvironmentVariable("MUXI_CONTROL_PLANE");
        var serverId = Program.Value(args, "--server-id");
        var reflector = Program.Value(args, "--reflector") ?? Environment.GetEnvironmentVariable("MUXI_REFLECTOR") ?? "";
        var listen = Program.Value(args, "--listen") ?? "127.0.0.1:0";
        var directOnly = args.Contains("--no-punch");
        if (string.IsNullOrWhiteSpace(controlPlane) || string.IsNullOrWhiteSpace(serverId))
        {
            Emit("error", ("error", "connect needs --control-plane and --server-id"));
            return 2;
        }
        ControlPlaneClient.SetHeaders(Headers(args));
        var logFile = Environment.GetEnvironmentVariable("MUXI_LOG_FILE");
        if (!string.IsNullOrWhiteSpace(logFile))
        {
            Log.InitFile(logFile);
            Log.Info($"connect {serverId}（反射器 {reflector}）");
        }
        Egress.Log = message =>
        {
            Log.Info(message);
            Emit("progress", ("text", message));
        };

        using var lifetime = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; lifetime.Cancel(); };
        _ = Task.Run(() =>
        {
            // The host closing our stdin (or dying) ends the forwarder.
            try { while (Console.In.Read() >= 0) { } } catch { }
            lifetime.Cancel();
        });

        IMuxiTunnel? tunnel;
        try
        {
            tunnel = await EstablishAsync(controlPlane, serverId, reflector, directOnly, lifetime.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            Emit("error", ("error", error.Message));
            return 3;
        }
        if (tunnel is null)
        {
            Emit("error", ("error", "no route to the device"));
            return 3;
        }

        var endpoint = IPEndPoint.Parse(listen);
        var listener = new TcpListener(endpoint);
        listener.Start(64);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        UdpClient? udpBridge = null;
        if (tunnel is IDatagramTunnel dg && dg.SupportsDatagrams)
        {
            udpBridge = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            DatagramWire.PrepareBridge(udpBridge.Client);
            var udpPort = ((IPEndPoint)udpBridge.Client.LocalEndPoint!).Port;
            _ = RunUdpBridgeAsync(udpBridge, dg, lifetime.Token);
            Emit("ready", ("port", port), ("udp_port", udpPort), ("udp_raw", dg.RawDatagrams), ("route", tunnel.Describe), ("local", tunnel.Ends.Local), ("peer", tunnel.Ends.Peer));
        }
        else
        {
            Emit("ready", ("port", port), ("route", tunnel.Describe), ("local", tunnel.Ends.Local), ("peer", tunnel.Ends.Peer));
        }

        var watch = Task.Run(async () =>
        {
            while (!lifetime.IsCancellationRequested && tunnel.IsAlive)
                await Task.Delay(500, lifetime.Token).ConfigureAwait(false);
        });
        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                var accept = listener.AcceptTcpClientAsync(lifetime.Token).AsTask();
                var done = await Task.WhenAny(accept, watch).ConfigureAwait(false);
                if (done == watch) break;
                var client = await accept.ConfigureAwait(false);
                client.NoDelay = true;
                _ = PipeAsync(client, tunnel, lifetime.Token);
            }
        }
        catch (OperationCanceledException) { }
        listener.Stop();
        udpBridge?.Dispose();
        var lost = !tunnel.IsAlive && !lifetime.IsCancellationRequested;
        P2PTunnel.DisposeInBackground(tunnel);
        if (lost)
        {
            Emit("lost");
            return 4;
        }
        return 0;
    }

    /// <summary>
    /// Everything one device needs in one process (<c>muxi-p2p-agent connect-daemon</c>): the tunnels
    /// it opens to other devices, however many, and the serving half other devices reach it through.
    ///
    /// Speaks NDJSON commands on stdin (<c>open</c>, <c>close</c>, <c>serve</c>, <c>targets</c>, <c>unserve</c>,
    /// <c>stats</c>) and NDJSON events on stdout (<c>daemon-ready</c>, <c>progress</c>, <c>ready</c>,
    /// <c>error</c>, <c>lost</c>; <c>serving</c>, <c>serve-log</c>, <c>serve-ended</c>; <c>stats</c>).
    /// Exits cleanly when stdin closes.
    /// </summary>
    public static async Task<int> RunDaemonAsync(string[] args)
    {
        var logFile = Environment.GetEnvironmentVariable("MUXI_LOG_FILE");
        if (!string.IsNullOrWhiteSpace(logFile))
        {
            Log.InitFile(logFile);
            Log.Info("connect-daemon started");
        }
        Egress.Log = message =>
        {
            Log.Info(message);
            Program.Log(message);
        };
        Program.Output = line => Emit("serve-log", ("text", line));

        using var lifetime = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; lifetime.Cancel(); };

        var links = new ConcurrentDictionary<string, ManagedLink>(StringComparer.Ordinal);
        var serving = new Serving();
        Emit("daemon-ready", ("pid", Environment.ProcessId));

        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                var line = await Console.In.ReadLineAsync(lifetime.Token).ConfigureAwait(false);
                if (line is null) break;
                if (string.IsNullOrWhiteSpace(line)) continue;
                HandleDaemonCommand(line, links, serving, lifetime.Token);
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }

        lifetime.Cancel();
        foreach (var kv in links)
            kv.Value.Dispose();
        links.Clear();
        return 0;
    }

    /// <summary>The serving half inside the daemon: one at a time. Used from the command loop only.</summary>
    private sealed class Serving
    {
        private CancellationTokenSource? _stop;
        private Task _task = Task.CompletedTask;

        /// <summary>Of what is being served now: a <c>targets</c> command changes it in place.</summary>
        public LocalTargets? Targets { get; private set; }

        public void Stop()
        {
            _stop?.Cancel();
            _stop = null;
            Targets = null;
        }

        public void Start(string id, Program.ServeOptions options, CancellationToken daemonCt)
        {
            Stop();
            var previous = _task;  // it holds the port until it has ended
            var stop = _stop = CancellationTokenSource.CreateLinkedTokenSource(daemonCt);
            Targets = options.Targets;
            _task = Task.Run(async () =>
            {
                await previous.ConfigureAwait(false);
                try
                {
                    await Program.ServeAsync(options, port => Emit("serving", ("id", id), ("port", port)), stop.Token)
                        .ConfigureAwait(false);
                }
                catch (Exception error)
                {
                    if (!stop.IsCancellationRequested) Emit("serve-ended", ("id", id), ("error", error.Message));
                }
            });
        }
    }

    /// <summary>A <c>serve</c> command's settings; null when something it cannot do without is missing.</summary>
    private static Program.ServeOptions? ServeOptionsFrom(JsonElement root)
    {
        string? Text(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (!IPEndPoint.TryParse(Text("target") ?? "", out var target) || target.Port == 0
            || Text("token") is not { Length: > 0 } token || Text("control_plane") is not { Length: > 0 } controlPlane)
            return null;
        return new Program.ServeOptions(
            root.TryGetProperty("port", out var p) && p.TryGetInt32(out var port) ? port : 0,
            Apply(new LocalTargets(target.Address.ToString(), target.Port), root),
            token, controlPlane, Text("server_id") ?? "default", Text("reflector") ?? "")
        {
            Listen = IPAddress.TryParse(Text("listen") ?? "", out var listen) ? listen : null,
        };
    }

    /// <summary><c>"udp_targets": ["127.0.0.1:1", ...], "services": {"desktop": "127.0.0.1:2", ...}</c> of a command.</summary>
    private static LocalTargets Apply(LocalTargets targets, JsonElement root)
    {
        static IPEndPoint? EndPoint(JsonElement value) =>
            value.ValueKind == JsonValueKind.String && IPEndPoint.TryParse(value.GetString()!, out var parsed) && parsed.Port != 0 ? parsed : null;
        var media = root.TryGetProperty("udp_targets", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Select(EndPoint).OfType<IPEndPoint>() : [];
        var services = root.TryGetProperty("services", out var map) && map.ValueKind == JsonValueKind.Object
            ? from entry in map.EnumerateObject()
              let target = EndPoint(entry.Value)
              where target is not null
              select KeyValuePair.Create(entry.Name, target)
            : [];
        return targets.With(media, services);
    }

    private sealed class ManagedLink(IMuxiTunnel tunnel, TcpListener listener, UdpClient? udp, CancellationTokenSource cts) : IDisposable
    {
        public IMuxiTunnel Tunnel { get; } = tunnel;
        public CancellationTokenSource Cts { get; } = cts;
        private int _disposed;
        private int _streams;
        private bool _retired;

        public void StreamOpened() { lock (Cts) _streams++; }

        public void StreamClosed()
        {
            lock (Cts) if (--_streams > 0 || !_retired) return;
            Dispose();
        }

        /// <summary>A better tunnel to the same device took over: this one ends with its last stream.</summary>
        public void Retire()
        {
            try { listener.Stop(); } catch { }
            lock (Cts)
            {
                _retired = true;
                if (_streams > 0) return;
            }
            Dispose();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Cts.Cancel(); } catch { }
            try { listener.Stop(); } catch { }
            try { udp?.Dispose(); } catch { }
            P2PTunnel.DisposeInBackground(Tunnel);
            try { Cts.Dispose(); } catch { }
        }
    }

    private static void HandleDaemonCommand(
        string line, ConcurrentDictionary<string, ManagedLink> links, Serving serving, CancellationToken daemonCt)
    {
        string? cmd = null, id = null, target = null, controlPlane = null, reflector = null;
        bool noPunch = false, udpOnly = false;
        var headers = new List<KeyValuePair<string, string>>();
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            cmd = root.TryGetProperty("cmd", out var c) ? c.GetString() : null;
            id = root.TryGetProperty("id", out var i) ? i.GetString() : null;
            if (cmd == "serve")
            {
                if (ServeOptionsFrom(root) is { } options) serving.Start(id ?? "", options, daemonCt);
                else Emit("serve-ended", ("id", id), ("error", "serve needs target, token and control_plane"));
                return;
            }
            if (cmd == "targets")
            {
                if (serving.Targets is { } targets) Apply(targets, root);
                return;
            }
            target = root.TryGetProperty("target", out var t) ? t.GetString() : null;
            controlPlane = root.TryGetProperty("control_plane", out var cp) ? cp.GetString() : null;
            reflector = root.TryGetProperty("reflector", out var rf) ? rf.GetString() : "";
            noPunch = root.TryGetProperty("no_punch", out var np) && np.ValueKind == JsonValueKind.True;
            udpOnly = root.TryGetProperty("udp_only", out var uo) && uo.ValueKind == JsonValueKind.True;
            if (root.TryGetProperty("headers", out var hdrs) && hdrs.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in hdrs.EnumerateObject())
                {
                    var val = prop.Value.GetString();
                    if (!string.IsNullOrEmpty(prop.Name) && val is not null)
                        headers.Add(new(prop.Name, val));
                }
            }
        }
        catch (JsonException)
        {
            return;
        }

        if (cmd == "unserve")
        {
            serving.Stop();
            return;
        }
        if (cmd == "close" && !string.IsNullOrWhiteSpace(target))
        {
            if (links.TryRemove(target, out var existing))
                existing.Dispose();
            return;
        }
        if (cmd == "stats")
        {
            var rssMb = Process.GetCurrentProcess().WorkingSet64 / (1024 * 1024);
            Emit("stats", ("active", links.Count), ("rss_mb", rssMb));
            return;
        }
        if (cmd != "open") return;
        if (string.IsNullOrWhiteSpace(target) || string.IsNullOrWhiteSpace(controlPlane))
        {
            Emit("error", ("id", id), ("target", target), ("error", "open needs target and control_plane"));
            return;
        }
        if (headers.Count > 0)
            ControlPlaneClient.SetHeaders(headers);

        _ = OpenManagedAsync(id ?? "", target, controlPlane, reflector ?? "", noPunch, udpOnly, links, daemonCt);
    }

    private static async Task OpenManagedAsync(
        string id, string target, string controlPlane, string reflector, bool noPunch, bool udpOnly,
        ConcurrentDictionary<string, ManagedLink> links, CancellationToken daemonCt)
    {
        IMuxiTunnel? tunnel;
        try
        {
            tunnel = await EstablishAsync(controlPlane, target, reflector, noPunch, daemonCt, targetTag: target, udpOnly: udpOnly)
                .ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            Emit("error", ("id", id), ("target", target), ("error", error.Message));
            return;
        }
        if (tunnel is null)
        {
            Emit("error", ("id", id), ("target", target), ("error", "no route to the device"));
            return;
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(64);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var linkCts = CancellationTokenSource.CreateLinkedTokenSource(daemonCt);

        UdpClient? udpBridge = null;
        int? udpPort = null;
        var udpRaw = false;
        if (tunnel is IDatagramTunnel dg && dg.SupportsDatagrams)
        {
            udpBridge = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            DatagramWire.PrepareBridge(udpBridge.Client);
            udpPort = ((IPEndPoint)udpBridge.Client.LocalEndPoint!).Port;
            udpRaw = dg.RawDatagrams;
            _ = RunUdpBridgeAsync(udpBridge, dg, linkCts.Token);
        }

        var managed = new ManagedLink(tunnel, listener, udpBridge, linkCts);
        links.TryGetValue(target, out var previous);
        links[target] = managed;

        if (udpPort is { } up)
            Emit("ready", ("id", id), ("target", target), ("port", port), ("udp_port", up), ("udp_raw", udpRaw), ("route", tunnel.Describe), ("local", tunnel.Ends.Local), ("peer", tunnel.Ends.Peer));
        else
            Emit("ready", ("id", id), ("target", target), ("port", port), ("route", tunnel.Describe), ("tcp", tunnel is MuxTunnel), ("local", tunnel.Ends.Local), ("peer", tunnel.Ends.Peer));
        previous?.Retire();

        var watch = Task.Run(async () =>
        {
            while (!linkCts.IsCancellationRequested && tunnel.IsAlive)
                await Task.Delay(500, linkCts.Token).ConfigureAwait(false);
        });
        try
        {
            while (!linkCts.IsCancellationRequested)
            {
                var accept = listener.AcceptTcpClientAsync(linkCts.Token).AsTask();
                var done = await Task.WhenAny(accept, watch).ConfigureAwait(false);
                if (done == watch) break;
                var client = await accept.ConfigureAwait(false);
                client.NoDelay = true;
                managed.StreamOpened();
                _ = PipeAsync(client, tunnel, linkCts.Token).ContinueWith(_ => managed.StreamClosed(), TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }

        // replaced: its streams go on without the listener
        if (links.TryGetValue(target, out var now) && !ReferenceEquals(now, managed) && tunnel.IsAlive) return;
        var lost = !tunnel.IsAlive && !linkCts.IsCancellationRequested && !daemonCt.IsCancellationRequested;
        if (links.TryGetValue(target, out var current) && ReferenceEquals(current, managed))
            links.TryRemove(target, out _);
        managed.Dispose();
        if (lost)
            Emit("lost", ("target", target));
    }

    private static IEnumerable<KeyValuePair<string, string>> Headers(string[] args)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i] != "--header") continue;
            var raw = args[i + 1];
            var colon = raw.IndexOf(':');
            if (colon > 0) yield return new(raw[..colon].Trim(), raw[(colon + 1)..].Trim());
        }
        // A credential is better passed in the environment than on the command line.
        var env = Environment.GetEnvironmentVariable("MUXI_CONTROL_PLANE_HEADERS");
        if (string.IsNullOrWhiteSpace(env)) yield break;
        foreach (var line in env.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var colon = line.IndexOf(':');
            if (colon > 0) yield return new(line[..colon].Trim(), line[(colon + 1)..].Trim());
        }
    }

    private static async Task<IMuxiTunnel?> EstablishAsync(
        string controlPlane, string serverId, string reflector, bool directOnly, CancellationToken ct,
        string? targetTag = null, bool udpOnly = false)
    {
        void Progress(string text)
        {
            if (targetTag is not null) Emit("progress", ("target", targetTag), ("text", text));
            else Emit("progress", ("text", text));
        }
        // 一次网络抖动（某条 IPv6 路径丢包、控制面前的 CDN 偶发失败）不该让整次连接失败：再取一次
        var token = await ControlPlaneClient.FetchClientTokenAsync(controlPlane, serverId, TimeSpan.FromSeconds(15), ct)
                        .ConfigureAwait(false)
                    ?? await ControlPlaneClient.FetchClientTokenAsync(controlPlane, serverId, TimeSpan.FromSeconds(15), ct)
                        .ConfigureAwait(false)
                    ?? throw new InvalidOperationException("取不到隧道凭据（控制面连不上或拒绝了这台设备）");
        var snapshot = await ControlPlaneClient.FetchAsync(controlPlane, serverId, TimeSpan.FromSeconds(15), ct)
            .ConfigureAwait(false) ?? throw new InvalidOperationException("the control plane is unreachable");
        if (!snapshot.Online) throw new InvalidOperationException("the device's tunnel agent is not registered");

        // 1. Direct: the agent's own addresses (IPv6, LAN, a router mapping), all at once.
        var direct = new List<Task<TunnelClient?>>();
        var mine = OwnAddresses();
        foreach (var candidate in snapshot.Candidates.Where(c => c.Kind != RouteKind.Relay))
        {
            // 对端公布的地址恰好也是本机的（两边都跑 docker 时的 172.18.0.1 之类）：连过去
            // 只会连到自己身上的 agent，被它以"鉴权失败"拒掉。
            if (IPAddress.TryParse(candidate.Host, out var literal) && mine.Contains(literal)) continue;
            direct.Add(TryDirectAsync(candidate, snapshot.TunnelPort, token, ct));
        }
        while (direct.Count > 0)
        {
            var finished = await Task.WhenAny(direct).ConfigureAwait(false);
            direct.Remove(finished);
            if (await finished.ConfigureAwait(false) is { } tunnel)
            {
                foreach (var other in direct)
                    _ = other.ContinueWith(t => { if (t.IsCompletedSuccessfully && t.Result is { } late) P2PTunnel.DisposeInBackground(late); },
                        TaskScheduler.Default);
                return tunnel;
            }
        }
        if (directOnly) return null;

        // 2. Hole punching through the reflectors and the control plane's rendezvous.
        if (string.IsNullOrWhiteSpace(reflector)) throw new InvalidOperationException("no direct route and no --reflector to punch with");
        var progress = new Progress<string>(Progress);
        return await P2PTunnel.EstablishAsync(controlPlane, serverId, token, reflector, progress, ct, udpOnly: udpOnly).ConfigureAwait(false);
    }

    private static async Task<TunnelClient?> TryDirectAsync(RouteCandidate candidate, int tunnelPort, string token, CancellationToken ct)
    {
        try
        {
            var addresses = IPAddress.TryParse(candidate.Host, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(candidate.Host, ct).ConfigureAwait(false);
            foreach (var address in addresses)
            {
                try
                {
                    var timeout = TimeSpan.FromMilliseconds(candidate.ProbeTimeoutMs > 0 ? candidate.ProbeTimeoutMs : 2500);
                    return await TunnelClient.ConnectAsync(new IPEndPoint(address, tunnelPort), token, timeout, ct).ConfigureAwait(false);
                }
                catch (Exception error) when (!ct.IsCancellationRequested)
                {
                    // 这个地址不通，或者那头不是它（鉴权失败）：换下一个，别让整次连接失败
                    Emit("progress", ("text", $"直连 {address} 未成功：{error.Message}"));
                }
            }
        }
        catch (Exception error) when (!ct.IsCancellationRequested
                                      && error is SocketException or OperationCanceledException or ArgumentException)
        {
        }
        return null;
    }

    /// <summary>本机所有网卡上的地址。</summary>
    private static HashSet<IPAddress> OwnAddresses()
    {
        var own = new HashSet<IPAddress>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            foreach (var info in nic.GetIPProperties().UnicastAddresses)
                own.Add(info.Address);
        }
        catch (System.Net.NetworkInformation.NetworkInformationException)
        {
        }
        return own;
    }

    private static async Task PipeAsync(TcpClient client, IMuxiTunnel tunnel, CancellationToken ct)
    {
        using var _ = client;
        Stream remote;
        try
        {
            remote = await tunnel.OpenStreamAsync(ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            return;
        }
        await using (remote.ConfigureAwait(false))
        {
            var local = client.GetStream();
            using var both = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var up = CopyAsync(local, remote, both.Token);
            var down = CopyAsync(remote, local, both.Token);
            await Task.WhenAny(up, down).ConfigureAwait(false);
            both.Cancel();
            try { await Task.WhenAll(up, down).ConfigureAwait(false); } catch { }
        }
    }

    private static async Task CopyAsync(Stream from, Stream to, CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                var read = await from.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read <= 0) return;
                await to.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                await to.FlushAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or ObjectDisposedException
                                          or SocketException or InvalidOperationException)
        {
        }
    }

    private static async Task RunUdpBridgeAsync(UdpClient udp, IDatagramTunnel tunnel, CancellationToken ct)
    {
        // Several local processes may use this bridge at once: what comes back goes to the one its session is of,
        // anything that names no session to the last one that sent.
        var sessions = new MediaSessions();
        SocketAddress? last = null;
        var lastPort = 0;
        var recvTask = tunnel.RunDatagramReceiveLoopAsync(async payload =>
        {
            if ((sessions.OwnerOf(payload.Span) ?? Volatile.Read(ref last)) is not { } to) return;
            try { await udp.Client.SendToAsync(payload, SocketFlags.None, to, ct).ConfigureAwait(false); }
            catch (Exception error) when (error is SocketException or ObjectDisposedException or OperationCanceledException) { }
        }, ct);

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var packet = await udp.ReceiveAsync(ct).ConfigureAwait(false);
                sessions.Sent(packet.Buffer, packet.RemoteEndPoint);
                if (packet.RemoteEndPoint.Port != lastPort)
                {
                    lastPort = packet.RemoteEndPoint.Port;
                    Volatile.Write(ref last, packet.RemoteEndPoint.Serialize());
                }
                await tunnel.SendDatagramAsync(packet.Buffer, ct).ConfigureAwait(false);
            }
        }
        catch (Exception error) when (error is SocketException or ObjectDisposedException or OperationCanceledException)
        {
        }
        try { await recvTask.ConfigureAwait(false); } catch { }
    }

    private static readonly object EmitLock = new();

    /// <summary>
    /// One JSON line on stdout for the host (Agent Nexus): {"event": ..., fields...}. Written by
    /// hand, not by reflection: the Android build is NativeAOT, where reflection-based
    /// serialization is off and an anonymous object would throw at run time.
    /// </summary>
    internal static void Emit(string @event, params (string Name, object? Value)[] fields)
    {
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("event", @event);
            foreach (var (name, value) in fields)
            {
                switch (value)
                {
                    case null: json.WriteNull(name); break;
                    case int number: json.WriteNumber(name, number); break;
                    case long number: json.WriteNumber(name, number); break;
                    case bool flag: json.WriteBoolean(name, flag); break;
                    default: json.WriteString(name, value.ToString()); break;
                }
            }
            json.WriteEndObject();
        }
        var line = Encoding.UTF8.GetString(buffer.ToArray());
        lock (EmitLock)
        {
            Console.Out.WriteLine(line);
            Console.Out.Flush();
        }
    }
}
