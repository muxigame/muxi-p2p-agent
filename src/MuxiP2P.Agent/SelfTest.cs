using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Sockets;
using System.Text;
using BatterMC.Protocol;

namespace MuxiTunnel.Server;

/// <summary>
/// `muxi-p2p-agent selftest`: checks the pieces a direct tunnel needs on this machine
/// without a control plane or any credentials — msquic loads, the OpenSSL shim makes
/// the ephemeral certificate, a QUIC listener and a connection on this machine can
/// echo a few bytes, and so they can through a shared hole. It prints one JSON line and exits 0 when all of it works,
/// so a packager (Android, macOS) can tell a missing library from a network problem.
/// </summary>
internal static class SelfTest
{
    public static async Task<int> RunAsync()
    {
        var clock = Stopwatch.StartNew();
        string step = "support";
        string? packet = null;  // what the connection really uses: the cap reaches into .NET by reflection
        try
        {
            var support = QuicTunnel.DescribeSupport();
            if (!QuicTunnel.IsSupported) return Report(false, step, support, clock);

            step = "certificate";
            var certificate = QuicTunnel.CreateEphemeralCertificate();

            step = "listen";
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await using var listener = await QuicTunnel.ListenAsync(
                0, certificate, System.Net.Sockets.AddressFamily.InterNetwork, timeout.Token).ConfigureAwait(false);
            var local = listener.LocalEndPoint;
            var peer = new IPEndPoint(local.Address.Equals(IPAddress.Any) ? IPAddress.Loopback : local.Address, local.Port);

            var serve = Task.Run(async () =>
            {
                await using var inbound = await listener.AcceptConnectionAsync(timeout.Token).ConfigureAwait(false);
                await using var stream = await inbound.AcceptInboundStreamAsync(timeout.Token).ConfigureAwait(false);
                var buffer = new byte[64];
                var read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
                await stream.WriteAsync(buffer.AsMemory(0, read), completeWrites: true, timeout.Token).ConfigureAwait(false);
                // Also verify unidirectional non-HoL datagram roundtrip (Step 3 media channel).
                await using var dgIn = await inbound.AcceptInboundStreamAsync(timeout.Token).ConfigureAwait(false);
                var dgPayload = await DatagramWire.ReadAsync(dgIn, timeout.Token).ConfigureAwait(false);
                if (dgPayload is not null)
                {
                    await using var dgOut = await inbound.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, timeout.Token).ConfigureAwait(false);
                    await DatagramWire.WriteAsync(dgOut, dgPayload, timeout.Token).ConfigureAwait(false);
                    dgOut.CompleteWrites();
                }
                // Wait for the client to finish reading before this side tears down.
                try { await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false); } catch { }
            });

            step = "connect";
            await using var connection = await QuicTunnel.ConnectAsync(0, peer, timeout.Token).ConfigureAwait(false);
            packet = MsQuicMtu.Read(connection) is { } size ? $"{size.Min}-{size.Max}" : "unknown";
            step = "echo";
            await using var outbound = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, timeout.Token).ConfigureAwait(false);
            var ping = Encoding.ASCII.GetBytes("muxi-selftest");
            await outbound.WriteAsync(ping, timeout.Token).ConfigureAwait(false);
            var echo = new byte[64];
            var got = 0;
            while (got < ping.Length)
            {
                var n = await outbound.ReadAsync(echo.AsMemory(got), timeout.Token).ConfigureAwait(false);
                if (n == 0) break;
                got += n;
            }
            step = "datagram";
            var dgPing = Encoding.ASCII.GetBytes("muxi-dg-ok");
            await using (var dgOut = await connection.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, timeout.Token).ConfigureAwait(false))
            {
                await DatagramWire.WriteAsync(dgOut, dgPing, timeout.Token).ConfigureAwait(false);
                dgOut.CompleteWrites();
            }
            await using var dgReply = await connection.AcceptInboundStreamAsync(timeout.Token).ConfigureAwait(false);
            var dgEcho = await DatagramWire.ReadAsync(dgReply, timeout.Token).ConfigureAwait(false);
            outbound.CompleteWrites();
            var ok = got == ping.Length && echo.AsSpan(0, got).SequenceEqual(ping)
                     && dgEcho is not null && dgEcho.AsSpan().SequenceEqual(dgPing);
            await serve.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            if (!ok) return Report(false, step, $"echo mismatch ({got} bytes)", clock);
            step = "window code";
            if (WindowProblem() is { } wrong) return Report(false, step, wrong, clock);
            step = "shared hole";
            if (await HoleProblemAsync(certificate, timeout.Token).ConfigureAwait(false) is { } broken)
                return Report(false, step, broken, clock);
            return Report(true, step, support, clock, packet);
        }
        catch (Exception error)
        {
            return Report(false, step, $"{error.GetType().Name}: {error.Message} [{QuicTunnel.DescribeSupport()}]", clock);
        }
    }

    /// <summary>Packets of all sizes, QUIC's and media, one in ten lost: every one must come out once, unchanged
    /// and for whom it was.</summary>
    private static string? WindowProblem()
    {
        const int total = 3000;
        var random = new Random(5);
        var packets = new byte[total][];
        var seen = new bool[total];
        int next = 0, wrong = 0;
        var decoder = new WindowDecoder((packet, media) =>
        {
            var index = BitConverter.ToInt32(packet);
            if (index < 0 || index >= next || seen[index] || media != (index % 3 == 1) || !packet.SequenceEqual(packets[index])) wrong++;
            else seen[index] = true;
        });
        var encoder = new WindowEncoder();
        var repair = new byte[WindowCode.MaxSymbol];
        for (uint id = 0; next < total;)
        {
            var packet = packets[next] = new byte[random.Next(4, WindowCode.MaxPacket + 1)];
            random.NextBytes(packet);
            BitConverter.TryWriteBytes(packet, next++);
            var media = (next - 1) % 3 == 1;
            var seq = encoder.Add(packet, next * 0.001, media);
            if (random.Next(10) != 0) decoder.OnSource(seq, packet, next * 0.001, media);
            if (next % 3 != 0) continue;
            var size = encoder.Repair(++id, next * 0.001, 1, repair, out var first, out var count);
            if (random.Next(10) != 0) decoder.OnRepair(id, first, count, repair.AsSpan(0, size), next * 0.001);
        }
        var missing = seen.Take(total - WindowCode.Span).Count(x => !x);
        return wrong + missing == 0 ? null : $"{wrong} wrong, {missing} missing";
    }

    /// <summary>QUIC through a pair of shared holes on loopback, media next to it.</summary>
    private static async Task<string?> HoleProblemAsync(
        System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, CancellationToken ct)
    {
        static Socket Bound()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return socket;
        }
        var (left, right) = (Bound(), Bound());
        var (leftAt, rightAt) = ((IPEndPoint)left.LocalEndPoint!, (IPEndPoint)right.LocalEndPoint!);
        var secret = PunchProtocol.DeriveSecret("selftest");
        using var server = new SharedHole(left, rightAt, secret, 1, initiator: false);
        using var client = new SharedHole(right, leftAt, secret, 1, initiator: true);
        await using var listener = await QuicTunnel.ListenAsync(
            new IPEndPoint(IPAddress.Loopback, 0), certificate, SharedHole.QuicMtu, ct).ConfigureAwait(false);
        server.OnMedia = packet => server.SendMedia(packet);
        server.Start(listener.LocalEndPoint);
        client.Start();
        var serve = Task.Run(async () =>
        {
            await using var inbound = await listener.AcceptConnectionAsync(ct).ConfigureAwait(false);
            await using var stream = await inbound.AcceptInboundStreamAsync(ct).ConfigureAwait(false);
            await stream.CopyToAsync(stream, ct).ConfigureAwait(false);
            stream.CompleteWrites();
            try { await inbound.AcceptInboundStreamAsync(ct).ConfigureAwait(false); } catch (QuicException) { }
        }, ct);
        await using var connection = await QuicTunnel.ConnectAsync(
            new IPEndPoint(IPAddress.Loopback, 0), client.Entrance, SharedHole.QuicMtu, ct).ConfigureAwait(false);
        await using var outbound = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct).ConfigureAwait(false);
        var sent = new byte[300_000];
        new Random(6).NextBytes(sent);
        var write = outbound.WriteAsync(sent, completeWrites: true, ct).AsTask();
        var echo = new byte[sent.Length];
        await outbound.ReadExactlyAsync(echo, ct).ConfigureAwait(false);
        await write.ConfigureAwait(false);
        if (!echo.AsSpan().SequenceEqual(sent)) return "the QUIC echo differs";
        // the first packets go before the far end has said that it reads media under the window; then they are
        var coded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.OnState = state => { if (state.IndexOf("\"coded\":true"u8) >= 0) coded.TrySetResult(); };
        for (var i = 0; i < 60 && !coded.Task.IsCompleted; i++)
        {
            client.SendMedia("muxi-early"u8);
            await Task.Delay(50, ct).ConfigureAwait(false);
        }
        if (!coded.Task.IsCompleted) return "media does not get into the window";
        var echoed = 0;
        client.OnMedia = packet => { if (packet.SequenceEqual("muxi-media"u8)) Interlocked.Increment(ref echoed); };
        for (var i = 0; i < 20; i++) client.SendMedia("muxi-media"u8);
        for (var i = 0; i < 60 && Volatile.Read(ref echoed) < 20; i++) await Task.Delay(50, ct).ConfigureAwait(false);
        if (echoed != 20) return $"{echoed} of 20 media packets came back";
        await connection.CloseAsync(0, ct).ConfigureAwait(false);
        await serve.WaitAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        return null;
    }

    private static int Report(bool ok, string step, string detail, Stopwatch clock, string? packet = null)
    {
        Connect.Emit("selftest",
            ("ok", ok), ("step", step), ("detail", detail), ("packet", packet),
            ("ms", (long)clock.Elapsed.TotalMilliseconds),
            ("os", System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier));
        return ok ? 0 : 1;
    }
}
