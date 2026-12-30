# muxi-p2p-agent

muxi-p2p 的 .NET 部分：把一台机器上的本地 TCP 服务接到另一台机器上，按顺序尝试 IPv6 直连、
路由器端口映射（UPnP/PCP）、UDP 打洞 + QUIC、TCP 打洞，最后走中转。

总仓是 [muxi-p2p](https://github.com/muxigame/muxi-p2p)，它把本仓和信令仓
[muxi-p2p-signaling](https://github.com/muxigame/muxi-p2p-signaling) 作为 submodule 挂在一起。
只需要端侧代码的项目直接引用本仓。

| 项目 | 作用 |
|---|---|
| `src/MuxiP2P.Protocol` | 协议库：NAT 探测（`MUXI-REFLECT/1`）、UDP/TCP 打洞、QUIC 隧道（System.Net.Quic / msquic）、多路复用、端口映射、线路候选 |
| `src/MuxiP2P.Client` | 连接端：向信令要候选、按线路优先级建链（`P2PTunnel`、`TunnelClient`、`TunnelProbe`） |
| `src/MuxiP2P.Agent` | 被连端 `muxi-p2p-agent`：监听隧道端口，把每条流接到本机目标端口；向信令上报候选、响应打洞 |

连接端（启动器、桌面客户端）`ProjectReference` 到 `src/MuxiP2P.Client`，会自动带上协议库。

## 构建

```bash
dotnet publish src/MuxiP2P.Agent/MuxiP2P.Agent.csproj -c Release -r linux-x64 -o out/linux-x64
dotnet publish src/MuxiP2P.Agent/MuxiP2P.Agent.csproj -c Release -r win-x64 -o out/win-x64
```

长期驻留的场合用原生编译（NativeAOT，还需要 C++ 生成工具 / Xcode 命令行工具），内存约为上面的三分之一到一半：

```bash
dotnet publish src/MuxiP2P.Agent/MuxiP2P.Agent.csproj -c Release -r win-x64 -p:PublishAot=true -p:PublishSingleFile=false -o out/win-x64
```

构建后运行 `muxi-p2p-agent selftest`，最后一行 JSON 的 `ok` 为 `true`、`packet` 为 `1280-1280` 才可用。

需要 .NET 9 SDK。QUIC 在 Windows 11 / Server 2022 上使用系统自带的 msquic；Linux 需要
`libmsquic`（Microsoft 软件源，或由宿主程序随包提供）。

## Agent 参数

```
muxi-p2p-agent --port <隧道监听端口> --target 127.0.0.1:<本机目标端口> --token <密钥>
               [--control-plane <信令地址> --server-id <id> --reflector <反射器主机,...>]
```

`--token`（或 `MUXI_TUNNEL_TOKEN`）是这台 agent 和信令之间的 HMAC 密钥，连接端用的 token 由
信令从它派生。没有内置的反射器地址：不配 `--reflector`（或 `MUXI_REFLECTOR`）时不打洞。

`muxi-p2p-agent connect-daemon` 是给宿主程序用的常驻方式：标准输入输出上一行一个 JSON，一个进程里
既做被连端（`serve` / `unserve`），又维护任意多条主动连接（命令见 `src/MuxiP2P.Agent/Connect.cs`）。

测试用的环境变量：`MUXI_BIND_ADDRESS=127.0.0.1` 只在回环地址上监听（Windows 不会弹防火墙确认），
`MUXI_NO_PORT_MAP=1` 不做路由器端口映射。

## 打洞后的共用通道

UDP 打洞成功、两端版本都支持（候选里带 `x:hole1`）时，打出来的 UDP 口由协议库自己收发
（`src/MuxiP2P.Protocol/Hole`）：

- QUIC 跑在滑动窗口纠错码上面，丢包在它下面补回来，不再因为线路丢包降速；
- 宿主程序的实时数据（例如远程桌面的画面）直接发 UDP 包，走同一个洞、同一个滑动窗口，丢包同样在这里补回来，
  不经 QUIC（对端读不了时照旧单独发，不加保护）；
- 发多快只在这里决定：两类数据共用一个上限和发送节奏，QUIC 先走。每收到一次回执就把
  `{"hole":{"coded","room","queue_ms","loss"}}` 发给本机的宿主程序，`room` 是还能给实时数据的 bit/s（0 = 没有上限）。

对端是旧版本，或两端在同一局域网且没有丢包时，照旧直接用 QUIC。`MUXI_SHARED_HOLE=0` 关闭，
`=1` 表示同一局域网也用。

## 来源

从 `better-mc-remake`（启动器与端侧隧道工具）拆出，经 muxi-p2p（`86f9c17`）分到本仓；文件
来源与拆分时的哈希见总仓的 `SOURCE-PROVENANCE.json`。

Apache-2.0，见 [`LICENSE`](LICENSE)。
