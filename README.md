# ss-zig

用 Zig 实现的 [Shadowsocks](https://shadowsocks.org/) 客户端与服务端，与
[shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) **线上协议兼容**：
Zig 客户端可连 `ssserver`，`sslocal` 可连 Zig 服务端，TCP 与 UDP 均可。

- 协议：SIP004 AEAD（经典）与 SIP022（Shadowsocks 2022）
- 加密方法：
  - `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`
  - `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
- Zig 版本：**0.17.1**（`minimum_zig_version = 0.17.0`），无第三方依赖、无 libc，静态链接
- 并发模型：`std.Io.Threaded` + 每连接线程（阻塞 IO），数据通路直接用 `readv`/`writev` 系统调用，
  分块原地加解密，不做额外拷贝

## 构建

```sh
zig build -Doptimize=ReleaseSafe                 # 输出 zig-out/bin/{ss-server,ss-client}
zig build -Doptimize=ReleaseSafe -Dstrip=true    # 去掉调试信息
zig build test                                   # 单元测试
# 交叉编译（静态）
zig build -Dtarget=x86_64-linux  -Doptimize=ReleaseSafe -Dstrip=true
zig build -Dtarget=x86_64-linux  -Dcpu=x86_64_v3+aes+pclmul -Doptimize=ReleaseSafe -Dstrip=true
zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSafe -Dstrip=true
```

- **x86_64**：建议用 `x86_64-v3` 版本（带 AES-NI / PCLMUL）。baseline 版本没有 AES-NI，AES-GCM 走软件实现，
  这时请选择 `chacha20` 类方法。
- **aarch64**：通用构建即可，AES-GCM 在运行时检测 ARMv8 Crypto Extensions 并走快速实现。

也可以直接下载 [Releases](https://github.com/qaz69s/ss-zig/releases) 里的预编译文件：
`ss-{server,client}-{x86_64,x86_64-v3,aarch64}`，附 `sha256sums.txt`。

## 使用

参数风格同 Go `flag`（`-k xxx`、`-k=xxx`、`--k xxx` 均可）。日志级别用环境变量 `LOG_LEVEL`
（`debug`/`info`/`warn`/`error`），`LOG_TZ_OFFSET`（如 `+0800`）可让日志时间戳显示本地时间。

### 服务端

```sh
# 2022 方法：密码是 base64 编码的 PSK，长度必须等于密钥长度（aes-128 为 16 字节，其余 32 字节）
ss-server -l "[::]:8388" -m 2022-blake3-aes-128-gcm -k "$(openssl rand -base64 16)"
# 经典 AEAD 方法：任意密码
ss-server -l "[::]:8388" -m aes-256-gcm -k 密码
```

| 参数 | 默认值 | 说明 |
|--|--|--|
| `-l` | `[::]:8388` | 监听地址，TCP 与 UDP 同时监听（`[::]` 为双栈） |
| `-m` | `2022-blake3-aes-128-gcm` | 加密方法 |
| `-k` | （必填） | 密码 / PSK |
| `-no-udp` | `false` | 关闭 UDP 中继 |

服务端 TCP 监听开启了 TCP Fast Open（需要 `net.ipv4.tcp_fastopen` 包含 2）。

### 客户端

```sh
ss-client -l 127.0.0.1:1080 -s 服务器:8388 -m 2022-blake3-aes-128-gcm -k PSK
ss-client -l 127.0.0.1:1080 -s 'ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206...@example.com:8388#name'
```

| 参数 | 默认值 | 说明 |
|--|--|--|
| `-l` | `127.0.0.1:1080` | 本地代理监听地址：SOCKS5（CONNECT + UDP ASSOCIATE）与 HTTP CONNECT 自动识别 |
| `-s` | （必填） | 服务器 `host:port`，或 `ss://` 链接（此时忽略 `-m` / `-k`） |
| `-m` | `2022-blake3-aes-128-gcm` | 加密方法 |
| `-k` | （必填） | 密码 / PSK |

`ss://` 链接支持三种写法：

- SIP002：`ss://base64url(method:password)@host:port[/?plugin=...][#tag]`
- SIP002 明文用户信息（2022 推荐）：`ss://method:百分号编码的密码@host:port#tag`
- 旧式：`ss://base64(method:password@host:port)#tag`

插件（`plugin=`）参数会被忽略。

## 实现要点

- **TCP**：客户端把 salt + 请求头 + 首段应用数据（SOCKS 握手后最多等 50 ms）合成一次 `write` 发出；
  加密方向用 `readv` 直接读进每个 chunk 的 payload 槽位并原地加密，一次 `writev` 写出；
  解密方向大缓冲读入、逐 chunk 原地解密后 `writev`。
- **SIP022**：校验请求/响应头时间戳（±30 秒），服务端维护 60 秒的 salt 池防重放，
  认证失败时以 RST 关闭连接（SIP022 防探测策略）；响应头携带请求 salt。
- **UDP**：经典 AEAD、2022 AES（独立头 AES-ECB 加密 + 会话子密钥）、2022 ChaCha（XChaCha20-Poly1305）三种包格式；
  服务端按客户端 session id（经典方法按客户端地址）建立 NAT 会话，空闲 120 秒回收；
  1024 个 packet id 的滑动窗口防重放。
- **DNS**：出站域名解析结果缓存 60 秒。

## 测试

CI（`.github/workflows/ci.yml`）在每次推送时：

1. 运行单元测试并构建；
2. 下载最新的 shadowsocks-rust，对 6 种方法 × 3 种组合（zig→zig、sslocal→zig、zig→ssserver）测试：
   TCP 用 curl 经 `socks5h` 访问 `https://www.example.com` 并做 4 MiB 本地回显校验，
   UDP 用 SOCKS5 UDP ASSOCIATE 向 `8.8.8.8:53` 查询 DNS（`scripts/interop.sh`）；
3. 基准测试 zig↔zig 与 rust↔rust（`scripts/bench.sh`）。

## 性能

GitHub Actions `ubuntu-latest`（Intel Xeon Platinum 8370C，2 vCPU）上的一次结果。客户端一侧（压测端 + 代理客户端）
绑 CPU 0，服务端一侧（代理服务端 + 目标）绑 CPU 1，相当于两台单核机器；目标为本地原始 TCP 源/汇
（`scripts/bench/anybench.c`），单流 500 MB、8 流各 100 MB，MB = 10^6 字节，数值为 3 次的中位数（最好值）。
对照组为 shadowsocks-rust 1.25.0 官方 release（`x86_64-unknown-linux-gnu`），Zig 为本机 ReleaseFast 构建。

| 方法 | 组合 | 下载 1 流 | 上传 1 流 | 下载 8 流 | 上传 8 流 | 代理 CPU s/GB |
|--|--|--|--|--|--|--|
| 2022-blake3-aes-128-gcm | zig→zig | 874.6 (883.3) | 813.6 (975.1) | 891.1 (921.8) | 756.4 (897.0) | 1.79–1.92 |
| 2022-blake3-aes-128-gcm | rust→rust | 1189.6 (1198.1) | 1247.9 (1269.8) | 1049.8 (1075.8) | 867.3 (903.1) | 1.09–1.53 |
| aes-128-gcm | zig→zig | 925.5 (936.3) | 905.4 (907.4) | 861.2 (896.4) | 866.2 (880.0) | 1.79–1.84 |
| aes-128-gcm | rust→rust | 1070.0 (1080.6) | 986.7 (1005.6) | 938.6 (994.7) | 836.0 (849.1) | 1.31–1.62 |

「代理 CPU」是代理客户端 + 服务端两个进程每传输 1 GB 消耗的 CPU 秒数。不同 runner 的 CPU 型号差别很大，
绝对值只适合同一次运行内比较；每次推送的结果见 Actions 里 `bench` 任务的 Summary。

AES-GCM 微基准（同一台机器，16 KiB chunk）：std `Aes128Gcm` 约 1150 MB/s，本项目的 x86_64 一遍式实现
（`src/fast_gcm.zig`：AES-NI 8 块并行 CTR 与 PCLMULQDQ 8 块聚合 GHASH 交织，运行时检测 CPU 特性）约 3600 MB/s。
在没有 AES-NI 的 CPU 上自动回落到 std 实现（此时每条流会预先展开轮密钥和 GHASH 密钥幂）。

## 许可

MIT
