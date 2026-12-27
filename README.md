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
- **转发**：握手（读请求头、拨号、首包）在每连接线程里阻塞完成，之后两个方向交给 epoll 事件循环
  （每 CPU 一个 worker，非阻塞 + 边沿触发）；新连接经 pending 链表 + eventfd 交给 worker，由 worker 自己加进 epoll。
- **AES-GCM**（`src/fast_gcm.zig`）：AArch64 Crypto Extensions / x86_64 AES-NI + PCLMULQDQ 一遍式实现，
  CTR 8 块并行与 GHASH 8 块聚合交织；编译目标带 VAES + VPCLMULQDQ 时走 256 位寄存器。运行时检测 CPU 特性，
  没有硬件 AES 时回落到 std。每条流建流时展开轮密钥和 GHASH 密钥幂，之后每个 chunk 不再做密钥扩展。
- **ChaCha20-Poly1305**（`src/fast_chacha.zig`）：ChaCha20 纵向多块 SIMD（AArch64 / AVX2 8 路，AVX-512 16 路，
  双轮里没有 shuffle）；Poly1305 用 2^64 进制（OpenSSL 的 s1 = r1 + (r1>>2) 形式），并缝合进 ChaCha 轮循环，
  乘法与向量运算重叠。

## 测试

CI（`.github/workflows/ci.yml`）在每次推送时：

1. 运行单元测试并构建；
2. 下载最新的 shadowsocks-rust，对 6 种方法 × 3 种组合（zig→zig、sslocal→zig、zig→ssserver）测试：
   TCP 用 curl 经 `socks5h` 访问 `https://www.example.com` 并做 4 MiB 本地回显校验，
   UDP 用 SOCKS5 UDP ASSOCIATE 向 `8.8.8.8:53` 查询 DNS（`scripts/interop.sh`）；
3. 基准测试 zig↔zig 与 rust↔rust（`scripts/bench.sh`）。

## 性能

两端都绑核：客户端一侧（压测端 + 代理客户端）绑 CPU 0，服务端一侧（代理服务端 + 目标）绑 CPU 1，
相当于两台单核机器；目标为本地原始 TCP 源/汇（`scripts/bench/anybench.c`），单流 500 MB、8 流各 100 MB，
MB = 10^6 字节，3 次取中位数。对照组为 shadowsocks-rust 1.25.0 官方 release。

### x86_64（GitHub Actions，AMD EPYC 9V74，2 vCPU）

| 方法 | ss-zig 下载 / 上传（1 流） | ss-rust | ss-zig 8 流 | ss-rust 8 流 | CPU s/GB zig / rust |
|--|--|--|--|--|--|
| 2022-blake3-aes-128-gcm | 1507 / 1454 | 1307 / 1267 | 1354 / 1379 | 1243 / 1257 | 1.07–1.16 / 1.05–1.20 |
| aes-128-gcm | 1428 / 1303 | 992 / 883 | 1303 / 1360 | 1006 / 892 | 1.11–1.18 / 1.37–1.53 |
| 2022-blake3-chacha20-poly1305 | 1091 / 1089 | 843 / 836 | 1010 / 1027 | 824 / 817 | 1.57–1.67 / 1.89–2.03 |

### AArch64（Neoverse V2，2 vCPU）

| 方法 | ss-zig 下载 / 上传（1 流） | ss-rust | ss-zig 8 流 | ss-rust 8 流 |
|--|--|--|--|--|
| 2022-blake3-aes-128-gcm | 1926 / 1936 | 1827 / 1811 | 1768 / 1771 | 1751 / 1694 |
| aes-128-gcm | 1918 / 1904 | 1873 / 1669 | 1746 / 1746 | 1732 / 1435 |
| 2022-blake3-chacha20-poly1305 | 799 / 812 | 809 / 829 | 776 / 765 | 814 / 812 |

「CPU s/GB」是代理客户端 + 服务端两个进程每传输 1 GB 消耗的 CPU 秒数。不同机器的 CPU 差别很大，
绝对值只适合同一次运行内比较；每次推送的 x86_64 结果见 Actions 里 `bench` 任务的 Summary。

### 内存（AArch64，RSS，客户端 / 服务端）

| 场景 | ss-zig | ss-rust |
|--|--|--|
| 空闲 | 0.9 / 0.9 MB | 5.7 / 5.0 MB |
| 吞吐压测峰值 | 4.0 / 3.6 MB | 8.4 / 7.3 MB |
| 200 条并发连接 | 1.4 / 1.4 MB | 15.6 / 18.4 MB |

### 加密微基准（16 KiB）

| | x86_64（EPYC 9V74） | AArch64（Neoverse V2） |
|--|--|--|
| AES-128-GCM（std → 本项目） | 1134 → 7427 MB/s | — → 4162 MB/s |
| ChaCha20-Poly1305（std → 本项目） | 803 → 2874 MB/s | 467 → 1137 MB/s |

性能工作的进展、放弃过的尝试和剩余工作见 `PERF_TODO.md`。
