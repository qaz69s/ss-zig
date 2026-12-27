# 性能优化交接文档（perf 分支）

给接手的人 / AI：这里记录 perf 分支的现状、实测数据、做过但放弃的尝试和剩下的工作。
每完成一步就更新本文件并推送。合并到 main 的条件：CI（单元测试、交叉编译、与
shadowsocks-rust 6 种方法互通、bench）全绿，且没有已知的崩溃或明显回退。

## 已完成

| 提交 | 内容 | 效果 |
|--|--|--|
| 2e766fe..4668ff7 | 自研 ChaCha20-Poly1305、AES-GCM 每流缓存、VAES 256 位、UDP 2022 缓存、epoll 事件循环 | 见 README |
| 207ab8e | 修复 evloop 注册竞态：新连接改由 worker 线程自己 EPOLL_CTL_ADD（pending 链表 + eventfd） | 修掉并发连接时二次释放解码缓冲导致的段错误（ARM 上 ~50 条并发半开连接必现） |
| b5b1673 | 撤掉向量化 Poly1305 实验 | P=4/8/16 只有 120–570 MB/s，远慢于标量 |
| 534f71a | Decoder.compact 用 `@memmove` 替代 `std.mem.copyForwards`（逐字节循环） | 2022 方法 64 KiB chunk 时 compact 占客户端 18.5% CPU；ARM 2022-aes 单流 1628 → 1926 MB/s，追平/超过 ss-rust |
| 2489323 | AArch64 的 AEAD 也改用 2^64 进制 Poly1305 | 缝合循环里瓶颈是指令数（前端），2^64 每块指令约少 2.5 倍；微基准 AEAD 0.98→1.10 GB/s，端到端 2022-chacha 712→777 MB/s |
| a877c6a | Poly64 改用 OpenSSL 的 s1 = r1 + (r1>>2) 形式（每块 4 宽乘 + 2 窄乘，原来 6 宽乘） | ARM 微基准 Poly1305 2.34→2.73 GB/s，AEAD 1.10→1.14 GB/s；x86 同样受益（CI EPYC：2022-chacha 957→1091 MB/s，2022-aes 1375→1507 MB/s） |
| 0a8aae5 | README 实现说明与性能表更新 | — |
| anytls-zig 78af16f / 199678e | 同步最新 fast_chacha；session 帧缓冲整理改 @memmove | — |

## 实测（Neoverse-V2，2 vCPU 沙箱，bench.sh 绑核，MB/s：d1 / u1 / d8 / u8）

| 方法 | ss-zig | ss-rust 1.25.0 |
|--|--|--|
| 2022-blake3-aes-128-gcm | 1926 / 1936 / 1768 / 1771 | 1827 / 1811 / 1751 / 1694 |
| aes-128-gcm | 1918 / 1904 / 1746 / 1746 | 1873 / 1669 / 1732 / 1435 |
| 2022-blake3-chacha20-poly1305 | 799 / 812 / 776 / 765 | 809 / 829 / 814 / 812 |

内存（RSS，客户端/服务端）：空闲 zig 0.9/0.9 MB vs rust 5.7/5.0 MB；压测峰值 4.0/3.6 vs 8.4/7.3；
200 并发连接 1.4/1.4 vs 15.6/18.4。

## 剩余工作（按优先级）

1. **ARM ChaCha20-Poly1305 与 ss-rust（ring）基本持平，8 流还差约 5%**。微基准（16 KiB）：ChaCha20 单独约 1.3 GB/s，
   Poly1305 单独约 2.7 GB/s，缝合后约 1.14 GB/s。缝合循环受指令数（前端）限制。已试过但更慢、已放弃：
   - NEON 8 路之外加 1/2/4 个标量 GPR 块（Zig 写法下 LLVM 处理不好，降到 520–950 MB/s）；
   - 把 Poly1305 分组摊到 20 个半轮里（inline 展开过大，降到 880 MB/s）；
   - rot8 改用 ushr+sli 腾出 tbl 掩码寄存器（ChaCha 1.30→1.20 GB/s）。
   还可以试：减少 Core(8) 轮循环里的 q 寄存器溢出（每个双轮约 16 次 ldr/str）；手写 asm 的轮循环。
2. 没有 ARM CI：AArch64 数据只在本地 Neoverse V2 沙箱测过，可考虑加 `ubuntu-24.04-arm` runner 跑 bench。

## 本地测试小抄

- ARM 沙箱的 CPU 报告为 Neoverse-V2 但没有 SVE：`zig build` 的原生检测会生成 SVE 指令导致 build runner 崩溃，
  用 `zig build-exe -OReleaseFast -mcpu=neoverse_v2-sve-sve2 --dep ss -Mroot=src/server_main.zig -Mss=src/ss.zig`
  手动编译；bench 的 anybench 用 `zig cc -mcpu=generic` 编。
- 性能剖析：`perf record -p <pid>`，`perf report --sort srcline --symbols=<符号>` 定位到源码行。
