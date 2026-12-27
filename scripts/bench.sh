#!/bin/sh
# 吞吐基准：SS 客户端 -> 服务端，经 SOCKS5，目标是本地原始 TCP 源/汇
# （scripts/bench/anybench.c），目标永远不是瓶颈。
#
# 用法：scripts/bench.sh [-z ZIG_BIN_DIR] [-R RUST_BIN_DIR] [-m METHOD] [-p PAIRS] [-t TESTS] [-r RUNS]
#   PAIRS：zz,rr,zr,rz（客户端-服务端，z=Zig，r=shadowsocks-rust；默认 zz,rr）
#   TESTS：d1,u1,d8,u8（下载/上传，1 或 8 条并发流；默认 d1,u1,d8,u8）
#   RUNS ：每格重复次数（默认 3），输出 "中位数 (最好)" MB/s
#   默认（>=2 核）把客户端一侧（压测端 + 代理客户端）绑在 CPU 0，服务端一侧
#   （代理服务端 + 目标）绑在 CPU 1，相当于两台单核机器。-c 0 关闭绑核。
# 单流 500 MB，8 流各 100 MB。MB = 10^6 字节。
# stderr 另外给出每次结果以及代理（客户端+服务端进程）每 GB 消耗的 CPU 秒数。
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ZB=zig-out/bin
RB=rust-bin
METHOD=2022-blake3-aes-128-gcm
PAIRS=zz,rr
TESTS=d1,u1,d8,u8
RUNS=3
PIN=1
while getopts z:R:m:p:t:r:c: o; do
  case $o in
    z) ZB=$OPTARG;; R) RB=$OPTARG;; m) METHOD=$OPTARG;; p) PAIRS=$OPTARG;; t) TESTS=$OPTARG;;
    r) RUNS=$OPTARG;; c) PIN=$OPTARG;; *) exit 2;;
  esac
done
ZB=$(cd "$ZB" && pwd)
RB=$(cd "$RB" && pwd)
case $METHOD in
  2022-blake3-aes-128-gcm) KEY=$(openssl rand -base64 16);;
  2022-*) KEY=$(openssl rand -base64 32);;
  *) KEY=benchpw;;
esac

BENCH=${ANYBENCH:-/tmp/anybench}
if [ ! -x "$BENCH" ] || [ "$HERE/bench/anybench.c" -nt "$BENCH" ]; then
  ${CC:-cc} -O2 -o "$BENCH" "$HERE/bench/anybench.c" -lpthread || exit 1
fi

CL=; SV=
if [ "$PIN" = 1 ] && [ "$(nproc)" -ge 2 ] && command -v taskset >/dev/null; then
  CL="taskset -c 0"; SV="taskset -c 1"
fi
W=$(mktemp -d)
TP=19500
$SV "$BENCH" serve $TP >"$W/target.log" 2>&1 &
PIDS=$!
ZS=18543; RS=28543
$SV "$ZB/ss-server" -l 127.0.0.1:$ZS -m "$METHOD" -k "$KEY" -no-udp >"$W/zs.log" 2>&1 &
PIDS="$PIDS $!"; ZSPID=$!
$SV "$RB/ssserver" -s 127.0.0.1:$RS -m "$METHOD" -k "$KEY" >"$W/rs.log" 2>&1 &
PIDS="$PIDS $!"; RSPID=$!
sleep 1
start_client() { # kind server_port socks_port
  if [ "$1" = z ]; then $CL "$ZB/ss-client" -l 127.0.0.1:$3 -s 127.0.0.1:$2 -m "$METHOD" -k "$KEY" >"$W/c$3.log" 2>&1 &
  else $CL "$RB/sslocal" -b 127.0.0.1:$3 -s 127.0.0.1:$2 -m "$METHOD" -k "$KEY" >"$W/c$3.log" 2>&1 &
  fi
}
cleanup() { kill $PIDS 2>/dev/null; sleep 0.2; kill -9 $PIDS 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT INT TERM

ticks() { cat /proc/$CPID/stat /proc/$SPID/stat 2>/dev/null | awk '{t += $14 + $15} END {print t}'; }
HZ=$(getconf CLK_TCK)
median() { sort -n | awk '{a[NR]=$1} END{ if (NR==0) print "-"; else printf "%s (%s)", a[int((NR+1)/2)], a[NR] }'; }

for pair in $(echo "$PAIRS" | tr , ' '); do
  c=$(echo $pair | cut -c1); s=$(echo $pair | cut -c2)
  sp=$ZS; [ "$s" = r ] && sp=$RS
  case $pair in zz) cp=11581;; rz) cp=11582;; zr) cp=11583;; rr) cp=11584;; esac
  start_client "$c" $sp $cp
  CPID=$!
  PIDS="$PIDS $CPID"
  SPID=$ZSPID; [ "$s" = r ] && SPID=$RSPID
  sleep 0.5
  $CL "$BENCH" run $cp $TP d 5 1 >/dev/null 2>&1
  line="| $METHOD | $c->$s |"
  cpus=""
  for t in $(echo "$TESTS" | tr , ' '); do
    mode=$(echo $t | cut -c1); k=$(echo $t | cut -c2-)
    mb=500; [ "$k" -gt 1 ] && mb=100
    vals=""
    t0=$(ticks)
    i=0
    while [ $i -lt "$RUNS" ]; do
      v=$($CL timeout 120 "$BENCH" run $cp $TP $mode $mb $k 2>>"$W/err.log" || echo FAIL)
      vals="$vals$v
"
      i=$((i+1))
    done
    t1=$(ticks)
    cpg=$(awk -v a=$t0 -v b=$t1 -v hz=$HZ -v r=$RUNS -v mb=$mb -v k=$k 'BEGIN{printf "%.2f", (b-a)/hz / (r*mb*k/1000)}')
    m=$(printf '%s' "$vals" | grep -v FAIL | median)
    printf '%s' "$vals" | grep -q FAIL && m="$m(FAIL)"
    line="$line $m |"
    cpus="$cpus $cpg |"
    echo "  $METHOD $pair $t runs: $(printf '%s' "$vals" | tr '\n' ' ') -> $m MB/s; proxy CPU $cpg s/GB" >&2
  done
  echo "$line$cpus"
done
[ -s "$W/err.log" ] && { echo "errors:" >&2; cat "$W/err.log" >&2; }
grep -h -i "error\|panic" "$W"/c*.log "$W/zs.log" "$W/rs.log" 2>/dev/null | head -5 >&2
exit 0
