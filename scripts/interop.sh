#!/bin/bash
# 互通测试：6 种加密方法 × 3 种组合（zig→zig、sslocal→zig、zig→ssserver）× TCP/UDP。
# 用法：scripts/interop.sh ZIG_BIN_DIR RUST_BIN_DIR
#   TCP：curl 经 socks5h 访问 https://www.example.com，再做 4 MiB 本地回显校验
#   UDP：SOCKS5 UDP ASSOCIATE 向 8.8.8.8:53 查询 A 记录
# 结果表格输出到 stdout（以及 $GITHUB_STEP_SUMMARY），有失败则退出码非 0。
set -u
ZB=$(cd "${1:-zig-out/bin}" && pwd)
RB=$(cd "${2:-rust-bin}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
PIDS=""
cleanup() { kill $PIDS 2>/dev/null; sleep 0.3; kill -9 $PIDS 2>/dev/null; }
trap cleanup EXIT
METHODS="2022-blake3-aes-128-gcm 2022-blake3-aes-256-gcm 2022-blake3-chacha20-poly1305 aes-128-gcm aes-256-gcm chacha20-ietf-poly1305"

python3 "$HERE/socks_test.py" echo-server 19000 >/dev/null 2>&1 &
PIDS="$PIDS $!"

wait_port() { # port
  for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done
  return 1
}

FAIL=0
TABLE="| method | pairing | TCP (curl) | TCP (4MiB echo) | UDP (DNS) |
|---|---|---|---|---|"
port=20000
for m in $METHODS; do
  case $m in
    2022-blake3-aes-128-gcm) k=$(openssl rand -base64 16);;
    2022-*) k=$(openssl rand -base64 32);;
    *) k='test密码 pw';;
  esac
  zs=$((port+1)); rs=$((port+2)); port=$((port+10))
  LOG_LEVEL=debug "$ZB/ss-server" -l "[::]:$zs" -m "$m" -k "$k" >"$W/zs-$m.log" 2>&1 &
  PIDS="$PIDS $!"
  "$RB/ssserver" -s "127.0.0.1:$rs" -m "$m" -k "$k" -U >"$W/rs-$m.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_port $zs; wait_port $rs
  for pair in zig-zig rust-zig zig-rust; do
    cp=$((port)); port=$((port+1))
    case $pair in
      zig-zig)  LOG_LEVEL=debug "$ZB/ss-client" -l 127.0.0.1:$cp -s 127.0.0.1:$zs -m "$m" -k "$k" >"$W/c-$m-$pair.log" 2>&1 & ;;
      rust-zig) "$RB/sslocal" -b 127.0.0.1:$cp -s 127.0.0.1:$zs -m "$m" -k "$k" -U >"$W/c-$m-$pair.log" 2>&1 & ;;
      zig-rust) LOG_LEVEL=debug "$ZB/ss-client" -l 127.0.0.1:$cp -s 127.0.0.1:$rs -m "$m" -k "$k" >"$W/c-$m-$pair.log" 2>&1 & ;;
    esac
    CP=$!; PIDS="$PIDS $CP"
    wait_port $cp
    t1=FAIL; t2=FAIL; u=FAIL
    for try in 1 2 3; do
      if curl -fsS --max-time 15 -x socks5h://127.0.0.1:$cp https://www.example.com -o /dev/null; then t1=PASS; break; fi
      sleep 1
    done
    python3 "$HERE/socks_test.py" tcp-echo $cp 19000 4 && t2=PASS
    python3 "$HERE/socks_test.py" udp-dns $cp 8.8.8.8 www.example.com && u=PASS
    [ $t1 = PASS ] && [ $t2 = PASS ] && [ $u = PASS ] || {
      FAIL=1
      echo "::group::logs $m $pair"; tail -n 40 "$W/c-$m-$pair.log"; tail -n 40 "$W/zs-$m.log"; tail -n 40 "$W/rs-$m.log"; echo "::endgroup::"
    }
    echo "$m $pair tcp-curl=$t1 tcp-echo=$t2 udp=$u"
    TABLE="$TABLE
| $m | $pair | $t1 | $t2 | $u |"
    kill $CP 2>/dev/null
  done
done
echo
echo "$TABLE"
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && { echo "## Interop"; echo; echo "$TABLE"; } >>"$GITHUB_STEP_SUMMARY"
exit $FAIL
