/* anybench: tiny throughput tool for anytls benchmarks.
 * All payload bytes follow a pseudo-random pattern with a prime period and are
 * verified on the receiving side, so a corrupting proxy fails the run.
 *
 *   anybench serve PORT
 *       Target server. Each connection sends a 9-byte request:
 *       'D' + u64be N  -> server streams N pattern bytes then closes.
 *       'U' + u64be N  -> server reads + verifies N bytes, replies 'K' (ok) or 'X'.
 *
 *   anybench run SOCKS_PORT TARGET_PORT MODE(d|u) MB STREAMS
 *       Client: opens STREAMS parallel SOCKS5 connections to 127.0.0.1:SOCKS_PORT,
 *       each requesting 127.0.0.1:TARGET_PORT, and moves MB megabytes (10^6)
 *       per stream. Prints aggregate MB/s (10^6 bytes / s) on stdout.
 *
 * Build: zig cc -O2 -o anybench anybench.c -lpthread
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BUF (256 * 1024)
#define PERIOD 1000003u /* prime: never aligned with TLS records / frames */
static unsigned char *g_pat; /* PERIOD + BUF bytes */

static void init_pattern(void) {
    g_pat = malloc(PERIOD + BUF);
    uint32_t x = 2463534242u;
    for (size_t i = 0; i < PERIOD; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; g_pat[i] = (unsigned char)x; }
    memcpy(g_pat + PERIOD, g_pat, BUF);
}
/* send n pattern bytes starting at stream offset 0 */
static int send_pattern(int fd, uint64_t n) {
    uint64_t off = 0;
    while (off < n) {
        size_t k = n - off < BUF ? (size_t)(n - off) : BUF;
        ssize_t w = write(fd, g_pat + off % PERIOD, k);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        off += (uint64_t)w;
    }
    return 0;
}
/* receive + verify n pattern bytes; 0 ok, -1 io error, -2 mismatch */
static int recv_pattern(int fd, uint64_t n, char *buf) {
    uint64_t off = 0;
    while (off < n) {
        size_t want = n - off < BUF ? (size_t)(n - off) : BUF;
        ssize_t r = read(fd, buf, want);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        if (memcmp(buf, g_pat + off % PERIOD, (size_t)r) != 0) {
            fprintf(stderr, "anybench: DATA MISMATCH near offset %llu\n", (unsigned long long)off);
            return -2;
        }
        off += (uint64_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *p, size_t n) {
    const char *c = p;
    while (n) {
        ssize_t w = write(fd, c, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        c += w; n -= (size_t)w;
    }
    return 0;
}
static int read_full(int fd, void *p, size_t n) {
    char *c = p;
    while (n) {
        ssize_t r = read(fd, c, n);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) return -1;
        c += r; n -= (size_t)r;
    }
    return 0;
}
static uint64_t be64(const unsigned char *b) {
    uint64_t v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | b[i]; return v;
}
static void put64(unsigned char *b, uint64_t v) {
    for (int i = 7; i >= 0; i--) { b[i] = v & 0xff; v >>= 8; }
}

static void *serve_conn(void *arg) {
    int fd = (int)(intptr_t)arg;
    unsigned char req[9];
    char *buf = calloc(1, BUF);
    if (read_full(fd, req, 9) == 0) {
        uint64_t n = be64(req + 1);
        if (req[0] == 'D') {
            send_pattern(fd, n);
        } else if (req[0] == 'U') {
            int rc = recv_pattern(fd, n, buf);
            if (rc != -1) write_all(fd, rc == 0 ? "K" : "X", 1);
        }
    }
    free(buf);
    close(fd);
    return NULL;
}

static int do_serve(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (void *)&a, sizeof a) || listen(s, 128)) { perror("bind/listen"); return 1; }
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
        pthread_create(&t, &at, serve_conn, (void *)(intptr_t)c);
    }
}

static int g_socks, g_target; static char g_mode; static uint64_t g_bytes;
static pthread_barrier_t g_bar;

static int socks_connect(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(g_socks)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (void *)&a, sizeof a)) return -1;
    unsigned char m[3] = {5, 1, 0}, r[10];
    if (write_all(s, m, 3) || read_full(s, r, 2) || r[1] != 0) return -1;
    unsigned char q[10] = {5, 1, 0, 1, 127, 0, 0, 1, g_target >> 8, g_target & 0xff};
    if (write_all(s, q, 10) || read_full(s, r, 10) || r[1] != 0) return -1;
    return s;
}

static void *run_one(void *arg) {
    long *ok = arg;
    int s = socks_connect();
    pthread_barrier_wait(&g_bar);
    if (s < 0) { *ok = 0; return NULL; }
    unsigned char req[9]; req[0] = g_mode == 'd' ? 'D' : 'U'; put64(req + 1, g_bytes);
    char *buf = calloc(1, BUF);
    uint64_t n = g_bytes;
    if (write_all(s, req, 9)) { *ok = 0; goto out; }
    if (g_mode == 'd') {
        *ok = recv_pattern(s, n, buf) == 0;
    } else {
        *ok = send_pattern(s, n) == 0 && read_full(s, buf, 1) == 0 && buf[0] == 'K';
    }
out:
    free(buf); close(s);
    return NULL;
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    init_pattern();
    if (argc == 3 && !strcmp(argv[1], "serve")) return do_serve(atoi(argv[2]));
    if (argc != 7 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: anybench serve PORT | anybench run SOCKS_PORT TARGET_PORT d|u MB STREAMS\n");
        return 2;
    }
    g_socks = atoi(argv[2]); g_target = atoi(argv[3]); g_mode = argv[4][0];
    g_bytes = (uint64_t)atoll(argv[5]) * 1000000ULL; int k = atoi(argv[6]);
    pthread_t t[256]; long ok[256];
    pthread_barrier_init(&g_bar, NULL, k + 1);
    for (int i = 0; i < k; i++) pthread_create(&t[i], NULL, run_one, &ok[i]);
    pthread_barrier_wait(&g_bar); /* all SOCKS handshakes done: start the clock */
    double t0 = now();
    int good = 0;
    for (int i = 0; i < k; i++) { pthread_join(t[i], NULL); good += ok[i] ? 1 : 0; }
    double dt = now() - t0;
    if (good != k) { fprintf(stderr, "anybench: %d/%d streams failed\n", k - good, k); printf("FAIL\n"); return 1; }
    printf("%.1f\n", (double)g_bytes * k / 1e6 / dt);
    return 0;
}
