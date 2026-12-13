/*
 * chronos-sn-default-v2 DL admission gate (n3iwf bed).
 *
 * Place: upf_u, right after the NR-DC DL path selection picked the N3IWF (SN) FAR for an inner IPv4
 * datagram, before the handover buffer, GTP-U encapsulation and the ONVM ring to n3iwf-up (i.e. before
 * the SN's native queuing and encapsulation). One decision per datagram, numbered n = 0, 1, ... from the
 * epoch; warm-up datagrams (t < 0) are admitted and counted separately. The rule and the draws U(n) are
 * those of testbed chronos/gate/trace.py (the draw table is that script's output for this rep and "dl").
 *
 * Control (a thread polls every 10 ms): write a file and rename it to CHRONOS_GATE_CTL
 * (/dev/shm/chronos_dl_gate.ctl):
 *     arm <gate.cfg> <table.bin> <out prefix>      arm with the trace states and epoch of gate.cfg
 *     disarm                                       stop gating; write <out prefix>.events and .json
 * Time: CLOCK_REALTIME (vDSO) at the decision; the epoch in gate.cfg is CLOCK_REALTIME ns.
 */
#include "chronos_gate.h"

#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CG_MAX_STATES 32
#define CG_KIND_DROP 0
#define CG_KIND_ADMIT 1
#define CG_KIND_THR 2
#define CG_MAX_EVENTS (8u << 20)

struct cg_state { uint64_t start, end, thr; uint32_t kind; };
struct cg_ev { uint64_t n; int64_t t_ns; uint32_t state, admit, len, pad; };

struct cg_cfg {
    uint64_t epoch_rt_ns, window_ns;
    uint32_t nstates;
    struct cg_state st[CG_MAX_STATES];
    const uint64_t *table;
    size_t table_n, table_bytes;
    struct cg_ev *ev;
    char out[512];
    /* counters (single writer: the upf_u packet thread) */
    uint64_t n_next, warmup, admitted, dropped, post_window, table_overflow, no_state, not_ipv4, ev_lost;
};

static struct cg_cfg *volatile g_cg;     /* armed config, NULL when disarmed */
static struct cg_cfg *g_retired;         /* last disarmed config, freed at the next swap */

static uint64_t rt_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

__thread uint64_t chronos_gate_last_ev;
int chronos_gate_ev_dynoff = -1;
int chronos_gate_dl(const uint8_t *ip, uint32_t len)
{
    chronos_gate_last_ev = 0;
    struct cg_cfg *c = __atomic_load_n(&g_cg, __ATOMIC_ACQUIRE);
    if (!c)
        return 1;
    if (len < 20 || (ip[0] >> 4) != 4) {
        c->not_ipv4++;
        return 1;
    }
    int64_t t = (int64_t)(rt_ns() - c->epoch_rt_ns);
    if (t < 0) {
        c->warmup++;
        return 1;
    }
    uint64_t n = c->n_next++;
    if ((uint64_t)t >= c->window_ns) {
        c->post_window++;
        return 1;
    }
    uint32_t si = CG_MAX_STATES, kind = CG_KIND_ADMIT;
    uint64_t thr = 0;
    for (uint32_t i = 0; i < c->nstates; i++) {
        if ((uint64_t)t >= c->st[i].start && (uint64_t)t < c->st[i].end) {
            si = i; kind = c->st[i].kind; thr = c->st[i].thr;
            break;
        }
    }
    int admit;
    if (si == CG_MAX_STATES) {
        c->no_state++;
        admit = 1;
    } else if (kind == CG_KIND_DROP) {
        admit = 0;
    } else if (kind == CG_KIND_ADMIT) {
        admit = 1;
    } else if (n >= c->table_n) {
        c->table_overflow++;
        admit = 0;
    } else {
        admit = c->table[n] < thr;
    }
    if (admit) c->admitted++; else c->dropped++;
    chronos_gate_last_ev = n + 1;
    if (c->ev && n < CG_MAX_EVENTS) {
        struct cg_ev *e = &c->ev[n];
        e->n = n; e->t_ns = t; e->state = si; e->admit = (uint32_t)admit; e->len = len; e->pad = 1;
    } else {
        c->ev_lost++;
    }
    return admit;
}

static struct cg_cfg *cg_load(const char *cfgp, const char *tabp, const char *out)
{
    struct cg_cfg *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    char line[256];
    FILE *f = fopen(cfgp, "r");
    if (!f) { free(c); return NULL; }
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b, d; unsigned k;
        if (sscanf(line, "epoch_realtime_ns %llu", &a) == 1) c->epoch_rt_ns = a;
        else if (sscanf(line, "window_ns %llu", &a) == 1) c->window_ns = a;
        else if (sscanf(line, "state %llu %llu %u %llu", &a, &b, &k, &d) == 4 && c->nstates < CG_MAX_STATES) {
            c->st[c->nstates].start = a; c->st[c->nstates].end = b;
            c->st[c->nstates].kind = k; c->st[c->nstates].thr = d; c->nstates++;
        }
    }
    fclose(f);
    int fd = open(tabp, O_RDONLY);
    struct stat sb;
    /* the campaign's trace: 16 states over a 15 s window */
    if (fd < 0 || fstat(fd, &sb) < 0 || !c->epoch_rt_ns || c->nstates != 16 || c->window_ns != 15000000000ull) {
        if (fd >= 0) close(fd);
        free(c);
        return NULL;
    }
    void *m = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) { free(c); return NULL; }
    c->table = m; c->table_bytes = (size_t)sb.st_size; c->table_n = (size_t)sb.st_size / 8;
    c->ev = mmap(NULL, (size_t)CG_MAX_EVENTS * sizeof(struct cg_ev), PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (c->ev == MAP_FAILED) { munmap(m, c->table_bytes); free(c); return NULL; }
    snprintf(c->out, sizeof(c->out), "%s", out);
    return c;
}

static void cg_dump(struct cg_cfg *c)
{
    char p[600];
    uint64_t nev = c->n_next < CG_MAX_EVENTS ? c->n_next : CG_MAX_EVENTS;
    /* only events of datagrams inside the window were recorded */
    snprintf(p, sizeof(p), "%s.events", c->out);
    FILE *f = fopen(p, "wb");
    if (f) {
        for (uint64_t i = 0; i < nev; i++)
            if (c->ev[i].pad == 1)          /* recorded: an in-window datagram */
                fwrite(&c->ev[i], sizeof(struct cg_ev), 1, f);
        fclose(f);
    }
    snprintf(p, sizeof(p), "%s.json", c->out);
    f = fopen(p, "w");
    if (f) {
        fprintf(f, "{\"epoch_realtime_ns\":%" PRIu64 ",\"window_ns\":%" PRIu64 ",\"nstates\":%u,\"draws_loaded\":%zu,"
                "\"n_gated\":%" PRIu64 ",\"warmup\":%" PRIu64 ",\"admitted\":%" PRIu64 ",\"dropped\":%" PRIu64 ","
                "\"post_window\":%" PRIu64 ",\"table_overflow\":%" PRIu64 ",\"no_state\":%" PRIu64 ","
                "\"not_ipv4\":%" PRIu64 ",\"events_lost\":%" PRIu64 "}\n",
                c->epoch_rt_ns, c->window_ns, c->nstates, c->table_n, c->n_next, c->warmup, c->admitted,
                c->dropped, c->post_window, c->table_overflow, c->no_state, c->not_ipv4, c->ev_lost);
        fclose(f);
    }
}

static void *cg_ctl_thread(void *arg)
{
    const char *ctl = arg;
    struct timespec last = {0, 0};
    struct stat sb0;
    if (stat(ctl, &sb0) == 0)
        last = sb0.st_mtim;   /* a control file left from before this process start is not re-applied */
    for (;;) {
        struct stat sb;
        if (stat(ctl, &sb) == 0 &&
            (sb.st_mtim.tv_sec != last.tv_sec || sb.st_mtim.tv_nsec != last.tv_nsec)) {
            last = sb.st_mtim;
            char line[1600] = {0}, a[512] = {0}, b[512] = {0}, o[512] = {0};
            FILE *f = fopen(ctl, "r");
            if (f) {
                if (!fgets(line, sizeof(line), f)) line[0] = 0;
                fclose(f);
            }
            struct cg_cfg *old = __atomic_load_n(&g_cg, __ATOMIC_ACQUIRE);
            if (sscanf(line, "arm %511s %511s %511s", a, b, o) == 3) {
                struct cg_cfg *c = cg_load(a, b, o);
                if (c) {
                    __atomic_store_n(&g_cg, c, __ATOMIC_RELEASE);
                    printf("UPF-U INFO chronos DL gate armed: cfg %s, %zu draws, epoch %" PRIu64 "\n", a, c->table_n,
                           c->epoch_rt_ns);
                } else {
                    __atomic_store_n(&g_cg, NULL, __ATOMIC_RELEASE);
                    printf("UPF-U ERROR chronos DL gate: cannot load %s / %s (gate disarmed)\n", a, b);
                }
            } else if (strncmp(line, "disarm", 6) == 0) {
                __atomic_store_n(&g_cg, NULL, __ATOMIC_RELEASE);
                printf("UPF-U INFO chronos DL gate disarmed\n");
            }
            fflush(stdout);
            if (old && old != __atomic_load_n(&g_cg, __ATOMIC_ACQUIRE)) {
                usleep(100000);   /* let the packet thread leave the old config */
                cg_dump(old);
                printf("UPF-U INFO chronos DL gate: %" PRIu64 " gated (%" PRIu64 " admitted, %" PRIu64
                       " dropped, %" PRIu64 " warm-up) -> %s.json\n", old->n_next, old->admitted,
                       old->dropped, old->warmup, old->out);
                fflush(stdout);
                /* deferred free: the config retired by the previous swap is released now (one whole run
                 * later), so a packet thread preempted inside chronos_gate_dl never touches freed memory */
                if (g_retired) {
                    munmap(g_retired->ev, (size_t)CG_MAX_EVENTS * sizeof(struct cg_ev));
                    munmap((void *)g_retired->table, g_retired->table_bytes);
                    free(g_retired);
                }
                g_retired = old;
            }
        }
        usleep(10000);
    }
    return NULL;
}

#include <rte_mbuf_dyn.h>
void chronos_gate_init(void)
{
    { static const struct rte_mbuf_dynfield d = { .name = "chronos_gate_ev", .size = sizeof(uint64_t), .align = __alignof__(uint64_t) };
      chronos_gate_ev_dynoff = rte_mbuf_dynfield_register(&d); }
    static pthread_t th;
    const char *ctl = getenv("CHRONOS_GATE_CTL");
    if (!ctl) ctl = "/dev/shm/chronos_dl_gate.ctl";
    if (pthread_create(&th, NULL, cg_ctl_thread, (void *)ctl) == 0) {
        pthread_detach(th);
        printf("UPF-U INFO chronos DL gate control: %s\n", ctl);
    }
}
