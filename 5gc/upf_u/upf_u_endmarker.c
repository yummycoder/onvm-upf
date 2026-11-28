/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Ordering argument (see also the roleswap-v2 design, section 7):
 *  - upf_u is one NF thread (one lcore). Every DL packet of a session is
 *    encapsulated in packet_handler on that thread and leaves through one
 *    of two FIFOs: the NF tx_q (-> one ONVM TX thread -> one NIC TX queue,
 *    gNB peers) or the n3iwf-up rx ring (TONF, N3IWF peer).
 *  - msg_handler and user_actions run on the same thread after the burst
 *    has been processed and flushed, so when the sync is applied no packet
 *    for the old path is half-processed.
 *  - Packets already encapsulated for the old path can still wait in the
 *    UE shaper FIFOs. The End Marker waits until the shaper holds none for
 *    that (ip,teid), at most UPF_U_EM_MAX_WAIT_MS, and is then pushed
 *    through the same exit (process_tx_batch -> to_tx_buf/nf_buf) as the
 *    data. The session BUFF ring holds inner packets that are encapsulated
 *    only when drained (for the then-current path), so it never delays an
 *    End Marker.
 */

#include "upf_u_endmarker.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <rte_cycles.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include "onvm_pkt_common.h"
#include "upf_sess_buf.h"
#include "utlt_debug.h"

#include "upf_u_arp.h"
#include "upf_u_config.h"
#include "upf_u_n3iwf.h"
#include "upf_u_shaper.h"
#include "upf_u_trtcm.h"

#define EM_PENDING_MAX 32
#define EM_POOL_NAME   "MProc_pktmbuf_pool"
#define EM_ARP_MAX_WAIT_MS   200   /* give up on an unresolved gNB peer */
#define EM_ARP_RETRY_MS       20   /* re-send ARP while waiting */

typedef struct {
    bool            in_use;
    int32_t         sess_index;
    uint64_t        upf_seid;
    uint32_t        ue_key;          /* session->ueIpv4.addr4.s_addr */
    UpfDlPathEntry  path;
    uint64_t        start_tsc;
    uint64_t        arp_start_tsc;   /* 0 = no neighbour miss yet */
    uint64_t        arp_last_tsc;
    uint32_t        arp_requests;
} em_pending_t;

static em_pending_t g_em_pending[EM_PENDING_MAX];
static uint32_t     g_em_pending_count;
static uint64_t     g_em_sent;
static uint64_t     g_em_sent_timeout;
static uint64_t     g_em_failed;
static struct rte_mempool *g_em_pool;

uint64_t upf_u_em_sent_total(void) {
    return g_em_sent;
}

static const char *
ip_str(uint32_t ip_be, char *buf) {
    struct in_addr a = { .s_addr = ip_be };
    return inet_ntop(AF_INET, &a, buf, INET_ADDRSTRLEN) ? buf : "invalid";
}

static int
em_send(const em_pending_t *p, struct onvm_nf *nf) {
    struct onvm_configuration *cfg = onvm_nflib_get_onvm_config();
    struct rte_mbuf *m;
    struct onvm_pkt_meta *meta;
    uint8_t *l3;
    uint32_t peer_be = p->path.outer_ip.s_addr;
    bool use_n3iwf;

    if (!g_em_pool) {
        g_em_pool = rte_mempool_lookup(EM_POOL_NAME);
        if (!g_em_pool) {
            return -1;
        }
    }
    m = rte_pktmbuf_alloc(g_em_pool);
    if (!m) {
        return -1;
    }
    l3 = (uint8_t *)rte_pktmbuf_append(m, UPF_END_MARKER_L3_LEN);
    if (!l3 || UpfBuildEndMarker(l3, UPF_END_MARKER_L3_LEN, g_n3_ip_be,
                                 peer_be, p->path.teid) == 0) {
        rte_pktmbuf_free(m);
        return -1;
    }

    use_n3iwf = upf_u_n3iwf_peer_matches(g_n3iwf_enabled, g_n3iwf_n3_ip_be,
                                         peer_be);
    if (use_n3iwf) {
        if (upf_u_n3iwf_prepend_internal_ethernet(m) < 0) {
            rte_pktmbuf_free(m);
            return -1;
        }
    } else {
        uint32_t next_hop_be = g_nat_enabled ? g_an_peer_n3_ip_be : peer_be;
        if (attach_l2_or_arp(m, g_n3_port, g_n3_ip_be, next_hop_be, nf) < 0) {
            rte_pktmbuf_free(m);
            return -2;
        }
    }

    meta = onvm_get_pkt_meta(m, cfg->dynfield_offset);
    upf_u_n3iwf_set_route(meta, use_n3iwf, g_n3iwf_service_id, g_n3_port);
    /* Same exit as data: to_tx_buf (port) or nf_buf[n3iwf] (TONF). */
    onvm_pkt_process_tx_batch(nf->nf_tx_mgr, &m, cfg->dynfield_offset, 1, nf);
    onvm_pkt_enqueue_tx_thread(nf->nf_tx_mgr->to_tx_buf, nf);
    onvm_pkt_flush_all_nfs(nf->nf_tx_mgr, nf);
    return use_n3iwf ? 1 : 0;
}

static void
em_schedule(const UpfSession *session, const UpfDlPathEntry *path,
            struct onvm_nf *nf) {
    for (uint32_t i = 0; i < EM_PENDING_MAX; i++) {
        em_pending_t *p = &g_em_pending[i];
        if (p->in_use) {
            continue;
        }
        p->in_use = true;
        p->sess_index = session->index;
        p->upf_seid = session->upfSeid;
        p->ue_key = session->ueIpv4.addr4.s_addr;
        p->path = *path;
        p->start_tsc = rte_get_tsc_cycles();
        p->arp_start_tsc = 0;
        p->arp_last_tsc = 0;
        p->arp_requests = 0;
        g_em_pending_count++;
        upf_u_em_poll(nf);
        return;
    }
    g_em_failed++;
    printf("UPF-U WARN end-marker queue full: session=%d teid=%u not sent\n",
           session->index, path->teid);
    fflush(stdout);
}

void
upf_u_em_poll(struct onvm_nf *nf) {
    uint64_t hz;

    if (g_em_pending_count == 0 || !nf) {
        return;
    }
    hz = rte_get_timer_hz();
    for (uint32_t i = 0; i < EM_PENDING_MAX; i++) {
        em_pending_t *p = &g_em_pending[i];
        uint32_t in_shaper = 0;
        uint32_t in_buff = 0;
        uint64_t waited;
        bool timeout;
        int rc;
        char ipbuf[INET_ADDRSTRLEN];
        char ipbuf2[INET_ADDRSTRLEN];

        if (!p->in_use) {
            continue;
        }
        {
            int ue_idx = findIndexByUeIpAddress(p->ue_key);
            if (ue_idx >= 0) {
                in_shaper = upf_u_shaper_count_path(ue_idx,
                                                    p->path.outer_ip.s_addr,
                                                    p->path.teid);
            }
        }
        if (g_sess_buf && p->sess_index >= 0 &&
            p->sess_index < SESS_BUF_MAX_USERS) {
            UpfSessBuf *sb = &g_sess_buf[p->sess_index];
            if (sb->ring_created && sb->ring) {
                in_buff = rte_ring_count(sb->ring);
            }
        }
        waited = rte_get_tsc_cycles() - p->start_tsc;
        timeout = waited * 1000 >= hz * UPF_U_EM_MAX_WAIT_MS;
        if (in_shaper && !timeout) {
            continue;
        }

        /* gNB peer without an L2 neighbour (e.g. no DL data since the
         * UPF started): resolve it the way data packets do and keep the
         * End Marker pending. No data can have been sent to an unresolved
         * peer (it would have been dropped), so waiting reorders nothing. */
        {
            uint32_t peer_be = p->path.outer_ip.s_addr;
            bool to_n3iwf = upf_u_n3iwf_peer_matches(
                g_n3iwf_enabled, g_n3iwf_n3_ip_be, peer_be);
            uint32_t next_hop_be = g_nat_enabled ? g_an_peer_n3_ip_be : peer_be;

            if (!to_n3iwf && !upf_arp_neigh_reachable(g_n3_port, next_hop_be)) {
                uint64_t now = rte_get_tsc_cycles();

                if (p->arp_start_tsc == 0) {
                    p->arp_start_tsc = now;
                    printf("UPF-U INFO end-marker waiting for ARP: session=%d teid=%u peer=%s next_hop=%s\n",
                           p->sess_index, p->path.teid,
                           ip_str(peer_be, ipbuf), ip_str(next_hop_be, ipbuf2));
                    fflush(stdout);
                }
                if ((now - p->arp_start_tsc) * 1000 < hz * EM_ARP_MAX_WAIT_MS) {
                    if (p->arp_requests == 0 ||
                        (now - p->arp_last_tsc) * 1000 >= hz * EM_ARP_RETRY_MS) {
                        (void)upf_arp_resolve(g_n3_port, g_n3_ip_be,
                                              next_hop_be, nf);
                        p->arp_last_tsc = now;
                        p->arp_requests++;
                    }
                    continue;
                }
                g_em_failed++;
                printf("UPF-U WARN end-marker dropped: no ARP reply within %d ms: session=%d teid=%u peer=%s arp_requests=%u failed=%" PRIu64 "\n",
                       EM_ARP_MAX_WAIT_MS, p->sess_index, p->path.teid,
                       ip_str(peer_be, ipbuf), p->arp_requests, g_em_failed);
                fflush(stdout);
                p->in_use = false;
                g_em_pending_count--;
                continue;
            }
        }

        rc = em_send(p, nf);
        if (rc >= 0) {
            g_em_sent++;
            if (timeout && in_shaper) {
                g_em_sent_timeout++;
            }
            printf("UPF-U INFO end-marker sent: session=%d seid=%" PRIu64
                   " far_id=%u teid=%u(0x%08x) peer=%s via=%s wait_us=%" PRIu64
                   "%s queued_shaper=%u queued_buff=%u arp_requests=%u total=%" PRIu64 "\n",
                   p->sess_index, p->upf_seid, p->path.far_id, p->path.teid,
                   p->path.teid, ip_str(p->path.outer_ip.s_addr, ipbuf),
                   rc == 1 ? "n3iwf-up" : "n3-port",
                   waited * 1000000 / hz,
                   (timeout && in_shaper) ? " TIMEOUT(sent anyway)" : "",
                   in_shaper, in_buff, p->arp_requests, g_em_sent);
        } else {
            g_em_failed++;
            printf("UPF-U WARN end-marker NOT sent (%s): session=%d teid=%u peer=%s failed=%" PRIu64 "\n",
                   rc == -2 ? "no L2 neighbour" : "mbuf/build error",
                   p->sess_index, p->path.teid,
                   ip_str(p->path.outer_ip.s_addr, ipbuf), g_em_failed);
        }
        fflush(stdout);
        p->in_use = false;
        g_em_pending_count--;
    }
}

void
upf_u_dl_path_sync(UpfDlPathSync *sync, struct onvm_nf *nf) {
    UpfDlPathRemoved removed[MAX_DL_PATHS];
    UpfSession *session;
    uint8_t n_removed;
    char ipbuf[INET_ADDRSTRLEN];

    if (!sync) {
        return;
    }
    session = UpfSessionFindBySeid(sync->upf_seid);
    if (!session || session->index != sync->sess_index) {
        UTLT_Warning("DL path sync for unknown session seid=%" PRIu64 " idx=%d",
                     sync->upf_seid, sync->sess_index);
        rte_free(sync);
        return;
    }

    UpfDlPathSet before = session->dl_paths;
    n_removed = UpfDlPathApplySync(&session->dl_paths, sync, removed,
                                   MAX_DL_PATHS);

    /* MN handover buffering: a FAR went to BUFF with SNDEM. Its path stays
     * in the set (its flows are buffered, not moved); the End Marker tells
     * the source gNB that no more DL follows on it. */
    for (uint8_t k = 0; k < sync->buff_em_count; k++) {
        int found = 0;
        for (uint8_t i = 0; i < session->dl_paths.count; i++) {
            const UpfDlPathEntry *e = &session->dl_paths.entries[i];
            if (e->far_id != sync->buff_em_far_ids[k]) {
                continue;
            }
            found = 1;
            printf("UPF-U INFO buffering: session=%d far_id=%u slot=%u peer=%s teid=%u: end marker to the source\n",
                   session->index, e->far_id, e->slot,
                   ip_str(e->outer_ip.s_addr, ipbuf), e->teid);
            fflush(stdout);
            em_schedule(session, e, nf);
            break;
        }
        if (!found) {
            printf("UPF-U WARN buffering: session=%d far_id=%u has no DL path, no end marker\n",
                   session->index, sync->buff_em_far_ids[k]);
            fflush(stdout);
        }
    }
    /* A FAR left BUFF in this message: drain after the new path set is in
     * place (drained packets are encapsulated for it). */
    if (sync->drain) {
        uint32_t peer = 0;
        uint32_t buff_far = g_sess_buf && session->index >= 0 &&
                            session->index < SESS_BUF_MAX_USERS
                                ? g_sess_buf[session->index].buff_far_id : 0;
        for (uint8_t i = 0; i < session->dl_paths.count; i++) {
            if (session->dl_paths.entries[i].far_id == buff_far) {
                peer = session->dl_paths.entries[i].outer_ip.s_addr;
            }
        }
        upf_u_buff_request_drain(session->index, peer);
    }

    if (n_removed == 0 && before.count == session->dl_paths.count &&
        memcmp(before.entries, session->dl_paths.entries,
               sizeof(before.entries)) == 0) {
        rte_free(sync);   /* nothing changed: stay quiet */
        return;
    }

    {
        struct timespec rt;
        struct tm tm;
        char ts[32];
        clock_gettime(CLOCK_REALTIME, &rt);
        gmtime_r(&rt.tv_sec, &tm);
        strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
        printf("UPF-U INFO dl-path sync applied at %s.%06ldZ: session=%d\n",
               ts, rt.tv_nsec / 1000, session->index);
    }
    for (uint8_t i = 0; i < session->dl_paths.count; i++) {
        const UpfDlPathEntry *e = &session->dl_paths.entries[i];
        printf("UPF-U INFO dl-path: session=%d slot=%u far_id=%u peer=%s teid=%u (count=%u)\n",
               session->index, e->slot, e->far_id,
               ip_str(e->outer_ip.s_addr, ipbuf), e->teid,
               session->dl_paths.count);
    }
    for (uint8_t i = 0; i < n_removed; i++) {
        const UpfDlPathEntry *e = &removed[i].path;
        printf("UPF-U INFO dl-path removed: session=%d slot=%u far_id=%u peer=%s teid=%u end_marker=%s\n",
               session->index, e->slot, e->far_id,
               ip_str(e->outer_ip.s_addr, ipbuf), e->teid,
               removed[i].send_end_marker ? "yes" : "no(no SNDEM)");
    }
    fflush(stdout);

    for (uint8_t i = 0; i < n_removed; i++) {
        if (removed[i].send_end_marker) {
            em_schedule(session, &removed[i].path, nf);
        }
    }
    rte_free(sync);
}
