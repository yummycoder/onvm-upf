/*
# Copyright 2026 University of California, Riverside and National Yang Ming Chiao Tung University
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
*/

#include <errno.h>
#include <arpa/inet.h>
#include <inttypes.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <stdbool.h>

#include <rte_common.h>
#include <rte_gtp.h>
#include <rte_ip.h>
#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_meter.h>
#include <rte_malloc.h>
#include <rte_ring.h>
#include <rte_tcp.h>

#include "gtp.h"
#include "upf_context.h"
#include "utlt_debug.h"
#include "onvm_flow_table.h"
#include "onvm_nflib.h"
#include "onvm_pkt_helper.h"
#include "list.h"

#include "upf_events.h"
#include "upf_cls_ctrl.h"
#include "upf_sess_buf.h"

#include "../classifiers/upf_cls_adapter.h"
#include "../classifiers/classifier_wrapper.h"

#include "upf_u_helper.h"
#include "upf_u_config.h"
#include "upf_u_arp.h"
#include "upf_u_icmp.h"
#include "upf_u_nat.h"
#include "upf_u_n3iwf.h"
#include "chronos_gate.h"
#include "upf_u_shaper.h"
#include "upf_u_trtcm.h"
#include "upf_u_endmarker.h"

#define NF_TAG "upf_u"

/* Used for buffering */
#define DRAIN_CHUNK             128   /* max pkts re-run per TX batch */

uint64_t seid = 0;
uint16_t pdrId = 0;

/* Silent DL drop reasons (diagnostics, printed by upf_u_dl_diag_poll). */
enum {
    DL_DROP_FAR_DROP = 0,
    DL_DROP_NO_SESS_RING,
    DL_DROP_NO_OHC,
    DL_DROP_N3IWF_ETH,
    DL_DROP_ARP_MISS,
    DL_DROP_BUFF_FULL,
    DL_DROP_NO_UE,
    DL_DROP_CHRONOS_GATE,
    DL_DROP_MAX
};
static const char *const g_dl_drop_name[DL_DROP_MAX] = {
    "far_drop", "no_sess_ring", "no_outer_hdr", "n3iwf_eth", "arp_miss",
    "buff_full", "no_ue", "chronos_gate"
};
static uint64_t g_dl_drop[DL_DROP_MAX];
static uint64_t g_dl_drop_printed[DL_DROP_MAX];
static uint64_t g_dl_drop_first_tsc;       /* first drop since last print */
static struct timespec g_dl_drop_first_rt;
static uint64_t g_tx_drop_printed;

static inline void
dl_drop_count(int reason) {
    if (g_dl_drop_first_tsc == 0) {
        g_dl_drop_first_tsc = rte_get_tsc_cycles();
        clock_gettime(CLOCK_REALTIME, &g_dl_drop_first_rt);
    }
    g_dl_drop[reason]++;
}

/* --- NR-DC downlink per-flow ECMP config (parsed in upf_u_config.c) --- */
int      DcEnabled = 0;         /* 1 = DC path selection active */
uint32_t DcGnbIp   = 0;         /* secondary gNB N3 IP (network byte order) */


typedef struct {
    void    *ptr;          // current active snapshot (cls_handle_t*)
    uint32_t ver;          // last applied version
    uint32_t pending_ver;  // version announced by UPF-C via REQ
    uint8_t  flip_pending; // 1 when a flip is requested; cleared after flip
} upf_cls_local_t;

static upf_cls_local_t g_cls_local = {0};

// Flip to the latest published snapshot (called at burst boundary)
static inline void
UpfClsMaybeFlipAndAck(void) {
    if (likely(!g_cls_local.flip_pending))
        return;

    // Seqlock read: accept only a stable, even version that doesn't change
    void *new_ptr = NULL;
    uint32_t v1, v2;

    for (;;) {
        v1 = __atomic_load_n(&g_upf_cls_ctrl->version, __ATOMIC_ACQUIRE);
        if (unlikely(v1 & 1u)) {          // writer in progress
            rte_pause();                   // be polite to the core
            continue;
        }

        // Load pointer after seeing an even version
        new_ptr  = __atomic_load_n((void * const *)&g_upf_cls_ctrl->active, __ATOMIC_ACQUIRE);

        // Re-check version; must be the same even number
        v2 = __atomic_load_n(&g_upf_cls_ctrl->version, __ATOMIC_ACQUIRE);
        if (likely(v1 == v2 && !(v2 & 1u)))
            break;

        // Changed under us; retry
        rte_pause();
    }

    if (unlikely(!new_ptr)) {
        UTLT_Warning("CLS flip requested but ctrl.active==NULL (ctrl.ver=%u)", v2);
        return;
    }

    // Commit locally & ACK the exact stable version observed
    {
        struct timespec rt;
        struct tm tm;
        char ts[32];
        clock_gettime(CLOCK_REALTIME, &rt);
        gmtime_r(&rt.tv_sec, &tm);
        strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
        printf("UPF-U INFO cls flip: ver=%u at %s.%06ldZ\n", v2, ts, rt.tv_nsec / 1000);
        fflush(stdout);
    }
    g_cls_local.ptr  = new_ptr;
    g_cls_local.ver  = v2;
    g_cls_local.flip_pending = 0;

    (void)UpfSendEvt1(UPF_C_SERVICE_ID, EVT_CLS_GC_ACK, (uintptr_t)v2);
}

/* static inline const UPDK_PDR *
UpfLookupPdr(const ps_packet_t *key) {
    const cls_handle_t *snap = (const cls_handle_t *)g_cls_local.ptr;
    if (unlikely(!snap)) return NULL;

    uint32_t  precedence = 0;
    uintptr_t cookie     = 0;
    int hit = cls_classify_packet((cls_handle_t *)snap, key, &precedence, &cookie);
    if (!hit) return NULL;

    return (const UPDK_PDR *)cookie;
} */

static inline uint16_t
UpfClassifyGetPdrId(const ps_packet_t *key) {
    const cls_handle_t *snap = (const cls_handle_t *)g_cls_local.ptr;
    if (unlikely(!snap)) {
        UTLT_Warning("CLS classify: no snapshot yet (ver=%u) — dropping", g_cls_local.ver);
        return 0;
    }

    // logging block
    void *engine = *(void**)snap;
    UTLT_Debug("CLS classify: snap=%p engine=%p ver=%u", (void*)snap, engine, g_cls_local.ver);

    uint32_t  precedence = 0;
    uintptr_t pdrId     = 0;
    int hit = cls_classify_packet((cls_handle_t *)snap, key, &precedence, &pdrId);
    if (hit != 1) {
        return 0;
    }

    return (uint16_t)pdrId;
}

static inline const UPDK_PDR *
UpfClassifyGetPdrPtr(const ps_packet_t *key) {
    const cls_handle_t *snap = (const cls_handle_t *)g_cls_local.ptr;
    if (unlikely(!snap)) {
        UTLT_Warning("CLS classify: no snapshot yet (ver=%u) — dropping", g_cls_local.ver);
        return NULL;
    }
    uint32_t  precedence = 0;
    uintptr_t descriptor     = 0;
    int hit = cls_classify_packet((cls_handle_t *)snap, key, &precedence, &descriptor);
    if (hit != 1 || descriptor == 0) return NULL;
    return (const UPDK_PDR *)descriptor;
}

static inline uint64_t
saturating_add_u64(uint64_t lhs, uint64_t rhs) {
    return UINT64_MAX - lhs < rhs ? UINT64_MAX : lhs + rhs;
}

UPDK_PDR *
GetPdrByUeIpAddress(struct rte_mbuf *pkt, uint32_t ue_ip)
{
    /* ── 1) Build classifier key ─────────────────────────────── */
    ps_packet_t key = {0};
    uint8_t *pkt_data = rte_pktmbuf_mtod(pkt, uint8_t *);

    /* Outer (N6 / Core) IPv4 + UDP */
    struct rte_ipv4_hdr *outer4 = onvm_pkt_ipv4_hdr(pkt);
    if (!outer4) return NULL;
    struct rte_udp_hdr  *outerU = onvm_pkt_udp_hdr(pkt);

    key.src_ip = rte_be_to_cpu_32(outer4->src_addr);
    key.dst_ip = rte_be_to_cpu_32(outer4->dst_addr);
    key.tos_tc = outer4->type_of_service;

    key.teid    = 0;        /* Downlink: no GTP */
    key.ue_ip   = ue_ip;

    uint16_t sp = 0, dp = 0;

    key.proto = outer4->next_proto_id;

    if (key.proto == IPPROTO_UDP) {
        const struct rte_udp_hdr *uh = onvm_pkt_udp_hdr(pkt);
        if (uh) {
            sp = rte_be_to_cpu_16(uh->src_port);
            dp = rte_be_to_cpu_16(uh->dst_port);
        }
    }

    key.src_port= sp;
    key.dst_port= dp;
    key.proto   = outer4->next_proto_id;

    /* SPI (ESP) */
    key.spi = 0;


    // Flow-label (only applicable to IPv6 traffic)
    key.flow_label = 0;
    key.ni_hash = 0;    // packet is not GTP‑encapsulated
    key.qfi = 0;        // no QFI in plain-IP downlink path

    //key.source_if = PortToSourceInterface(pkt->port);

    key.source_if = SRC_IF_CORE;
    key.is_uplink = false;

    /* ── 2) PartitionSort classifier ────────────────────────── */
    const UPDK_PDR *pdr = UpfClassifyGetPdrPtr(&key);
    if (!pdr) {
        UTLT_Error("Couldn't classify the packet to a PDR");
        return NULL;
    }

    ConfigureQerFlows(pdr, false);
    return pdr;
}

UPDK_PDR *
GetPdrByTeid(struct rte_mbuf *pkt, const gtp_parse_result_t *gtp_info) {
    // Locate inner IP header using pre-computed offset
    size_t inner_offset = sizeof(struct rte_ether_hdr) + gtp_info->outer_hdr_len;

    uint16_t data_len = rte_pktmbuf_data_len(pkt);
    if (data_len < inner_offset + sizeof(struct rte_ipv4_hdr)) return NULL;

    struct rte_ipv4_hdr *inner4 = rte_pktmbuf_mtod_offset(pkt, struct rte_ipv4_hdr *, inner_offset);

    // Verify it looks like IPv4
    if ((inner4->version_ihl >> 4) != 4) return NULL;

    uint8_t inner_ihl = (inner4->version_ihl & 0x0F) * 4;
    struct rte_udp_hdr *innerU = rte_pktmbuf_mtod_offset(pkt, struct rte_udp_hdr *,
        inner_offset + inner_ihl);

    // Build classifier key using pre-parsed values
    ps_packet_t key = {0};
    key.teid      = gtp_info->teid;
    key.qfi       = gtp_info->qfi;
    key.ue_ip     = rte_be_to_cpu_32(inner4->src_addr);
    key.src_ip    = key.ue_ip;
    key.dst_ip    = rte_be_to_cpu_32(inner4->dst_addr);
    key.src_port  = rte_be_to_cpu_16(innerU->src_port);
    key.dst_port  = rte_be_to_cpu_16(innerU->dst_port);
    key.proto     = inner4->next_proto_id;
    key.tos_tc    = inner4->type_of_service;
    key.source_if = SRC_IF_ACCESS;
    key.is_uplink = true;

    /* ── PartitionSort classifier ──────────────────────────── */
    const UPDK_PDR *pdr = UpfClassifyGetPdrPtr(&key);
    if (!pdr) {
        UTLT_Error("Couldn't classify the packet to a PDR");
        return NULL;
    }

    ConfigureQerFlows(pdr, true);

    return pdr;
}

static inline void
AccumulateQerDlRates(const UPDK_QER *q, uint64_t *ambr64,
                     uint64_t *gbr64, uint64_t *mbr64,
                     bool *has_gbr_qer)
{
    if (!q || !q->flags.maximumBitrate)
        return;

    if (q->flags.guaranteedBitrate) {
        *has_gbr_qer = true;
        *gbr64 = saturating_add_u64(*gbr64, q->guaranteedBitrate.dl);
        *mbr64 = saturating_add_u64(*mbr64, q->maximumBitrate.dl);
        return;
    }

    if (q->maximumBitrate.dl > *ambr64)
        *ambr64 = q->maximumBitrate.dl;
}

static inline bool
GetQerRatesFromSession(UpfSession *session, uint64_t *ambr64,
                       uint64_t *gbr64, uint64_t *mbr64,
                       bool *has_gbr_qer)
{
    list_iterator_t *it;
    list_node_t *node;
    bool found = false;

    if (!session || !session->qer_list)
        return false;

    it = list_iterator_new(session->qer_list, LIST_HEAD);
    if (!it)
        return false;

    while ((node = list_iterator_next(it)) != NULL) {
        const UPDK_QER *q = (const UPDK_QER *)node->val;
        if (!q || !q->flags.maximumBitrate)
            continue;

        found = true;
        AccumulateQerDlRates(q, ambr64, gbr64, mbr64, has_gbr_qer);
    }

    list_iterator_destroy(it);
    return found;
}

static inline bool
GetQerRatesFromPdr(const UPDK_PDR *pdr, uint64_t *ambr64,
                   uint64_t *gbr64, uint64_t *mbr64,
                   bool *has_gbr_qer)
{
    bool found = false;

    if (!pdr || pdr->qer_count == 0)
        return false;

    int n = (int)pdr->qer_count;
    if (n > 2) n = 2; /* safety; struct currently supports 2 */

    for (int i = 0; i < n; i++) {
        const UPDK_QER *q = pdr->qers[i];
        if (!q || !q->flags.maximumBitrate)
            continue;

        found = true;
        AccumulateQerDlRates(q, ambr64, gbr64, mbr64, has_gbr_qer);
    }

    return found;
}

/* Populate UE table from the owning session when possible. The session-level
 * non-GBR QER carries AMBR; GBR-bearing QERs carry QoS flow GBR/MBR. */
static inline int
GetQerByUEIpAddressFromPdr(uint32_t ue_ip, UpfSession *session,
                           const UPDK_PDR *pdr, const char *ip_str)
{
    if ((!session || !session->qer_list) && (!pdr || pdr->qer_count == 0)) {
        UTLT_Trace("UE %s: No PDR or PDR has no QERs, skip UE table entry",
                   ip_str ? ip_str : "<unknown>");
        return -1;
    }

    uint64_t ambr64 = 0;
    uint64_t gbr64  = 0;
    uint64_t mbr64  = 0;
    bool has_gbr_qer = false;

    if (!GetQerRatesFromSession(session, &ambr64, &gbr64, &mbr64,
                                &has_gbr_qer)) {
        GetQerRatesFromPdr(pdr, &ambr64, &gbr64, &mbr64, &has_gbr_qer);
    }
    if (ambr64 == 0 && mbr64 > 0)
        ambr64 = mbr64;

    if (ambr64 == 0) {
        UTLT_Trace("UE %s: no DL MBR across PDR QERs, skip UE table entry",
                   ip_str ? ip_str : "<unknown>");
        return -1;
    }

    /* Clamp PFCP 64-bit rates into 32-bit UE table fields */
    uint32_t ambr = (ambr64 > UINT32_MAX) ? UINT32_MAX : (uint32_t)ambr64;
    uint32_t gbr  = (gbr64  > UINT32_MAX) ? UINT32_MAX : (uint32_t)gbr64;
    uint32_t mbr  = (mbr64  > UINT32_MAX) ? UINT32_MAX : (uint32_t)mbr64;

    if (!has_gbr_qer)
        mbr = 0;
    if (mbr && gbr > mbr) gbr = mbr;

    UTLT_Warning("Add UE IP: %s, AMBR: %u GBR: %u, MBR: %u",
                 ip_str ? ip_str : "<unknown>", ambr, gbr, mbr);

    return addEntrybyUeIp(ue_ip, ambr, gbr, mbr);
}


void
Encap(struct rte_mbuf *pkt, UPDK_FAR *far, UPDK_QER *qer) {
    UPDK_OuterHeaderCreation *outerHeaderCreation = &(far->forwardingParameters.outerHeaderCreation);
    uint16_t outerHeaderLen = 0;
    uint16_t payloadLen = pkt->data_len;
    if (qer) {
        outerHeaderLen = sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr) + sizeof(gtpv1_t) +
                 sizeof(gtpv1_hdr_opt_t) + sizeof(pdu_sess_container_hdr_t);
        payloadLen += sizeof(gtpv1_hdr_opt_t) + sizeof(pdu_sess_container_hdr_t);

    } else {
        outerHeaderLen = sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr) + sizeof(gtpv1_t);
    }

    gtpv1_t *gtp_hdr = (gtpv1_t *)rte_pktmbuf_prepend(pkt, outerHeaderLen);
    gtp_hdr = rte_pktmbuf_mtod_offset(pkt, gtpv1_t *, sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr));
    gtpv1_set_header(gtp_hdr, payloadLen, outerHeaderCreation->teid);

    if (qer) {
        gtp_hdr->flags |= GTP1_F_EXTHDR;  // enable extension header
        gtpv1_hdr_opt_t *gtp_opt_hdr = rte_pktmbuf_mtod_offset(
            pkt, gtpv1_hdr_opt_t *, sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr) + sizeof(gtpv1_t));
        gtp_opt_hdr->seq_number = 0;
        gtp_opt_hdr->NPDU = 0;
        gtp_opt_hdr->next_ehdr_type = GTPV1_NEXT_EXT_HDR_TYPE_85;

        pdu_sess_container_hdr_t *pdu_ss_ctr =
            rte_pktmbuf_mtod_offset(pkt, pdu_sess_container_hdr_t *,
                        sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr) + sizeof(gtpv1_t) +
                        sizeof(gtpv1_hdr_opt_t));
        uint16_t dl_pdu_session_information =
            upf_u_n3iwf_dl_pdu_session_information(
                QERGetQFI(qer), QERGetRQI(qer) != 0);
        pdu_ss_ctr->length = 0x01;
        pdu_ss_ctr->pdu_sess_ctr =
            rte_cpu_to_be_16(dl_pdu_session_information);
        pdu_ss_ctr->next_hdr = 0x00;
    }

    struct rte_udp_hdr *udp_hdr = rte_pktmbuf_mtod_offset(pkt, struct rte_udp_hdr *, sizeof(struct rte_ipv4_hdr));
    onvm_pkt_fill_udp(udp_hdr, UDP_PORT_FOR_GTP, UDP_PORT_FOR_GTP,
              payloadLen + sizeof(gtpv1_t));  // pktdatalen-outerheaderlen=rawpacket_len, but here,
                              // udppayloadlen should be raw + gtp header

    struct rte_ipv4_hdr *ipv4_hdr = rte_pktmbuf_mtod_offset(pkt, struct rte_ipv4_hdr *, 0);
    memset(ipv4_hdr, 0, sizeof(*ipv4_hdr));
    onvm_pkt_fill_ipv4(ipv4_hdr, rte_cpu_to_be_32(g_n3_ip_be), rte_cpu_to_be_32(outerHeaderCreation->ipv4.s_addr),
               IPPROTO_UDP);
    ipv4_hdr->total_length = rte_cpu_to_be_16(payloadLen + sizeof(gtpv1_t) + sizeof(struct rte_udp_hdr) +
                          sizeof(struct rte_ipv4_hdr));  // raw+gtp8+udp8+ip20
    ipv4_hdr->hdr_checksum = rte_ipv4_cksum(ipv4_hdr);
}

static int
HandlePacketWithFar(struct rte_mbuf *pkt, UPDK_FAR *far, UPDK_QER *qer, 
                    uint16_t out_port, struct onvm_pkt_meta *meta) {
    int buff = 0;
#define FAR_ACTION_MASK 0x07
    if (far->flags.applyAction) {
        switch (far->applyAction & FAR_ACTION_MASK) {
            case UPDK_FAR_APPLY_ACTION_DROP:
                meta->action = ONVM_NF_ACTION_DROP;
                break;
            case UPDK_FAR_APPLY_ACTION_FORW:
                if (far->flags.forwardingParameters) {
                    if (far->forwardingParameters.flags.outerHeaderCreation) {
                        UPDK_OuterHeaderCreation *outerHeaderCreation =
                            &(far->forwardingParameters.outerHeaderCreation);
                        switch (outerHeaderCreation->description) {
                            case UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV4: {
                                Encap(pkt, far, qer);
                            } break;
                            case UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV6:
                            case UPDK_OUTER_HEADER_CREATION_DESCRIPTION_UDP_IPV4:
                            case UPDK_OUTER_HEADER_CREATION_DESCRIPTION_UDP_IPV6:
                            default:
                                UTLT_Error("Unknown outer header creation info");
                        }
                    }
                }
                // meta->destination = pkt->port ^ 1;
                meta->destination = out_port;
                meta->action = ONVM_NF_ACTION_OUT;
                break;
            case UPDK_FAR_APPLY_ACTION_BUFF:
                /* UL should never hit BUFF; DL uses per-session rings.
                 * If we get here unexpectedly, just drop the packet. */
                meta->action = ONVM_NF_ACTION_DROP;
                break;
            default:
                UTLT_Error("Unspec apply action[%u] in FAR[%u]", far->applyAction, far->farId);
        }
        // TODO(vivek): Complete these actions:
        if (far->applyAction & UPDK_FAR_APPLY_ACTION_NOCP) {
            // Send message to UPF-C
            Event *msg = (Event *)rte_calloc(NULL, 1, sizeof(Event), 0);
            msg->type = UPF_EVENT_SESSION_REPORT;
            msg->arg0 = seid;
            msg->arg1 = pdrId;
            /*
            struct ReportMsg *msg= (struct ReportMsg *) rte_calloc(NULL, 1, sizeof(struct ReportMsg), 0);
            msg->seid = seid;
            msg->pdrId = pdrId;
            */
            UTLT_Debug("Send to upf-c, namely service id is 2\n");
            onvm_nflib_send_msg_to_nf(2, msg);
        }
        if (far->applyAction & UPDK_FAR_APPLY_ACTION_DUPL) {
            UTLT_Error("Duplicate Apply action: %u not supported, dropping the packet", far->applyAction);
        }
    }
    return buff;
}

/* MN handover buffering (feat/mnho-upf-buffer): see buff_drain_poll. */
static int      g_buff_draining;          /* 1 while a drained packet is re-run */
static uint32_t g_buff_drain_pending;     /* sessions with drain_req set     */
static uint64_t g_buff_drain_Bps;         /* drain pacing, 0 = unlimited     */
static uint64_t g_buff_tokens;            /* bytes, token bucket             */
static uint64_t g_buff_last_tsc;
#define BUFF_DRAIN_BURST_BYTES  (256u * 1024u)
#define BUFF_ARP_MAX_WAIT_MS    200   /* then drain anyway */
#define BUFF_ARP_RETRY_MS        20
/* per session, upf_u only: the drain waits until the new path's gNB has an
 * L2 neighbour (a drain to an unresolved peer would drop the whole burst) */
static uint32_t g_buff_peer_be[SESS_BUF_MAX_USERS];
static uint64_t g_buff_arp_start[SESS_BUF_MAX_USERS];
static uint64_t g_buff_arp_last[SESS_BUF_MAX_USERS];

static void buff_wall_clock(char *ts, size_t cap) {
    struct timespec rt;
    struct tm tm;
    char hms[16];
    clock_gettime(CLOCK_REALTIME, &rt);
    gmtime_r(&rt.tv_sec, &tm);
    strftime(hms, sizeof(hms), "%H:%M:%S", &tm);
    snprintf(ts, cap, "%s.%06ldZ", hms, rt.tv_nsec / 1000);
}

/* --- NR-DC: 4-tuple hash for per-flow DL ECMP --- */
static inline uint32_t
dc_hash_four_tuple(const struct rte_ipv4_hdr *iph, uint16_t pkt_len)
{
    if (pkt_len < sizeof(struct rte_ipv4_hdr))
        return 0;

    uint32_t src_ip = rte_be_to_cpu_32(iph->src_addr);
    uint32_t dst_ip = rte_be_to_cpu_32(iph->dst_addr);
    uint16_t src_port = 0, dst_port = 0;

    uint8_t ihl = (iph->version_ihl & 0x0F) * 4;
    uint8_t proto = iph->next_proto_id;

    if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP) && pkt_len >= ihl + 4) {
        const uint8_t *l4 = (const uint8_t *)iph + ihl;
        src_port = rte_be_to_cpu_16(*(const uint16_t *)l4);
        dst_port = rte_be_to_cpu_16(*(const uint16_t *)(l4 + 2));
    }

    return src_ip ^ dst_ip ^ ((uint32_t)src_port << 16) ^ (uint32_t)dst_port;
}

static int
packet_handler(struct rte_mbuf *pkt, struct onvm_pkt_meta *meta, struct onvm_nf_local_ctx *nf_local_ctx) {
    if (pkt == NULL || meta == NULL) {
        return 0;
    }

    /* Get Ethernet header */
    struct rte_ether_hdr *eth = onvm_pkt_ether_hdr(pkt);
    if (!eth) {
        meta->action = ONVM_NF_ACTION_DROP;
        return 0;
    }

    /* Handle ARP packets */
    if (rte_be_to_cpu_16(eth->ether_type) == RTE_ETHER_TYPE_ARP) {
        handle_arp_packet(pkt, meta, nf_local_ctx);
        return 0;
    }

    /* Handle local ICMP echo request to UPF-U itself */
    if (handle_local_icmp_echo(pkt, meta, nf_local_ctx)) {
        return 0;
    }

    uint32_t cal_pktlen = 0;
    bool cal_pktlen_valid = false;
    UTLT_Trace("Get packet\n");
    UTLT_Info("Handle PKT from port: %d [len: %d]", pkt->port, pkt->pkt_len);

    bool is_dl = false;
    meta->action = ONVM_NF_ACTION_DROP;

    /* Get IPv4 header */
    struct rte_ipv4_hdr *iph = onvm_pkt_ipv4_hdr(pkt);
    if (iph == NULL) {
        UTLT_Info("Not IP packet, ignore it\n");
        return 0;
    }
    cal_pktlen_valid =
        upf_u_shaper_dl_packet_len(pkt, iph, &cal_pktlen);

    // Flip to a newly published snapshot if a REQ was received
    UpfClsMaybeFlipAndAck();

    UPDK_PDR *pdr = NULL;
    gtp_parse_result_t gtp_info = {0};
    int ue_idx = -1;
    UpfSession *owner_session = NULL;
    uint32_t ue_key = 0;
    struct upf_u_shaper_flow_key dl_flow_key = {0};

    /* char *src_address = convertToIpAddressString(iph->src_addr);
    UTLT_Info("Src IP is %s\n", src_address);
    char *dst_address = convertToIpAddressString(iph->dst_addr);
    UTLT_Info("Dst IP is %s\n", dst_address); */

    if (iph->dst_addr == g_n3_ip_be) {  //
        UTLT_Info("It is uplink\n");

        struct rte_udp_hdr *udp_header = onvm_pkt_udp_hdr(pkt);
        if (udp_header == NULL) {
            return 0;
        }

        if (parse_gtpu_once(pkt, &gtp_info) < 0 || !gtp_info.valid) {
            return 0;
        }
        pdr = GetPdrByTeid(pkt, &gtp_info);

    } else {
        UTLT_Trace("DL ingress: port=%u dst=%s proto=%u",
                   pkt->port,
                   convertToIpAddressString(iph->dst_addr),
                   iph->next_proto_id);

        if (pkt->port == g_n6_port && g_nat_enabled) {
            int dnat_rc = nat_apply_dnat(iph);
            UTLT_Trace("DL NAT: rc=%d post-dnat dst=%s proto=%u",
                       dnat_rc,
                       convertToIpAddressString(iph->dst_addr),
                       iph->next_proto_id);
            if (dnat_rc < 0 && iph->dst_addr == g_nat_public_ip_be) {
                UTLT_Warning("NAT DNAT miss for public packet %s:%u",
                             convertToIpAddressString(iph->dst_addr),
                             nat_dst_port(iph));
                meta->action = ONVM_NF_ACTION_DROP;
                return 0;
            }
        }

        pdr = GetPdrByUeIpAddress(pkt, rte_cpu_to_be_32(iph->dst_addr));
        is_dl = true;
    }

    if (!pdr) {
        UTLT_Error("no PDR found for %s, skip\n", convertToIpAddressString(iph->dst_addr));
        meta->action = ONVM_NF_ACTION_DROP;
        return 0;
    }
    UTLT_Info("Got PDR ID is %u\n", pdr->pdrId);

    if (is_dl) {
        ue_key = rte_cpu_to_be_32(iph->dst_addr);
        if (!cal_pktlen_valid) {
            UTLT_Warning("Invalid DL IPv4/L4 length for UE %s, drop",
                         convertToIpAddressString(iph->dst_addr));
            meta->action = ONVM_NF_ACTION_DROP;
            return 0;
        }
        owner_session = UpfSessionFindByUeIP(ue_key);
        ue_idx = findIndexByUeIpAddress(ue_key);
        if (ue_idx < 0) {
            ue_idx = GetQerByUEIpAddressFromPdr(ue_key, owner_session, pdr,
                                                convertToIpAddressString(iph->dst_addr));
        }
        if (!upf_u_shaper_build_dl_flow_key(pkt, pdr, ue_key, pdr->has_fd,
                                            &dl_flow_key)) {
            UTLT_Error("Failed to build DL shaper flow key");
            meta->action = ONVM_NF_ACTION_DROP;
            return 0;
        }
    }

    rte_pktmbuf_adj(pkt, sizeof(struct rte_ether_hdr));

    UPDK_FAR *far;
    far = pdr->far;
    if (!far) {
        UTLT_Error("There is no FAR related to PDR[%u]\n", pdr->pdrId);
        meta->action = ONVM_NF_ACTION_DROP;
        return 0;
    }

    if (pdr->flags.outerHeaderRemoval) {
        switch (pdr->outerHeaderRemoval) {
            case OUTER_HEADER_REMOVAL_GTP_IP4: {
                rte_pktmbuf_adj(pkt, gtp_info.outer_hdr_len);
            } break;
            case OUTER_HEADER_REMOVAL_GTP_IP6:
            case OUTER_HEADER_REMOVAL_UDP_IP4:
            case OUTER_HEADER_REMOVAL_UDP_IP6:
            case OUTER_HEADER_REMOVAL_IP4:
            case OUTER_HEADER_REMOVAL_IP6:
            case OUTER_HEADER_REMOVAL_GTP:
            case OUTER_HEADER_REMOVAL_S_TAG:
            case OUTER_HEADER_REMOVAL_S_C_TAG:
            default:
                printf("unknown or not implement\n");
        }
    }

    if (is_dl) {
        /* ── NR-DC: per-flow DL path selection via the session DL-path
         * cache. Swapping `far` here is the entire DC delta: the encap
         * below reads the selected FAR's outerHeaderCreation, and
         * attach_l2_or_arp resolves the matching next-hop MAC by ARP. ── */
        UpfFAR dl_far_copy;
        uint32_t path_far_id = far->farId;   /* FAR id of the DL path taken */
        if (DcEnabled) {
            UpfSession *dc_session =
                UpfSessionFindByUeIP(rte_cpu_to_be_32(iph->dst_addr));
            if (dc_session) {
                struct rte_ipv4_hdr *inner_iph =
                    rte_pktmbuf_mtod(pkt, struct rte_ipv4_hdr *);
                uint32_t path_hash =
                    dc_hash_four_tuple(inner_iph, pkt->data_len);
                far = UpfSessionSelectDlFarByHashEx(dc_session, far,
                                                    path_hash, &dl_far_copy,
                                                    &path_far_id);
                if (far->flags.forwardingParameters &&
                    far->forwardingParameters.flags.outerHeaderCreation) {
                    UTLT_Trace("DC final path: %s teid=%u",
                               (DcGnbIp != 0 &&
                                far->forwardingParameters.outerHeaderCreation.ipv4.s_addr == DcGnbIp)
                                   ? "secondary gNB" : "master gNB",
                               far->forwardingParameters.outerHeaderCreation.teid);
                }
            }
        }

        /* chronos-sn-default-v2: inner-IP admission gate on the SN (N3IWF) path, after the path selection
         * and before the buffer, GTP-U encapsulation and the ring to n3iwf-up (chronos_gate.c). Packets
         * re-run by the handover-buffer drain were decided before they were buffered: not gated twice. */
        /* D063: a drained packet keeps the tag of its first (gated) pass; every other packet starts untagged */
        chronos_gate_last_ev = 0;
        if (chronos_gate_ev_dynoff >= 0 && !g_buff_draining) *RTE_MBUF_DYNFIELD(pkt, chronos_gate_ev_dynoff, uint64_t *) = 0;
        if (DcEnabled && !g_buff_draining && far->flags.forwardingParameters &&
            far->forwardingParameters.flags.outerHeaderCreation &&
            upf_u_n3iwf_peer_matches(g_n3iwf_enabled, g_n3iwf_n3_ip_be,
                                     far->forwardingParameters.outerHeaderCreation.ipv4.s_addr) &&
            !chronos_gate_dl(rte_pktmbuf_mtod(pkt, const uint8_t *), pkt->data_len)) {
            dl_drop_count(DL_DROP_CHRONOS_GATE);
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }
        if (chronos_gate_ev_dynoff >= 0 && chronos_gate_last_ev) { *RTE_MBUF_DYNFIELD(pkt, chronos_gate_ev_dynoff, uint64_t *) = chronos_gate_last_ev; chronos_gate_last_ev = 0; }   /* D063 */

        /* ── DL: split BUFF vs FORW ─────────────────────────── */
        uint8_t far_action = far->applyAction & FAR_ACTION_MASK;
        struct onvm_nf *nf = nf_local_ctx->nf;
        int32_t sess_idx = pdr->session_index;

        /* DROP → just let the framework free the pkt */
        if (far_action == UPDK_FAR_APPLY_ACTION_DROP) {
            dl_drop_count(DL_DROP_FAR_DROP);
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }
         /* Validate session ring */
        if (sess_idx < 0 || sess_idx >= SESS_BUF_MAX_USERS) {
            dl_drop_count(DL_DROP_NO_SESS_RING);
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }
        UpfSessBuf *sb = &g_sess_buf[sess_idx];
        if (!sb->ring_created || !sb->ring) {
            dl_drop_count(DL_DROP_NO_SESS_RING);
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }

        /* MN handover buffering. While a DL path's FAR is BUFF, the flows
         * of that path are held as inner IP packets (no outer header yet);
         * flows on other DL paths (the SN leg) keep forwarding. After the
         * FAR leaves BUFF the ring keeps taking this path's packets until
         * it is empty, so each flow stays in order. The drain re-runs the
         * packets through this handler: they get the then-current path. */
        if (!g_buff_draining &&
            (far_action == UPDK_FAR_APPLY_ACTION_BUFF ||
             ((sb->is_buffering || sb->drain_req) && path_far_id == sb->buff_far_id))) {
            if (far_action == UPDK_FAR_APPLY_ACTION_BUFF && !sb->is_buffering) {
                char ts[40];
                sb->is_buffering = 1;
                sb->buff_far_id = path_far_id;
                sb->peak = 0;
                sb->enq_total = 0;
                sb->start_tsc = rte_get_tsc_cycles();
                buff_wall_clock(ts, sizeof(ts));
                printf("UPF-U INFO buffering started at %s: session=%d far_id=%u (pdr far_id=%u)\n",
                       ts, sess_idx, path_far_id, pdr->far ? pdr->far->farId : 0);
                fflush(stdout);
            }
            if (rte_mempool_avail_count(pkt->pool) < SESS_BUF_POOL_RESERVE) {
                dl_drop_count(DL_DROP_BUFF_FULL);
                meta->action = ONVM_NF_ACTION_DROP;
                goto dl_nocp;
            }
            /* The ring keeps a reference; the framework's DROP frees the
             * other one. */
            rte_mbuf_refcnt_update(pkt, 1);
            if (rte_ring_sp_enqueue(sb->ring, pkt) != 0) {
                rte_mbuf_refcnt_update(pkt, -1);
                dl_drop_count(DL_DROP_BUFF_FULL);
                meta->action = ONVM_NF_ACTION_DROP;
                goto dl_nocp;
            }
            sb->touched = 1;
            sb->enq_total++;
            {
                uint32_t depth = rte_ring_count(sb->ring);
                if (depth > sb->peak)
                    sb->peak = depth;
            }
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }
        if (far_action == UPDK_FAR_APPLY_ACTION_BUFF) {
            /* Only while draining: the FAR went back to BUFF. Hold it. */
            rte_mbuf_refcnt_update(pkt, 1);
            if (rte_ring_sp_enqueue(sb->ring, pkt) != 0) {
                rte_mbuf_refcnt_update(pkt, -1);
                dl_drop_count(DL_DROP_BUFF_FULL);
            }
            meta->action = ONVM_NF_ACTION_DROP;
            goto dl_nocp;
        }

        /* This initial N3IWF path accepts only GTP-U/UDP/IPv4 FARs. */
        if (!far->flags.forwardingParameters ||
            !far->forwardingParameters.flags.outerHeaderCreation ||
            far->forwardingParameters.outerHeaderCreation.description !=
                UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV4) {
            UTLT_Error("DL FAR has no supported GTP-U/UDP/IPv4 outer header");
            dl_drop_count(DL_DROP_NO_OHC);
            meta->action = ONVM_NF_ACTION_DROP;
            return 0;
        }
        Encap(pkt, far, pdr->qer);

        uint32_t far_peer_n3_ip_be =
            far->forwardingParameters.outerHeaderCreation.ipv4.s_addr;
        bool use_n3iwf = upf_u_n3iwf_peer_matches(
            g_n3iwf_enabled, g_n3iwf_n3_ip_be, far_peer_n3_ip_be);
        uint32_t gnb_n3_ip_be = g_nat_enabled
            ? g_an_peer_n3_ip_be
            : far_peer_n3_ip_be;
        UTLT_Trace("gNB N3 IP: %s\n", convertToIpAddressString(gnb_n3_ip_be));

        if (use_n3iwf) {
            /* Internal N3 keeps Ethernet framing for the receiving parser,
             * but must not perform physical neighbor resolution. */
            if (upf_u_n3iwf_prepend_internal_ethernet(pkt) < 0) {
                dl_drop_count(DL_DROP_N3IWF_ETH);
                meta->action = ONVM_NF_ACTION_DROP;
                return 0;
            }
        } else {
            if (attach_l2_or_arp(pkt, g_n3_port, g_n3_ip_be, gnb_n3_ip_be,
                                 nf_local_ctx->nf) < 0) {
                dl_drop_count(DL_DROP_ARP_MISS);
                meta->action = ONVM_NF_ACTION_DROP;
                return 0;
            }
        }
        upf_u_n3iwf_set_route(meta, use_n3iwf, g_n3iwf_service_id,
                              g_n3_port);

        /* QoS shaping — FORW only, after GTP-U/L2 TX prep is complete.
         * Over-token packets wait in bounded per-flow FIFOs; only red,
         * invalid, or queue-overflow packets drop. */
        if (far_action == UPDK_FAR_APPLY_ACTION_FORW) {
            if (ue_idx < 0) {
                UTLT_Error("No UE IP found in the table");
                dl_drop_count(DL_DROP_NO_UE);
                meta->action = ONVM_NF_ACTION_DROP;
                goto dl_nocp;
            }

            int color_result = 0;
            bool isQos = false;
            uint64_t curr_time = rte_get_tsc_cycles();

            if (pdr->has_fd) {
                isQos = true;
                int ft_idx = ftSearch(pdr->meter_key);
                struct rte_meter_trtcm_profile *trtcm_profile;
                if (unlikely(ft_idx < 0 || ft_idx >= (int)APP_FLOWS_MAX)) {
                    UTLT_Warning("DL QoS: no trTCM flow for meter_key=%u (ft_idx=%d) pdr=%u seid=%lu; dropping",
                                 pdr->meter_key, ft_idx, pdr->pdrId, seid);
                    meta->flags = RTE_COLOR_RED;
                    meta->action = ONVM_NF_ACTION_DROP;
                    goto dl_nocp;
                }
                trtcm_profile = trtcmProfileForFlow(ft_idx);
                if (unlikely(trtcm_profile == NULL)) {
                    UTLT_Warning("DL QoS: no trTCM profile for meter_key=%u ft_idx=%d pdr=%u seid=%lu; dropping",
                                 pdr->meter_key, ft_idx, pdr->pdrId, seid);
                    meta->flags = RTE_COLOR_RED;
                    meta->action = ONVM_NF_ACTION_DROP;
                    goto dl_nocp;
                }
                color_result = trtcmColorHandle(cal_pktlen, curr_time,
                                                ft_idx, trtcm_profile);
                if (unlikely(color_result < 0)) {
                    meta->flags = RTE_COLOR_RED;
                    meta->action = ONVM_NF_ACTION_DROP;
                    goto dl_nocp;
                }
                // set the meta action to out for now, and trtcmPolicer will update it to drop if color is red
                meta->action = ONVM_NF_ACTION_OUT;
                if (trtcmPolicer(meta, color_result) > 0)
                    UTLT_Error("trTCM Policer error");
            }

            if (isQos) {
                if (meta->flags == RTE_COLOR_RED) {
                    upf_u_shaper_drop_red(meta);
                    goto dl_nocp;
                }
                if (meta->flags == RTE_COLOR_GREEN ||
                    meta->flags == RTE_COLOR_YELLOW) {
                    enum upf_u_shaper_pkt_color color =
                        (meta->flags == RTE_COLOR_GREEN) ?
                        UPF_U_SHAPER_COLOR_GREEN :
                        UPF_U_SHAPER_COLOR_YELLOW;
                    enum upf_u_shaper_decision decision =
                        upf_u_shaper_shape_or_enqueue(
                            ue_idx, &dl_flow_key, true, color, pkt,
                            cal_pktlen, meta);
                    if (decision != UPF_U_SHAPER_PASS)
                        goto dl_nocp;
                }
            } else {
                enum upf_u_shaper_decision decision =
                    upf_u_shaper_shape_or_enqueue(
                        ue_idx, &dl_flow_key, false,
                        UPF_U_SHAPER_COLOR_NQOS, pkt, cal_pktlen, meta);
                if (decision != UPF_U_SHAPER_PASS)
                    goto dl_nocp;
            }
        }

        (void)nf;
        upf_u_n3iwf_set_route(meta, use_n3iwf, g_n3iwf_service_id,
                              g_n3_port);

        goto dl_nocp;

    dl_nocp:
        if (far->applyAction & UPDK_FAR_APPLY_ACTION_NOCP) {
            Event *msg = (Event *)rte_calloc(NULL, 1, sizeof(Event), 0);
            msg->type = UPF_EVENT_SESSION_REPORT;
            msg->arg0 = seid;
            msg->arg1 = pdrId;
            UTLT_Debug("Send to upf-c, namely service id is 2\n");
            onvm_nflib_send_msg_to_nf(2, msg);
        } 
        return 0;
    } else {
        /* ── UL: original HandlePacketWithFar path (unchanged) ── */
        int status = HandlePacketWithFar(pkt, far, pdr->qer, g_n6_port, meta);

        /* Get Inner IPv4 header */
        struct rte_ipv4_hdr *inner_iph = rte_pktmbuf_mtod(pkt, struct rte_ipv4_hdr *);
        if (inner_iph == NULL) {
            UTLT_Warning("Inner packet is NULL, drop it\n");
            meta->action = ONVM_NF_ACTION_DROP;
            return 0;
        }

        if ((inner_iph->version_ihl >> 4) != 4) {
            UTLT_Warning("Inner packet is not IPv4, drop it\n");
            meta->action = ONVM_NF_ACTION_DROP;
            return 0;
        }

        if (g_nat_enabled && meta->action == ONVM_NF_ACTION_OUT) {
            char src_buf[16];
            char dst_buf[16];
            UTLT_Trace("UL ingress: port=%u src=%s dst=%s proto=%u",
                       pkt->port,
                       ipv4_to_buf(inner_iph->src_addr, src_buf),
                       ipv4_to_buf(inner_iph->dst_addr, dst_buf),
                       inner_iph->next_proto_id);
            if (nat_apply_snat(inner_iph) < 0) {
                meta->action = ONVM_NF_ACTION_DROP;
                return 0;
            }
            UTLT_Trace("UL NAT: post-snat src=%s dst=%s proto=%u",
                       ipv4_to_buf(inner_iph->src_addr, src_buf),
                       ipv4_to_buf(inner_iph->dst_addr, dst_buf),
                       inner_iph->next_proto_id);
        }

        if (meta->action == ONVM_NF_ACTION_OUT) {
            /* Get the DN server IP address */
            uint32_t dn_server_ip_be = inner_iph->dst_addr;
            UTLT_Trace("DN server IP: %s\n", convertToIpAddressString(dn_server_ip_be));

            /* UL QoS policing (flow-level): applies when CP provided SDF (has_fd)
             * and per-flow QER contains MBR/GBR. For UDP tests, you must check
             * server-side throughput/loss or use TCP to observe the cap. */
            if (pdr && pdr->has_fd && pdr->qer && pdr->qer->flags.maximumBitrate) {
                uint32_t dst_ip_host = rte_be_to_cpu_32(dn_server_ip_be);
                if (!pdr->has_fd_to || (dst_ip_host & pdr->fd_to_mask) == pdr->fd_to_net) {
                    int ft_idx = ftSearch(pdr->meter_key);
                    if (unlikely(ft_idx < 0 || ft_idx >= (int)APP_FLOWS_MAX)) {
                        UTLT_Warning("UL QoS: no trTCM flow for meter_key=%u (ft_idx=%d) pdr=%u seid=%lu; dropping",
                                    pdr->meter_key, ft_idx, pdr->pdrId, seid);
                        meta->flags = RTE_COLOR_RED;
                        meta->action = ONVM_NF_ACTION_DROP;
                        return 0;
                    }

                    uint64_t curr_time = rte_get_tsc_cycles();
                    struct rte_meter_trtcm_profile *trtcm_profile =
                        trtcmProfileForFlow(ft_idx);
                    if (unlikely(trtcm_profile == NULL)) {
                        UTLT_Warning("UL QoS: no trTCM profile for meter_key=%u ft_idx=%d pdr=%u seid=%lu; dropping",
                                    pdr->meter_key, ft_idx, pdr->pdrId, seid);
                        meta->flags = RTE_COLOR_RED;
                        meta->action = ONVM_NF_ACTION_DROP;
                        return 0;
                    }
                    int color_result = trtcmColorHandle(pkt->pkt_len, curr_time,
                                                        ft_idx, trtcm_profile);
                    if (unlikely(color_result < 0)) {
                        meta->flags = RTE_COLOR_RED;
                        meta->action = ONVM_NF_ACTION_DROP;
                        return 0;
                    }
                    if (trtcmPolicer(meta, color_result) > 0)
                        UTLT_Error("UL trTCM Policer error");

                    if (meta->action == ONVM_NF_ACTION_DROP)
                        return 0;
                }
            }

            /* Attach L2 (or ARP) header for the N6-bound packet */
            dn_server_ip_be = g_nat_enabled ? g_dn_peer_n6_ip_be : dn_server_ip_be;

            if (attach_l2_or_arp(pkt, g_n6_port, g_n6_ip_be, dn_server_ip_be,
                                nf_local_ctx->nf) < 0) {
                meta->action = ONVM_NF_ACTION_DROP;
                return 0;
            }
        }
        return status;
    }
}

void
msg_handler(void *msg_data, struct onvm_nf_local_ctx *nf_local_ctx) {

    Event *e = (Event *)msg_data;

    /* Our NF→NF control path: CP tells us to flip */
    if (e && (uint32_t)e->type == EVT_CLS_GC_REQ) {
        g_cls_local.pending_ver = (uint32_t)e->arg0;
        g_cls_local.flip_pending = 1;      // The actual flip happens at burst boundary

        // logging block

        UTLT_Info("EVT_CLS_GC_REQ: requested_ver=%u ctrl.active=%p ctrl.ver=%u",
          (uint32_t)e->arg0,
          (void*)(g_upf_cls_ctrl ? g_upf_cls_ctrl->active : NULL),
          (g_upf_cls_ctrl ? g_upf_cls_ctrl->version : 0));

        rte_free(e);
        return;
    }

    /* NR-DC: CP posts the DL path set after a whole PFCP message. upf_u
     * owns session->dl_paths; applying it here is at a burst boundary. */
    if (e && (uint32_t)e->type == UPF_EVENT_DL_PATH_SYNC) {
        upf_u_dl_path_sync((UpfDlPathSync *)(uintptr_t)e->arg0,
                           nf_local_ctx->nf);
        rte_free(e);
        return;
    }

    /* EVENT drain: CP tells us BUFF→FORW for a specific session */
    if (e && (uint32_t)e->type == UPF_EVENT_CLEAR_AND_DRAIN) {
        struct onvm_nf *nf = nf_local_ctx->nf;
        int sess_idx = (int)(uintptr_t)e->arg0;
        (void)nf;
        upf_u_buff_request_drain(sess_idx, 0);
        rte_free(e);
        return;
    }

    if (e) rte_free(e);
}

static uint64_t last_p = 0;

/* Print DL drop counters (and shaper / TX ring drops) when they moved,
 * with the wall-clock time of the first drop, so a blackhole can be
 * matched against UE captures. Called once per second. */
static void
upf_u_dl_diag_poll(struct onvm_nf *nf) {
    char buf[512];
    size_t off = 0;
    bool moved = false;
    uint64_t shaper = upf_u_shaper_drop_total();
    static uint64_t shaper_printed;
    uint64_t tx_drop = nf->stats.tx_drop;

    for (int i = 0; i < DL_DROP_MAX; i++) {
        uint64_t d = g_dl_drop[i] - g_dl_drop_printed[i];
        if (d) {
            moved = true;
            off += (size_t)snprintf(buf + off, sizeof(buf) - off, " %s=+%" PRIu64,
                                    g_dl_drop_name[i], d);
            g_dl_drop_printed[i] = g_dl_drop[i];
        }
    }
    if (shaper != shaper_printed) {
        moved = true;
        off += (size_t)snprintf(buf + off, sizeof(buf) - off, " shaper=+%" PRIu64,
                                shaper - shaper_printed);
        shaper_printed = shaper;
    }
    if (tx_drop != g_tx_drop_printed) {
        moved = true;
        off += (size_t)snprintf(buf + off, sizeof(buf) - off, " nf_tx_ring=+%" PRIu64,
                                tx_drop - g_tx_drop_printed);
        g_tx_drop_printed = tx_drop;
    }
    if (!moved) {
        return;
    }
    {
        struct tm tm;
        char ts[32] = "?";
        if (g_dl_drop_first_tsc) {
            gmtime_r(&g_dl_drop_first_rt.tv_sec, &tm);
            strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
        }
        printf("UPF-U DIAG drops in last interval (first DL drop at %s.%06ldZ):%s\n",
               ts, g_dl_drop_first_tsc ? g_dl_drop_first_rt.tv_nsec / 1000 : 0L, buf);
        fflush(stdout);
    }
    g_dl_drop_first_tsc = 0;
}

void
upf_u_buff_request_drain(int sess_idx, uint32_t peer_be) {
    char ts[40];
    UpfSessBuf *sb;

    if (!g_sess_buf || sess_idx < 0 || sess_idx >= SESS_BUF_MAX_USERS)
        return;
    sb = &g_sess_buf[sess_idx];
    sb->is_buffering = 0;
    if (!sb->ring_created || !sb->ring)
        return;
    buff_wall_clock(ts, sizeof(ts));
    printf("UPF-U INFO buffering stopped at %s: session=%d queued=%u buffered=%" PRIu64
           " peak=%u held_ms=%.1f, draining%s\n",
           ts, sess_idx, rte_ring_count(sb->ring), sb->enq_total, sb->peak,
           sb->start_tsc ? (double)(rte_get_tsc_cycles() - sb->start_tsc) * 1000.0 /
                               (double)rte_get_timer_hz() : 0.0,
           g_buff_drain_Bps ? " (paced)" : "");
    fflush(stdout);
    g_buff_peer_be[sess_idx] = peer_be;
    g_buff_arp_start[sess_idx] = 0;
    g_buff_arp_last[sess_idx] = 0;
    if (!sb->drain_req) {
        sb->drain_req = 1;
        g_buff_drain_pending++;
    }
    g_buff_last_tsc = rte_get_tsc_cycles();
    g_buff_tokens = BUFF_DRAIN_BURST_BYTES;
}

/* Re-run up to *budget bytes of the session ring through packet_handler
 * (it encapsulates for the current FAR / DL path) and hand them to the
 * same exit as live packets. Returns true when the ring is empty. */
static bool
buff_drain_session(int sess_idx, struct onvm_nf_local_ctx *ctx, uint64_t *budget) {
    UpfSessBuf *sb = &g_sess_buf[sess_idx];
    struct onvm_nf *nf = ctx->nf;
    struct onvm_configuration *cfg = onvm_nflib_get_onvm_config();
    struct rte_mbuf *out[DRAIN_CHUNK];

    for (;;) {
        uint32_t n = 0;
        while (n < DRAIN_CHUNK && (!g_buff_drain_Bps || *budget > 0)) {
            struct rte_mbuf *m;
            struct rte_ether_hdr *eh;
            uint32_t len;

            if (rte_ring_sc_dequeue(sb->ring, (void **)&m) != 0)
                break;
            len = m->pkt_len;
            eh = (struct rte_ether_hdr *)rte_pktmbuf_prepend(m, sizeof(*eh));
            if (!eh) {
                rte_pktmbuf_free(m);
                continue;
            }
            memset(eh, 0, sizeof(*eh));
            eh->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
            g_buff_draining = 1;
            packet_handler(m, onvm_get_pkt_meta(m, cfg->dynfield_offset), ctx);
            g_buff_draining = 0;
            out[n++] = m;
            if (g_buff_drain_Bps)
                *budget = *budget > len ? *budget - len : 0;
        }
        if (n == 0)
            break;
        onvm_pkt_process_tx_batch(nf->nf_tx_mgr, out, cfg->dynfield_offset, n, nf);
        onvm_pkt_flush_all_nfs(nf->nf_tx_mgr, nf);
        if (n < DRAIN_CHUNK)
            break;
    }
    return rte_ring_count(sb->ring) == 0;
}

/* true when the drain may start: the new path's peer is the N3IWF or has
 * an L2 neighbour; else ARP for it (bounded wait). */
static bool
buff_peer_ready(int i, struct onvm_nf *nf) {
    uint32_t peer = g_buff_peer_be[i], next_hop;
    uint64_t now, hz;
    char ip[INET_ADDRSTRLEN];

    if (peer == 0 || upf_u_n3iwf_peer_matches(g_n3iwf_enabled, g_n3iwf_n3_ip_be, peer))
        return true;
    next_hop = g_nat_enabled ? g_an_peer_n3_ip_be : peer;
    if (upf_arp_neigh_reachable(g_n3_port, next_hop)) {
        if (g_buff_arp_start[i]) {
            struct in_addr a = { .s_addr = next_hop };
            printf("UPF-U INFO buffering: session=%d drain waited %.1f ms for ARP of %s\n", i,
                   (double)(rte_get_tsc_cycles() - g_buff_arp_start[i]) * 1000.0 /
                       (double)rte_get_timer_hz(),
                   inet_ntop(AF_INET, &a, ip, sizeof(ip)) ? ip : "?");
            fflush(stdout);
            g_buff_arp_start[i] = 0;
        }
        return true;
    }
    now = rte_get_tsc_cycles();
    hz = rte_get_timer_hz();
    if (g_buff_arp_start[i] == 0)
        g_buff_arp_start[i] = now;
    if ((now - g_buff_arp_start[i]) * 1000 >= hz * BUFF_ARP_MAX_WAIT_MS) {
        printf("UPF-U WARN buffering: session=%d no ARP reply within %d ms, draining anyway\n",
               i, BUFF_ARP_MAX_WAIT_MS);
        fflush(stdout);
        g_buff_peer_be[i] = 0;
        return true;
    }
    if (g_buff_arp_last[i] == 0 || (now - g_buff_arp_last[i]) * 1000 >= hz * BUFF_ARP_RETRY_MS) {
        (void)upf_arp_resolve(g_n3_port, g_n3_ip_be, next_hop, nf);
        g_buff_arp_last[i] = now;
    }
    return false;
}

/* At a burst boundary: drain the rings of sessions whose FAR left BUFF. */
static void
buff_drain_poll(struct onvm_nf_local_ctx *ctx) {
    uint64_t now, budget = 0;

    if (g_buff_drain_pending == 0 || !g_sess_buf)
        return;
    now = rte_get_tsc_cycles();
    if (g_buff_drain_Bps) {
        g_buff_tokens += (now - g_buff_last_tsc) * g_buff_drain_Bps / rte_get_timer_hz();
        if (g_buff_tokens > BUFF_DRAIN_BURST_BYTES)
            g_buff_tokens = BUFF_DRAIN_BURST_BYTES;
        budget = g_buff_tokens;
    }
    g_buff_last_tsc = now;
    for (int i = 0; i < SESS_BUF_MAX_USERS && g_buff_drain_pending; i++) {
        UpfSessBuf *sb = &g_sess_buf[i];
        char ts[40];

        if (!sb->drain_req)
            continue;
        if (sb->ring_created && sb->ring && !buff_peer_ready(i, ctx->nf))
            continue;
        if (!sb->ring_created || !sb->ring ||
            buff_drain_session(i, ctx, &budget)) {
            sb->drain_req = 0;
            sb->touched = 0;
            g_buff_drain_pending--;
            buff_wall_clock(ts, sizeof(ts));
            printf("UPF-U INFO buffering drained at %s: session=%d buffered=%" PRIu64
                   " peak=%u total_ms=%.1f\n",
                   ts, i, sb->enq_total, sb->peak,
                   sb->start_tsc ? (double)(rte_get_tsc_cycles() - sb->start_tsc) * 1000.0 /
                                       (double)rte_get_timer_hz() : 0.0);
            fflush(stdout);
            sb->start_tsc = 0;
        }
    }
    if (g_buff_drain_Bps)
        g_buff_tokens = budget;
}

static int
callback_handler(struct onvm_nf_local_ctx *nf_local_ctx) {
    struct onvm_nf *nf;
    uint64_t cur_p;

    if (unlikely(nf_local_ctx == NULL || nf_local_ctx->nf == NULL))
        return 0;

    nf = nf_local_ctx->nf;
    if (unlikely(!last_p)) last_p = rte_get_tsc_cycles();
    cur_p = rte_get_tsc_cycles();

    buff_drain_poll(nf_local_ctx);
    upf_u_shaper_drain(nf);
    /* After the shaper drain: an End Marker leaves only once the data
     * already encapsulated for its path has been handed to the same exit. */
    upf_u_em_poll(nf);

    if (unlikely(cur_p - last_p > rte_get_timer_hz())) {
        last_p = cur_p;
        UTLT_Debug("Stats perform: ");
        UTLT_Debug("act out: %d", nf->stats.act_out);
        UTLT_Debug("buffered: %d", nf->stats.tx_buffer);
        upf_u_shaper_log_stats();
        upf_u_dl_diag_poll(nf);
        UTLT_Debug("end markers sent: %" PRIu64, upf_u_em_sent_total());
    }

    return 0;
}

int
main(int argc, char *argv[]) {
    int arg_offset;
    struct onvm_nf_local_ctx *nf_local_ctx;
    struct onvm_nf_function_table *nf_function_table;
    UTLT_SetLogLevel("warning"); // temporary default before config is loaded

    nf_local_ctx = onvm_nflib_init_nf_local_ctx();
    onvm_nflib_start_signal_handler(nf_local_ctx, NULL);
    nf_function_table = onvm_nflib_init_nf_function_table();
    nf_function_table->pkt_handler = &packet_handler;
    nf_function_table->msg_handler = &msg_handler;
    nf_function_table->user_actions = &callback_handler;

    if ((arg_offset = onvm_nflib_init(argc, argv, NF_TAG, nf_local_ctx, nf_function_table)) < 0) {
        onvm_nflib_stop(nf_local_ctx);
        if (arg_offset == ONVM_SIGNAL_TERMINATION) {
            printf("Exiting due to user termination\n");
            return 0;
        } else {
            rte_exit(EXIT_FAILURE, "Failed ONVM init\n");
        }
    }

    {
        const char *v = getenv("UPF_U_BUFF_DRAIN_MBPS");
        if (v && atoi(v) > 0)
            g_buff_drain_Bps = (uint64_t)atoi(v) * 1000000ull / 8;
        printf("UPF-U INFO buffering: drain %s%s\n",
               g_buff_drain_Bps ? "paced at UPF_U_BUFF_DRAIN_MBPS=" : "unpaced",
               g_buff_drain_Bps ? v : "");
    }

    /* Initialize dynamic field offset */
    struct onvm_configuration *onvm_config = onvm_nflib_get_onvm_config();
    nf_local_ctx->nf->dynfield_offset = onvm_config->dynfield_offset;

    const char *config_path = "config/upf_u.yaml";

    if (argc > arg_offset + 1) {
        config_path = argv[arg_offset + 1];
    }

    printf("[UPF-U] Using config: %s\n", config_path);
    if (UpfU_LoadAndParseConfig(config_path) != 0) {
        rte_exit(EXIT_FAILURE, "Failed to load/parse UPF-U YAML config.\n");
    }

    UTLT_SetLogLevel(g_log_level);
    printf("[UPF-U] Log level: %s\n", g_log_level);

    if (UpfClsCtrlInit() < 0) {
        rte_exit(EXIT_FAILURE, "CLS_CTRL memzone init failed\n");
    }

    if (UpfSessBufInit() < 0) {
        rte_exit(EXIT_FAILURE, "SESS_BUF memzone init failed\n");
    }

    // Initialize L2 addresses, must be done after config is loaded (UpfU_LoadAndParseConfig)
    init_l2_addrs();

    // trTCM
    trtcmConfigFlowTables();
    initUeTable();
    ueHashInit();

    UpfSessionPoolInit();
    UeIpToUpfSessionMapInit();
    TeidToUpfSessionMapInit();

    /* ARP module init */
    if (upf_arp_init() < 0) {
        rte_exit(EXIT_FAILURE, "failed to init ARP module\n");
    }

    /* NAT module init (only if enabled in config) */
    if (g_nat_enabled) {
        nat_init();
    }

    if (upf_u_shaper_init(nf_local_ctx->nf) < 0) {
        rte_exit(EXIT_FAILURE, "Failed to init UPF-U shaper entry pool.\n");
    }

    chronos_gate_init();
    onvm_nflib_run(nf_local_ctx);

    upf_u_shaper_cleanup();
    onvm_nflib_stop(nf_local_ctx);
    return 0;
}
