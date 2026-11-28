#define TRACE_MODULE _upf_context

#include "upf_context.h"
#include "upf_sess_buf.h"

#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <netinet/in.h>
#include <net/if.h>

#include <rte_byteorder.h>
#include <rte_memzone.h>
#include <rte_malloc.h>
#include <rte_ip.h>
#include <rte_udp.h>

#include "utlt_debug.h"
#include "utlt_pool.h"
#include "utlt_index.h"
#include "utlt_hash.h"
#include "utlt_network.h"
#include "utlt_netheader.h"

#include "pfcp_message.h"
#include "pfcp_types.h"
#include "pfcp_xact.h"

#include "updk/env.h"
#include "updk/init.h"
#include "updk/rule.h"

#include "upf_cls_ctrl.h"

/* // for logging

#include <inttypes.h>
#include <rte_hexdump.h> */


#define MAX_NUM_OF_SUBNET       16

static UpfContext self;
static _Bool upfContextInitialized = 0;
static uint64_t g_sessionIdPool = 1;

upf_cls_ctrl_t *g_upf_cls_ctrl = NULL;

list_t *g_all_pdr_list = NULL;

static int
UpfSessionFindDlPathSlot(const UpfSession *session, uint32_t far_id) {
    if (!session) {
        return -1;
    }

    for (uint8_t i = 0; i < session->dl_paths.count; i++) {
        if (session->dl_paths.entries[i].far_id == far_id) {
            return (int)i;
        }
    }

    return -1;
}

static const char *
DlPathIpStr(struct in_addr ip, char *buf, size_t len) {
    return inet_ntop(AF_INET, &ip, buf, len) ? buf : "invalid";
}

/* Lowest hash slot not used by any entry of the set. */
static uint8_t
DlPathFreeSlot(const UpfDlPathSet *set) {
    for (uint8_t slot = 0; slot < MAX_DL_PATHS; slot++) {
        bool used = false;
        for (uint8_t i = 0; i < set->count; i++) {
            if (set->entries[i].slot == slot) {
                used = true;
                break;
            }
        }
        if (!used) {
            return slot;
        }
    }
    return 0;
}

bool UpfFarIsDlAccessCandidate(const UpfFAR *far) {
    const UPDK_ForwardingParameters *forwarding;

    if (!far) {
        return false;
    }
    /* A buffering FAR (BUFF, MN handover) keeps its path and hash slot:
     * its flows are held in the session ring instead of moving to the
     * other DL paths, and the slot follows the FAR when it forwards again. */
    if (!far->flags.applyAction ||
        !(far->applyAction & (UPDK_FAR_APPLY_ACTION_FORW | UPDK_FAR_APPLY_ACTION_BUFF))) {
        return false;
    }
    if (!far->flags.forwardingParameters) {
        return false;
    }

    forwarding = &far->forwardingParameters;
    if (!forwarding->flags.outerHeaderCreation) {
        return false;
    }
    if (forwarding->flags.destinationInterface &&
        forwarding->destinationInterface != UPDK_INTERFACE_VALUE_ACCESS) {
        return false;
    }
    if (forwarding->outerHeaderCreation.description !=
        UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV4) {
        return false;
    }

    return true;
}

/* Legacy per-FAR update (kept for the self-test; the UPF uses the
 * whole-message UpfDlPathSyncCollect/UpfDlPathApplySync pair instead). */
Status UpfSessionUpsertDlPathFromFar(UpfSession *session, const UpfFAR *far) {
    int slot;
    UpfDlPathEntry *entry;

    UTLT_Assert(session, return STATUS_ERROR, "session not found");
    UTLT_Assert(far, return STATUS_ERROR, "far not found");

    if (!UpfFarIsDlAccessCandidate(far)) {
        return UpfSessionRemoveDlPathByFarID(session, far->farId);
    }

    slot = UpfSessionFindDlPathSlot(session, far->farId);
    if (slot < 0) {
        if (session->dl_paths.count >= MAX_DL_PATHS) {
            UTLT_Warning("DL path cache full for session=%d; cannot add FAR ID[%u]",
                         session->index, far->farId);
            return STATUS_ERROR;
        }
        uint8_t hash_slot = DlPathFreeSlot(&session->dl_paths);
        slot = session->dl_paths.count++;
        session->dl_paths.entries[slot].slot = hash_slot;
    }

    entry = &session->dl_paths.entries[slot];
    entry->far_id = far->farId;
    entry->teid = far->forwardingParameters.outerHeaderCreation.teid;
    entry->outer_ip = far->forwardingParameters.outerHeaderCreation.ipv4;
    entry->buffering = (far->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_BUFF;

    {
        char ipbuf[INET_ADDRSTRLEN];
        UTLT_Info("DL path upsert: session=%d slot=%u far_id=%u outer_dst=%s teid=%u count=%u",
                  session->index,
                  entry->slot,
                  entry->far_id,
                  DlPathIpStr(entry->outer_ip, ipbuf, sizeof(ipbuf)),
                  entry->teid,
                  session->dl_paths.count);
    }

    return STATUS_OK;
}

Status UpfSessionRemoveDlPathByFarID(UpfSession *session, uint32_t far_id) {
    int slot;

    UTLT_Assert(session, return STATUS_ERROR, "session not found");

    slot = UpfSessionFindDlPathSlot(session, far_id);
    if (slot < 0) {
        return STATUS_OK;
    }

    /* Entries keep their own hash slot, so compacting the array does not
     * move any flow of the surviving paths. */
    if ((uint8_t)(slot + 1) < session->dl_paths.count) {
        memmove(&session->dl_paths.entries[slot],
                &session->dl_paths.entries[slot + 1],
                sizeof(session->dl_paths.entries[0]) *
                    (session->dl_paths.count - (uint8_t)(slot + 1)));
    }

    session->dl_paths.count--;
    memset(&session->dl_paths.entries[session->dl_paths.count], 0,
           sizeof(session->dl_paths.entries[session->dl_paths.count]));

    UTLT_Info("DL path remove: session=%d far_id=%u count=%u",
              session->index, far_id, session->dl_paths.count);

    return STATUS_OK;
}

const UpfDlPathEntry *UpfDlPathSetGetByHash(const UpfDlPathSet *set, uint32_t hash) {
    uint8_t nslots = 0;

    if (!set || set->count == 0) {
        return NULL;
    }
    if (set->count == 1) {
        return &set->entries[0];   /* one path: every flow goes to it */
    }

    for (uint8_t i = 0; i < set->count; i++) {
        if ((uint8_t)(set->entries[i].slot + 1) > nslots) {
            nslots = (uint8_t)(set->entries[i].slot + 1);
        }
    }
    /* Two paths in slots {0,1}: hash & 1, identical to the old
     * "index = hash % count" with index 0 = primary. */
    uint8_t want = (uint8_t)(hash % nslots);
    for (uint8_t i = 0; i < set->count; i++) {
        if (set->entries[i].slot == want) {
            return &set->entries[i];
        }
    }
    /* Hole in the slot space (only with >2 paths): fall back. */
    return &set->entries[hash % set->count];
}

const UpfDlPathEntry *UpfSessionGetDlPathByHash(const UpfSession *session, uint32_t hash) {
    if (!session) {
        return NULL;
    }
    return UpfDlPathSetGetByHash(&session->dl_paths, hash);
}

static bool
DlIdListHas(const uint32_t *ids, uint8_t count, uint32_t far_id) {
    for (uint8_t i = 0; i < count; i++) {
        if (ids[i] == far_id) {
            return true;
        }
    }
    return false;
}

bool UpfDlPathSetIsReleasedFar(const UpfDlPathSet *set, uint32_t far_id) {
    return set && DlIdListHas(set->released_far_ids, set->released_count, far_id);
}

UpfFAR *UpfSessionSelectDlFarByHash(const UpfSession *session, UpfFAR *base_far,
                                    uint32_t hash, UpfFAR *far_copy) {
    return UpfSessionSelectDlFarByHashEx(session, base_far, hash, far_copy, NULL);
}

UpfFAR *UpfSessionSelectDlFarByHashEx(const UpfSession *session, UpfFAR *base_far,
                                      uint32_t hash, UpfFAR *far_copy,
                                      uint32_t *path_far_id) {
    const UpfDlPathSet *set;
    const UpfDlPathEntry *selected_path;
    uint8_t action;
    bool redirect_drop = false;
    bool buffering = false;

    if (path_far_id) {
        *path_far_id = base_far ? base_far->farId : 0;
    }
    if (!session || !base_far) {
        return base_far;
    }
    set = &session->dl_paths;
    if (set->count == 0) {
        return base_far;
    }
    if (!(base_far->flags.forwardingParameters &&
          base_far->forwardingParameters.flags.outerHeaderCreation &&
          base_far->forwardingParameters.outerHeaderCreation.description ==
              UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV4)) {
        return base_far;
    }

    action = base_far->applyAction & 0x07;
    if (action == UPDK_FAR_APPLY_ACTION_DROP) {
        /* A DL FAR being released (DROP + SNDEM) while its PDR is still in
         * the classifier snapshot: keep the UE's traffic on the remaining
         * paths. Plain DROP FARs (gating, deactivation) are untouched. */
        bool in_set = UpfSessionFindDlPathSlot(session, base_far->farId) >= 0;
        if (!in_set && !UpfDlPathSetIsReleasedFar(set, base_far->farId)) {
            return base_far;
        }
        redirect_drop = true;
    } else if (action == UPDK_FAR_APPLY_ACTION_BUFF) {
        /* The base FAR buffers. With several paths the selected path's own
         * state decides (below): the SN-leg flows keep forwarding. */
        if (set->count <= 1) {
            return base_far;
        }
        buffering = true;
    } else if (action != UPDK_FAR_APPLY_ACTION_FORW) {
        return base_far;
    }

    selected_path = UpfDlPathSetGetByHash(set, hash);
    if (!selected_path) {
        return base_far;
    }
    if (path_far_id) {
        *path_far_id = selected_path->far_id;
    }
    /* MN handover buffering: the DL classifier may match another DL PDR of
     * the session (e.g. the DC one) for this UE; the path decides. */
    if (selected_path->buffering) {
        UTLT_Assert(far_copy, return base_far, "far_copy buffer is required for DL FAR override");
        memcpy(far_copy, base_far, sizeof(*far_copy));
        far_copy->farId = selected_path->far_id;
        far_copy->forwardingParameters.outerHeaderCreation.teid = selected_path->teid;
        far_copy->forwardingParameters.outerHeaderCreation.ipv4 = selected_path->outer_ip;
        far_copy->applyAction = UPDK_FAR_APPLY_ACTION_BUFF;
        return far_copy;
    }

    if (redirect_drop || buffering ||
        base_far->forwardingParameters.outerHeaderCreation.teid != selected_path->teid ||
        base_far->forwardingParameters.outerHeaderCreation.ipv4.s_addr != selected_path->outer_ip.s_addr) {
        UTLT_Assert(far_copy, return base_far, "far_copy buffer is required for DL FAR override");
        memcpy(far_copy, base_far, sizeof(*far_copy));
        far_copy->forwardingParameters.outerHeaderCreation.teid = selected_path->teid;
        far_copy->forwardingParameters.outerHeaderCreation.ipv4 = selected_path->outer_ip;
        if (redirect_drop || buffering) {
            far_copy->applyAction = UPDK_FAR_APPLY_ACTION_FORW;
        }
        base_far = far_copy;
    }

    UTLT_Debug("DL path select: session=%d hash=%u far_id=%u slot=%u teid=%u count=%u",
               session->index, hash, selected_path->far_id, selected_path->slot,
               selected_path->teid, set->count);

    return base_far;
}

void UpfDlPathSyncInit(UpfDlPathSync *sync, const UpfSession *session) {
    if (!sync) {
        return;
    }
    memset(sync, 0, sizeof(*sync));
    if (session) {
        sync->upf_seid = session->upfSeid;
        sync->sess_index = session->index;
    }
}

void UpfDlPathSyncAddId(uint32_t *ids, uint8_t *count, uint32_t far_id) {
    if (!ids || !count || DlIdListHas(ids, *count, far_id)) {
        return;
    }
    if (*count >= UPF_DL_SYNC_MAX_IDS) {
        UTLT_Warning("DL path sync: id list full, FAR ID[%u] ignored", far_id);
        return;
    }
    ids[(*count)++] = far_id;
}

void UpfDlPathSyncCollect(UpfDlPathSync *sync, const UpfSession *session) {
    const list_node_t *node;

    if (!sync || !session || !session->far_list) {
        return;
    }
    sync->count = 0;
    /* Walk the nodes directly (no iterator allocation). */
    for (node = session->far_list->head; node; node = node->next) {
        const UpfFAR *far = (const UpfFAR *)node->val;
        bool dup = false;

        if (!UpfFarIsDlAccessCandidate(far)) {
            continue;
        }
        for (uint8_t i = 0; i < sync->count; i++) {
            if (sync->desired[i].teid == far->forwardingParameters.outerHeaderCreation.teid &&
                sync->desired[i].outer_ip.s_addr ==
                    far->forwardingParameters.outerHeaderCreation.ipv4.s_addr) {
                dup = true;
                if ((far->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_BUFF) {
                    sync->desired[i].buffering = 1;   /* shared path: BUFF wins */
                }
                break;
            }
        }
        if (dup) {
            continue;
        }
        if (sync->count >= MAX_DL_PATHS) {
            UTLT_Warning("DL path sync: session=%d more than %d DL paths, FAR ID[%u] ignored",
                         session->index, MAX_DL_PATHS, far->farId);
            continue;
        }
        UpfDlPathEntry *d = &sync->desired[sync->count++];
        d->far_id = far->farId;
        d->teid = far->forwardingParameters.outerHeaderCreation.teid;
        d->outer_ip = far->forwardingParameters.outerHeaderCreation.ipv4;
        d->slot = 0;
        d->buffering = (far->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_BUFF;
    }
}

uint8_t UpfDlPathApplySync(UpfDlPathSet *set, const UpfDlPathSync *sync,
                           UpfDlPathRemoved *removed, uint8_t removed_cap) {
    UpfDlPathSet next;
    bool matched[MAX_DL_PATHS] = {false};
    uint8_t n_removed = 0;

    if (!set || !sync) {
        return 0;
    }
    memset(&next, 0, sizeof(next));

    /* 1. Surviving paths (matched by outer IP + TEID, not by FAR role)
     *    keep their slot; the FAR id follows the FAR that now uses it. */
    for (uint8_t i = 0; i < set->count; i++) {
        const UpfDlPathEntry *old = &set->entries[i];
        int hit = -1;
        for (uint8_t j = 0; j < sync->count && j < MAX_DL_PATHS; j++) {
            if (!matched[j] && sync->desired[j].teid == old->teid &&
                sync->desired[j].outer_ip.s_addr == old->outer_ip.s_addr) {
                hit = j;
                break;
            }
        }
        if (hit >= 0) {
            matched[hit] = true;
            UpfDlPathEntry *e = &next.entries[next.count++];
            *e = sync->desired[hit];
            e->slot = old->slot;
        } else if (removed && n_removed < removed_cap) {
            removed[n_removed].path = *old;
            removed[n_removed].send_end_marker =
                DlIdListHas(sync->em_far_ids, sync->em_count, old->far_id);
            n_removed++;
        }
    }

    /* 2. New paths take the lowest free slot, in desired (FAR-list) order:
     *    for a fresh session primary -> 0, DC -> 1. */
    for (uint8_t j = 0; j < sync->count && j < MAX_DL_PATHS; j++) {
        if (matched[j] || next.count >= MAX_DL_PATHS) {
            continue;
        }
        UpfDlPathEntry *e = &next.entries[next.count];
        uint8_t slot = DlPathFreeSlot(&next);
        *e = sync->desired[j];
        e->slot = slot;
        next.count++;
    }

    /* 3. Released FARs: old list + newly released, minus removed FARs and
     *    FARs that forward again. */
    for (uint8_t i = 0; i < set->released_count; i++) {
        UpfDlPathSyncAddId(next.released_far_ids, &next.released_count,
                           set->released_far_ids[i]);
    }
    for (uint8_t i = 0; i < sync->released_count; i++) {
        UpfDlPathSyncAddId(next.released_far_ids, &next.released_count,
                           sync->released_far_ids[i]);
    }
    {
        uint8_t w = 0;
        for (uint8_t i = 0; i < next.released_count; i++) {
            uint32_t id = next.released_far_ids[i];
            bool forwarding = false;
            for (uint8_t k = 0; k < next.count; k++) {
                if (next.entries[k].far_id == id) {
                    forwarding = true;
                }
            }
            if (forwarding || DlIdListHas(sync->removed_far_ids, sync->removed_count, id)) {
                continue;
            }
            if (w < MAX_DL_PATHS) {
                next.released_far_ids[w++] = id;
            }
        }
        for (uint8_t i = w; i < MAX_DL_PATHS; i++) {
            next.released_far_ids[i] = 0;
        }
        next.released_count = w;
    }

    *set = next;
    return n_removed;
}

uint16_t UpfBuildEndMarker(uint8_t *buf, size_t cap, uint32_t src_ip_be,
                           uint32_t dst_ip_be, uint32_t teid) {
    struct rte_ipv4_hdr *ip;
    struct rte_udp_hdr *udp;
    uint8_t *gtp;

    if (!buf || cap < UPF_END_MARKER_L3_LEN) {
        return 0;
    }
    memset(buf, 0, UPF_END_MARKER_L3_LEN);
    ip = (struct rte_ipv4_hdr *)buf;
    udp = (struct rte_udp_hdr *)(buf + sizeof(*ip));
    gtp = buf + sizeof(*ip) + sizeof(*udp);

    ip->version_ihl = 0x45;
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_UDP;
    ip->total_length = rte_cpu_to_be_16(UPF_END_MARKER_L3_LEN);
    ip->src_addr = src_ip_be;
    ip->dst_addr = dst_ip_be;
    ip->hdr_checksum = rte_ipv4_cksum(ip);

    udp->src_port = rte_cpu_to_be_16(GTPV1_U_UDP_PORT);
    udp->dst_port = rte_cpu_to_be_16(GTPV1_U_UDP_PORT);
    udp->dgram_len = rte_cpu_to_be_16(8 + 8);
    udp->dgram_cksum = 0;

    gtp[0] = 0x30;                    /* v1, PT=1, no E/S/PN */
    gtp[1] = UPF_GTPU_END_MARKER;     /* 254 */
    gtp[2] = 0;                       /* length = 0 (no payload) */
    gtp[3] = 0;
    gtp[4] = (uint8_t)(teid >> 24);
    gtp[5] = (uint8_t)(teid >> 16);
    gtp[6] = (uint8_t)(teid >> 8);
    gtp[7] = (uint8_t)teid;

    return UPF_END_MARKER_L3_LEN;
}


void UpfPDRGlobalInit(void) {
    if (!g_all_pdr_list) {
        g_all_pdr_list = list_new();
    }
}

void UpfPDRGlobalAdd(UpfPDR *pdr) {
    if (!pdr) {
        return;
    }
    if (!g_all_pdr_list) {
        g_all_pdr_list = list_new();
    }
    list_rpush(g_all_pdr_list, list_node_new(pdr));
}

void UpfPDRGlobalRemove(UpfPDR *pdr) {
    if (!g_all_pdr_list || !pdr) {
        return;
    }
    list_iterator_t *it = list_iterator_new(g_all_pdr_list, LIST_HEAD);
    for (list_node_t *n; (n = list_iterator_next(it)); ) {
        if ((UpfPDR *)n->val == pdr) { 
            list_remove(g_all_pdr_list, n);
            break;
        }
    }
    list_iterator_destroy(it);
}


int UpfClsCtrlInit(void) {
    const struct rte_memzone *mz = rte_memzone_lookup(MZ_UPF_CLS_CTRL);
    if (!mz) {
        mz = rte_memzone_reserve_aligned(
            MZ_UPF_CLS_CTRL, sizeof(upf_cls_ctrl_t),
            SOCKET_ID_ANY, RTE_MEMZONE_2MB, RTE_CACHE_LINE_SIZE);
        if (!mz) return -1;

        /* We are the creator: initialize to a stable, empty state.
           version must be EVEN (stable). 0 is perfect. */
        upf_cls_ctrl_t *ctrl = (upf_cls_ctrl_t *)mz->addr;
        __atomic_store_n(&ctrl->active,  NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&ctrl->version, 0u,   __ATOMIC_RELEASE);
    }

    g_upf_cls_ctrl = (upf_cls_ctrl_t *)mz->addr;

    // logging block
    /* UTLT_Info("CLS_CTRL mapped: slot=%p iova=%" PRIu64 " active=%p ver=%u",
          (void*)g_upf_cls_ctrl,
          (uint64_t)rte_mem_virt2iova(g_upf_cls_ctrl),
          (void*)g_upf_cls_ctrl->active,
          g_upf_cls_ctrl->version); */

    return 0;
}

UpfContext *Self() {
    return &self;
}

Status UpfContextInit() {
    UTLT_Assert(upfContextInitialized == 0, return STATUS_ERROR,
                "UPF context has been initialized!");

    memset(&self, 0, sizeof(UpfContext));

    // TODO : Add GTPv1 init here
    self.envParams = AllocEnvParams();
    UTLT_Assert(self.envParams, return STATUS_ERROR,
        "EnvParams alloc failed");

    self.upSock.fd = -1;
    SockSetEpollMode(&self.upSock, EPOLLIN);

    // TODO : Add PFCP init here
    ListHeadInit(&self.pfcpIPList);

    ListHeadInit(&self.ranS1uList);
    ListHeadInit(&self.upfN4List);
    ListHeadInit(&self.dnnList);

    self.recoveryTime = htonl(time((time_t *)NULL));

    // Set Default Value
    self.gtpDevNamePrefix = "upfgtp";
    // defined in utlt_3gpptypes instead of GTP_V1_PORT defined in GTP_PATH;
    self.gtpv1Port = GTPV1_U_UDP_PORT;
    self.pfcpPort = PFCP_UDP_PORT;
    self.accessPort = 0;
    self.corePort   = 1;
    self.sgiPort    = 1;  // SGi follows CORE by convention
    strcpy(self.envParams->virtualDevice->deviceID, self.gtpDevNamePrefix);

    // Init Resource
    UpfSessionPoolInit();
    UeIpToUpfSessionMapInit();
    TeidToUpfSessionMapInit();

    PfcpNodeInit(); // init pfcp node for upfN4List (it will used pfcp node)
    TimerListInit(&self.timerServiceList);

    upfContextInitialized = 1;

    return STATUS_OK;
}

// TODO : Need to Remove List Members iterativelyatively
Status UpfContextTerminate() {
    UTLT_Assert(upfContextInitialized == 1, return STATUS_ERROR,
                "UPF context has been terminated!");

    Status status = STATUS_OK;

    // Terminate resource
    // TODO(vivek)
    // IndexTerminate(&upfSessionPool);

    PfcpRemoveAllNodes(&self.upfN4List);
    PfcpNodeTerminate();

    SockNodeListFree(&self.pfcpIPList);
    FreeVirtualDevice(self.envParams->virtualDevice);

    upfContextInitialized = 0;

    return status;
}

Status UpfPDRDeregisterToSessionByID(UpfSession *session, uint16_t id) {
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->pdr_list, return STATUS_ERROR, "PDR list not initialized");

    list_node_t *node = NULL;
    list_iterator_t *it;
    it = list_iterator_new(session->pdr_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfPDR *pdr_i = (UpfPDR *) node->val;
        if (pdr_i->pdrId == id) {
            break;
        }
    }
    list_iterator_destroy(it);
    UTLT_Assert(node, return STATUS_ERROR, "PDR ID[%u] does NOT exist in UPF Context", id);
    list_remove(session->pdr_list, node);
    return STATUS_OK;
}


UpfDeregResult UpfPDRDeregisterToSessionByIDEx(UpfSession *session, uint16_t id) {
    
    UpfDeregResult  res = { 
        .status = STATUS_ERROR,
        .pdr = NULL
    };

    UTLT_Assert(session, return res, "session not found");
    UTLT_Assert(session->pdr_list, return res, "PDR list not initialized");

    list_node_t *node = NULL;
    list_iterator_t *it = list_iterator_new(session->pdr_list, LIST_HEAD);
    
    while ((node = list_iterator_next(it))) {
        UpfPDR *p = (UpfPDR *)node->val;
        if (p->pdrId == id) {
            res.pdr = p;      // stash it
            break;
        }
    }
    list_iterator_destroy(it);

    UTLT_Assert(node, return res, "PDR ID[%u] does NOT exist", id);
    list_remove(session->pdr_list, node);
    res.status = STATUS_OK;
    return res;
}



Status UpfFARDeregisterToSessionByID(UpfSession *session, uint16_t id) {
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->far_list, return STATUS_ERROR, "FAR list not initialized");

    list_node_t *node = NULL;
    list_iterator_t *it;
    it = list_iterator_new(session->far_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfFAR *far = (UpfFAR *) node->val;
        if (far->farId == id) {
            break;
        }
    }
    UTLT_Assert(node, return STATUS_ERROR, "FAR ID[%u] does NOT exist in UPF Context", id);
    list_remove(session->far_list, node);
    return STATUS_OK;
}

Status UpfQERDeregisterToSessionByID(UpfSession *session, uint16_t id) {
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->qer_list, return STATUS_ERROR, "QER list not initialized");

    list_node_t *node = NULL;
    list_iterator_t *it;
    it = list_iterator_new(session->qer_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfQER *qer = (UpfQER *) node->val;
        if (qer->qerId == id) {
            break;
        }
    }
    UTLT_Assert(node, return STATUS_ERROR, "QER ID[%u] does NOT exist in UPF Context", id);
    list_remove(session->qer_list, node);
    return STATUS_OK;
}

Status UpfPDRRegisterToSession(UpfSession *session, UpfPDR *pdr) {
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->pdr_list, return STATUS_ERROR, "PDR list not initialized");

    list_rpush(session->pdr_list, list_node_new(pdr));

    if (pdr->pdi.flags.fTeid) {
        /* pdr->pdi.fTeid.teid is stored in host byte order after PFCP decode,
           while session->teid_list and the TEID hash map use network byte order. */
        uint32_t teid = rte_cpu_to_be_32(pdr->pdi.fTeid.teid);
        UTLT_Info("UpfPDRRegisterToSession: session=%d pdr=%u host_teid=%u net_teid=%u teid_count=%u",
                  session->index, pdr->pdrId, pdr->pdi.fTeid.teid, teid, session->teid_count);

        /* Check if this TEID is already registered (e.g. during session establishment
           where UpfSessionAdd already inserted the first PDR's TEID). */
        bool already_registered = false;
        for (int i = 0; i < session->teid_count; i++) {
            if (session->teid_list[i] == teid) {
                already_registered = true;
                UTLT_Info("UpfPDRRegisterToSession: TEID already present in session at slot %d", i);
                break;
            }
        }

        if (!already_registered) {
            UTLT_Info("Registering additional TEID %u for session (count=%d)",
                      teid, session->teid_count);
            UTLT_Assert(InsertTEIDtoSessionMap(teid, session) == STATUS_OK,
                return STATUS_ERROR, "Failed to map TEID %u to session", teid);
        }
    }

    return STATUS_OK;
}

Status UpfFARRegisterToSession(UpfSession *session, UpfFAR * far) {
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->far_list, return STATUS_ERROR, "FAR list not initialized");

    list_rpush(session->far_list, list_node_new(far));
    return STATUS_OK;
}

Status UpfQERRegisterToSession(UpfSession *session, UpfQER *qer){
    UTLT_Assert(session, return STATUS_ERROR, "session not found error");
    UTLT_Assert(session->qer_list, return STATUS_ERROR, "QER list not initialized");

    list_rpush(session->qer_list, list_node_new(qer));
    return STATUS_OK;
}

UpfPDR *UpfPDRFindByID(UpfSession *session, uint16_t id) {
    UTLT_Assert(session, return NULL, "session not found error");
    UTLT_Assert(session->pdr_list, return NULL, "PDR list not initialized");

    list_node_t *node;
    list_iterator_t *it;
    it = list_iterator_new(session->pdr_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfPDR *pdr = (UpfPDR *) node->val;
        if (pdr->pdrId == id) {
            list_iterator_destroy(it);
            return pdr;
        }
    }
    list_iterator_destroy(it);
    return NULL;
}

UpfFAR *UpfFARFindByID(UpfSession *session, uint16_t id) {
    UTLT_Assert(session, return NULL, "session not found error");
    UTLT_Assert(session->far_list, return NULL, "FAR list not initialized");

    list_node_t *node;
    list_iterator_t *it;
    it = list_iterator_new(session->far_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfFAR *far = (UpfFAR *) node->val;
        if (far->farId == id) {
            list_iterator_destroy(it);
            return far;
        }
    }
    list_iterator_destroy(it);
    return NULL;
}

UpfQER *UpfQERFindByID(UpfSession *session, uint16_t id){
    UTLT_Assert(session, return NULL, "session not found error");
    UTLT_Assert(session->qer_list, return NULL, "QER list not initialized");

    list_node_t *node;
    list_iterator_t *it;
    it = list_iterator_new(session->qer_list, LIST_HEAD);
    while ((node = list_iterator_next(it))) {
        UpfQER *qer = (UpfQER *) node->val;
        if (qer->qerId == id) {
            list_iterator_destroy(it);
            return qer;
        }
    }
    list_iterator_destroy(it);
    return NULL;
}

UpfSession *UpfSessionAdd(PfcpUeIpAddr *ueIp,
                          PfcpFTeid *teid,
                          uint8_t *dnn,
                          uint8_t pdnType) {
    UTLT_Assert(teid, return NULL, "teid is null");
    UTLT_Assert(ueIp, return NULL, "ueIp");
    UpfSession *session = NULL;

    session = UpfSessionAlloc(g_sessionIdPool);
    // UTLT_Debug("Session return from UpfSessionAlloc: %p\n", session);
    UTLT_Assert(session, return NULL, "session alloc error");

    strncpy((char*)session->pdn.dnn, (char*)dnn, MAX_DNN_LEN + 1);

    session->pdr_list = list_new();
    session->far_list = list_new();
    session->qer_list = list_new();
    memset(&session->dl_paths, 0, sizeof(session->dl_paths));
    // DumpUpfSession();
    //use to check srr flag
    session->srr_flag = false;

    session->teid_count = 0;
    /* The PFCP parser leaves F-TEID in network byte order here. Keep that
       representation so it matches session->teid_list and the TEID hash map. */
    uint32_t first_teid = teid->teid;
    UTLT_Info("UpfSessionAdd: session=%d first_teid_raw=%u", session->index, first_teid);
    session->pdn.paa.pdnType = pdnType;
    if (pdnType == PFCP_PDN_TYPE_IPV4) {
        session->ueIpv4.addr4.s_addr = rte_cpu_to_be_32(ueIp->addr4.s_addr);
    } else {
        UpfSessionRemove(session);
        UTLT_Assert(0, return NULL, "UnSupported PDN Type(%d)", pdnType);
    }

    UTLT_Assert(InsertTEIDtoSessionMap(first_teid, session) == STATUS_OK,
                UpfSessionRemove(session); return NULL, "Unable to create Uplink data for TEID (%u)", first_teid);
    UTLT_Assert(InsertUEIPtoSessionMap(session->ueIpv4.addr4.s_addr, session) == STATUS_OK,
                UpfSessionRemove(session); return NULL, "Unable to create Downlink data for UE IP (%u)", ueIp->addr4.s_addr);

    /* Create per-session DL buffer ring (eager: before any packets arrive) */
    if (g_sess_buf && UpfSessBufRingCreate(session->index) < 0) {
        UTLT_Warning("SessBuf ring create failed for session index %d", session->index);
    }

    g_sessionIdPool++;
    return session;
}

Status UpfSessionRemove(UpfSession *session) {
    UTLT_Assert(session, return STATUS_ERROR, "session error");

    /* Destroy per-session DL buffer ring before freeing the session */
    if (g_sess_buf) {
        UpfSessBufRingDestroy(session->index);
    }

    /* NR-DC: clear the session DL-path cache */
    memset(&session->dl_paths, 0, sizeof(session->dl_paths));

    /* Note: guard polarity fixed (upstream had `!session->far_list`) */
    if (session->far_list) {
        list_destroy(session->far_list);
    }

    if (session->pdr_list) {
        list_destroy(session->pdr_list);
    }
    UeIpToUpfSessionMapFree(session->ueIpv4.addr4.s_addr);
    /* Remove TEIDs directly from the current session. Using the hash lookup
       helper here can fail after partial setup/rollback and leave teid_count
       unchanged, which traps teardown in an infinite loop. */
    while (session->teid_count > 0) {
        uint32_t teid = session->teid_list[session->teid_count - 1];
        session->teid_count--;
        TeidToUpfSessionMapFree(teid);
    }
    UpfSessionFree(session);
    return STATUS_OK;
}

UpfSession *UpfSessionAddByMessage(PfcpMessage *message) {
    UTLT_Debug("UpfSessionAddByMessage"); 
    UpfSession *session;

    PFCPSessionEstablishmentRequest *request =
      &message->pFCPSessionEstablishmentRequest;
    printf("PDN Type(%d)\n",((int8_t *)request->pDNType.value)[0]);
    if (!request->nodeID.presence) {
        UTLT_Error("no NodeID");
        return NULL;
    }
    if (!request->cPFSEID.presence) {
        UTLT_Error("No cp F-SEID");
        return NULL;
    }
    if (!request->createPDR[0].presence) {
        UTLT_Error("No PDR");
        return NULL;
    }
    
    if (!request->createFAR[0].presence) {
        UTLT_Error("No FAR");
        return NULL;
    }
    
    if (!request->pDNType.presence) {
        UTLT_Error("No PDN Type");
        return NULL;
    }
    if (!request->createPDR[0].pDI.presence) {
        UTLT_Error("PDR PDI error");
        return NULL;
    }
    if (!request->createPDR[0].pDI.uEIPAddress.presence) {
        UTLT_Error("UE IP Address error");
        return NULL;
    }
    if (!request->createPDR[0].pDI.networkInstance.presence) {
        UTLT_Error("Interface error");
        return NULL;
    }

    if (!request->createPDR[0].pDI.localFTEID.presence) {
        UTLT_Error("TEID error");
        return NULL;
    }

    session = UpfSessionAdd((PfcpUeIpAddr *)
                            request->createPDR[0].pDI.uEIPAddress.value,
                            (PfcpFTeid *) request->createPDR[0].pDI.localFTEID.value,
                            request->createPDR[0].pDI.networkInstance.value,
                            ((int8_t *)request->pDNType.value)[0]);
    UTLT_Assert(session, return NULL, "session add error");

    session->smfSeid = *(uint64_t*)request->cPFSEID.value;
    // DumpUpfSession();
    UTLT_Debug("UPF Establishment UPF SEID: %lu", session->upfSeid);
    UTLT_Debug("UPF Establishment SMF SEID: %lu", session->smfSeid);

    return session;
}
