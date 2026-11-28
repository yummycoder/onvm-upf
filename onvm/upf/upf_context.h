#ifndef __UPF_CONTEXT_H__
#define __UPF_CONTEXT_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include <net/if.h>
#include <pthread.h>

#include <rte_malloc.h>

#include "utlt_list.h"
#include "utlt_buff.h"
#include "utlt_event.h"
#include "utlt_thread.h"
#include "utlt_network.h"
#include "utlt_hash.h"
#include "utlt_3gppTypes.h"
#include "utlt_timer.h"

#include "pfcp_node.h"
#include "pfcp_message.h"

#include "updk/env.h"
#include "updk/init.h"
#include "updk/rule_pdr.h"
#include "updk/rule_far.h"
#include "updk/rule_qer.h"

#include "list.h"

#define MAX_NUM_OF_TEIDS 16
#define MAX_DL_PATHS 4

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

extern list_t *g_all_pdr_list;


typedef struct _UpfUeIp      UpfUeIp;

// Rule structure dependent on UPDK
typedef UPDK_PDR UpfPDR;
typedef UPDK_FAR UpfFAR;
typedef UPDK_QER UpfQER;

typedef struct {
    uint32_t        far_id;
    uint32_t        teid;       /* host byte order */
    struct in_addr  outer_ip;   /* network byte order */
    uint8_t         slot;       /* stable hash slot, kept while the path exists */
    uint8_t         buffering;  /* the path's FAR is BUFF (MN handover): its flows
                                 * are held in the session ring, whatever DL PDR
                                 * the packet matched */
} UpfDlPathEntry;

/* Owned by upf_u: only upf_u writes it, at a burst boundary, when it
 * applies a UPF_EVENT_DL_PATH_SYNC posted by upf_c (see UpfDlPathApplySync). */
typedef struct {
    UpfDlPathEntry  entries[MAX_DL_PATHS];
    uint8_t         count;
    /* DL access FARs that were released with ApplyAction=DROP + SNDEM.
     * A DL PDR that still points at such a FAR (until the SMF removes it
     * and the classifier flips) is steered to the remaining paths instead
     * of dropping the UE's traffic. */
    uint32_t        released_far_ids[MAX_DL_PATHS];
    uint8_t         released_count;
} UpfDlPathSet;

#define UPF_DL_SYNC_MAX_IDS 8

/* upf_c -> upf_u: the session's DL path set after a whole PFCP
 * establishment/modification. Allocated with rte_malloc by upf_c, freed by
 * upf_u. desired[] is in FAR-list order (primary first). */
typedef struct {
    uint64_t        upf_seid;
    int32_t         sess_index;
    uint8_t         count;
    UpfDlPathEntry  desired[MAX_DL_PATHS];      /* slot ignored */
    uint8_t         em_count;                   /* FARs whose old path may get an End Marker */
    uint32_t        em_far_ids[UPF_DL_SYNC_MAX_IDS];   /* SNDEM=1 or removed */
    uint8_t         released_count;             /* updated to DROP with SNDEM=1 */
    uint32_t        released_far_ids[UPF_DL_SYNC_MAX_IDS];
    uint8_t         removed_count;              /* Remove FAR in this message */
    uint32_t        removed_far_ids[UPF_DL_SYNC_MAX_IDS];
    /* MN handover buffering (feat/mnho-upf-buffer) */
    uint8_t         buff_em_count;              /* updated to BUFF with SNDEM=1: */
    uint32_t        buff_em_far_ids[UPF_DL_SYNC_MAX_IDS]; /* End Marker on the kept path */
    uint8_t         drain;                      /* a FAR left BUFF: drain the session
                                                 * ring after this sync is applied */
} UpfDlPathSync;

/* One path that disappeared in UpfDlPathApplySync. */
typedef struct {
    UpfDlPathEntry  path;           /* old entry (far_id = FAR that used it) */
    bool            send_end_marker;
} UpfDlPathRemoved;

#define UPF_GTPU_END_MARKER     254
#define UPF_END_MARKER_L3_LEN   (20 + 8 + 8)   /* IPv4 + UDP + GTPv1-U */

typedef enum _UpfEvent {

    UPF_EVENT_N4_MESSAGE,
    UPF_EVENT_SESSION_REPORT,
    UPF_EVENT_N4_T3_RESPONSE,
    UPF_EVENT_N4_T3_HOLDING,

    UPF_EVENT_TOP,

} UpfEvent;

struct ReportMsg {
    uint64_t seid;
    uint16_t pdrId;
};

typedef struct {
    uint8_t         role;                // UpfRole
    const char      *gtpDevNamePrefix;   // Default : "upfgtp"

    ListHead        gtpInterfaceList;    // name of interface (char*)
    // Add context related to GTP-U here
    uint16_t        gtpv1Port;           // Default : GTP_V1_PORT
    EnvParams       *envParams;          // EnvParams parsing from UPF Config
    Sock            upSock;              // User Plane Socket builds from Gtpv1EnvInit()

    // Add context related to PFCP here
    uint16_t        pfcpPort;            // Default : PFCP_PORT
    ListHead        pfcpIPList;          // PFCP IPv4 Server List (SockNode)
    ListHead        pfcpIPv6List;        // PFCP IPv6 Server List (SockNode)
    Sock            *pfcpSock;           // IPv4 Socket
    Sock            *pfcpSock6;          // IPv6 Socket
    SockAddr        *pfcpAddr;           // IPv4 Address
    SockAddr        *pfcpAddr6;          // IPv6 Address

    /* Use Array or Hash for better performance
     * Because max size of the list is 65536 due to the max of PDR ID
     * We can use array for O(1) search instead of O(N) search in list
     * Trade off of speed and memory size
     */
    //ListNode        bufPacketList;       // save pdrId and buffer here

    // DNS
#define MAX_NUM_OF_DNS          2
    const char      *dns[MAX_NUM_OF_DNS];
    const char      *dns6[MAX_NUM_OF_DNS];

    // Add other context here
    ListHead        ranS1uList;         // RAN List connected to UPF
    ListHead        upfN4List;          // UPF PFCP Node List
    ListHead        dnnList;

    // Different list of policy rule
    // TODO: if implementing QER in kernel, remove these list
    ListHead        qerList;
    ListHead        urrList;

    uint32_t        recoveryTime;       // UTC time
    TimerList       timerServiceList;

    // Add some self library structure here
    int             epfd;               // Epoll fd
    EvtQId          eventQ;             // Event queue communicate between UP and CP
    ThreadID        pktRecvThread;      // Receive packet thread

    // Session : hash(IMSI+DNN)
    Hash            *sessionHash;

    // Config file
    const char      *configFilePath;

    // Dataplane port mapping (mirrors UPF-U port config for SDF pre-compilation)
    int             accessPort;          // Default : 0
    int             corePort;            // Default : 1
    int             sgiPort;             // Default : 1  (SGi follows CORE)
} UpfContext;

typedef struct _UpfUeIp {
    union {
        struct in_addr addr4;
        struct in6_addr addr6;
    };
} UpfUeIp;

typedef struct _UpfSession {
    int             index;
    uint32_t        hashKey;

    uint64_t        upfSeid;
    uint64_t        smfSeid;

    /* DNN Config */
    Pdn             pdn;
    UpfUeIp         ueIpv4;
    UpfUeIp         ueIpv6;

    uint32_t        teid_list[MAX_NUM_OF_TEIDS];  /* network byte order */
    uint8_t         teid_count;

    /* User location */
    Tai             tai;

    /* GTP, PFCP context */
    PfcpNode        *pfcpNode;

    list_t          *pdr_list;
    list_t          *far_list;
    list_t          *qer_list;

    UpfDlPathSet    dl_paths;

    bool srr_flag;
} UpfSession;

typedef struct {
    Status  status;
    UpfPDR  *pdr;
} UpfDeregResult;


/* Sender frees the Event ONLY on send failure.
   Receiver frees on success */

/* static inline int UpfSendEvt1(uint16_t dest_sid, uint32_t type, uintptr_t a0) {
    Event *e = (Event *)rte_calloc("upf_evt", 1, sizeof(*e), 0);
    if (!e) return -1;
    e->type = (uintptr_t)type;
    e->argc = 1;
    e->arg0 = a0;
    int rc = onvm_nflib_send_msg_to_nf(dest_sid, e);
    if (rc < 0) rte_free(e);
    return rc;
}

// Optional: if we ever need two args
static inline int UpfSendEvt2(uint16_t dest_sid, uint32_t type, uintptr_t a0, uintptr_t a1) {
    Event *e = (Event *)rte_calloc("upf_evt", 1, sizeof(*e), 0);
    if (!e) return -1;
    e->type = (uintptr_t)type;
    e->argc = 2;
    e->arg0 = a0;
    e->arg1 = a1;
    int rc = onvm_nflib_send_msg_to_nf(dest_sid, e);
    if (rc < 0) rte_free(e);
    return rc;
}
 */


UpfContext *Self();
Status UpfContextInit();
Status UpfContextTerminate();

// Session
int UpfSessionPoolInit(void);
int UeIpToUpfSessionMapInit(void);
int TeidToUpfSessionMapInit(void);
void DumpUpfSession();

// Create Session APIs
UpfSession *UpfSessionAlloc(uint64_t seid);
UpfSession *UpfSessionAddByMessage(PfcpMessage *message);
Status InsertUEIPtoSessionMap(const uint32_t ue_ip, UpfSession *session);
Status InsertTEIDtoSessionMap(const uint32_t teid, UpfSession *session);

// Delete Session APIs
void UpfSessionFree(UpfSession *);
Status UpfSessionRemove(UpfSession *session);
void TeidToUpfSessionMapFree(uint32_t teid);
void UeIpToUpfSessionMapFree(uint32_t ueip);

// Find Session APIs
UpfSession *UpfSessionFindBySeid(uint64_t seid);
UpfSession *UpfSessionFindByTeid(uint32_t teid);
UpfSession *UpfSessionFindByUeIP(uint32_t ueip);

Status UpfPDRRegisterToSession(UpfSession *session, UpfPDR *pdr);
Status UpfFARRegisterToSession(UpfSession *session, UpfFAR *far);
Status UpfQERRegisterToSession(UpfSession *session, UpfQER *qer);//implement//upf_context.c//V

bool UpfFarIsDlAccessCandidate(const UpfFAR *far);
Status UpfSessionUpsertDlPathFromFar(UpfSession *session, const UpfFAR *far);
Status UpfSessionRemoveDlPathByFarID(UpfSession *session, uint32_t far_id);
const UpfDlPathEntry *UpfSessionGetDlPathByHash(const UpfSession *session, uint32_t hash);
const UpfDlPathEntry *UpfDlPathSetGetByHash(const UpfDlPathSet *set, uint32_t hash);

/* Pure helpers for the NR-DC DL path set (unit-tested in nrdc_selftest). */
void UpfDlPathSyncInit(UpfDlPathSync *sync, const UpfSession *session);
void UpfDlPathSyncAddId(uint32_t *ids, uint8_t *count, uint32_t far_id);
/* Fill sync->desired from the session FAR list (call after the whole
 * PFCP message has been applied). */
void UpfDlPathSyncCollect(UpfDlPathSync *sync, const UpfSession *session);
/* Apply a sync to a path set: keep slots of surviving (ip,teid) paths,
 * give new paths the lowest free slot in desired order, report removed
 * paths (send_end_marker when its FAR is in em_far_ids). Returns the
 * number of removed[] entries written. */
uint8_t UpfDlPathApplySync(UpfDlPathSet *set, const UpfDlPathSync *sync,
                           UpfDlPathRemoved *removed, uint8_t removed_cap);
bool UpfDlPathSetIsReleasedFar(const UpfDlPathSet *set, uint32_t far_id);
/* Build IPv4/UDP/GTP-U End Marker (type 254, no payload) into buf.
 * Addresses in network byte order, teid in host order. Returns the
 * length written (UPF_END_MARKER_L3_LEN) or 0. */
uint16_t UpfBuildEndMarker(uint8_t *buf, size_t cap, uint32_t src_ip_be,
                           uint32_t dst_ip_be, uint32_t teid);
UpfFAR *UpfSessionSelectDlFarByHash(const UpfSession *session, UpfFAR *base_far,
                                    uint32_t hash, UpfFAR *far_copy);
/* As above; *path_far_id (if given) is set to the FAR id of the DL path the
 * packet takes (base_far's id when no path set applies). A packet on a
 * buffering path gets a copy with ApplyAction BUFF. */
UpfFAR *UpfSessionSelectDlFarByHashEx(const UpfSession *session, UpfFAR *base_far,
                                      uint32_t hash, UpfFAR *far_copy,
                                      uint32_t *path_far_id);

UpfPDR *UpfPDRFindByID(UpfSession *session, uint16_t id);
UpfFAR *UpfFARFindByID(UpfSession *session, uint16_t id);
UpfQER *UpfQERFindByID(UpfSession *session, uint16_t id);//implement//V

Status UpfPDRDeregisterToSessionByID(UpfSession *session, uint16_t id);
Status UpfFARDeregisterToSessionByID(UpfSession *session, uint16_t id);
Status UpfQERDeregisterToSessionByID(UpfSession *session, uint16_t id);//implement//V

UpfDeregResult UpfPDRDeregisterToSessionByIDEx(UpfSession *session, uint16_t id);

void UpfPDRGlobalInit(void);
void UpfPDRGlobalAdd(UpfPDR *pdr);
void UpfPDRGlobalRemove(UpfPDR *pdr);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __UPF_CONTEXT_H__ */
