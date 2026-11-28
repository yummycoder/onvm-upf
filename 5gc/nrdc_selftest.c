#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "upf_context.h"
#include "utlt_debug.h"
#include "list.h"

static void fill_dl_far(UpfFAR *far, uint32_t far_id, const char *outer_ip, uint32_t teid) {
    memset(far, 0, sizeof(*far));

    far->flags.farId = 1;
    far->farId = far_id;
    far->flags.applyAction = 1;
    far->applyAction = UPDK_FAR_APPLY_ACTION_FORW;
    far->flags.forwardingParameters = 1;
    far->forwardingParameters.flags.destinationInterface = 1;
    far->forwardingParameters.destinationInterface = UPDK_INTERFACE_VALUE_ACCESS;
    far->forwardingParameters.flags.outerHeaderCreation = 1;
    far->forwardingParameters.outerHeaderCreation.description =
        UPDK_OUTER_HEADER_CREATION_DESCRIPTION_GTPU_UDP_IPV4;
    far->forwardingParameters.outerHeaderCreation.teid = teid;

    if (inet_pton(AF_INET, outer_ip,
                  &far->forwardingParameters.outerHeaderCreation.ipv4) != 1) {
        fprintf(stderr, "invalid IPv4 address: %s\n", outer_ip);
    }
}

static void print_path_entry(const char *prefix, const UpfDlPathEntry *entry) {
    char ipbuf[INET_ADDRSTRLEN];

    if (!entry) {
        printf("%s(null)\n", prefix);
        return;
    }

    printf("%sfar_id=%u outer_dst=%s teid=%u\n",
           prefix,
           entry->far_id,
           inet_ntop(AF_INET, &entry->outer_ip, ipbuf, sizeof(ipbuf)) ? ipbuf : "invalid",
           entry->teid);
}

static void print_effective_far(const char *label, const UpfFAR *far, bool copied) {
    char ipbuf[INET_ADDRSTRLEN];

    if (!far) {
        printf("%s(null)\n", label);
        return;
    }

    printf("%sfar_id=%u outer_dst=%s teid=%u copied=%s\n",
           label,
           far->farId,
           inet_ntop(AF_INET, &far->forwardingParameters.outerHeaderCreation.ipv4,
                     ipbuf, sizeof(ipbuf)) ? ipbuf : "invalid",
           far->forwardingParameters.outerHeaderCreation.teid,
           copied ? "yes" : "no");
}

/* ---- role swap v2: stable slots + End Marker ---------------------------- */

#define CHECK(cond, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); return 1; } } while (0)

static UpfDlPathEntry mk_path(uint32_t far_id, const char *ip, uint32_t teid) {
    UpfDlPathEntry e;
    memset(&e, 0, sizeof(e));
    e.far_id = far_id;
    e.teid = teid;
    inet_pton(AF_INET, ip, &e.outer_ip);
    return e;
}

/* Leg (teid) chosen for hash h, for h = 0..7, written into out[]. */
static void leg_map(const UpfDlPathSet *set, uint32_t out[8]) {
    for (uint32_t h = 0; h < 8; h++) {
        const UpfDlPathEntry *e = UpfDlPathSetGetByHash(set, h);
        out[h] = e ? e->teid : 0;
    }
}

static const UpfDlPathEntry *find_teid(const UpfDlPathSet *set, uint32_t teid) {
    for (uint8_t i = 0; i < set->count; i++) {
        if (set->entries[i].teid == teid) return &set->entries[i];
    }
    return NULL;
}

static int roleswap_v2_tests(void) {
    UpfSession s;
    UpfDlPathSync sync;
    UpfDlPathRemoved rm[MAX_DL_PATHS];
    uint32_t map0[8], map[8];
    uint8_t n;
    const uint32_t P = 1, D = 2, D2 = 3;
    const uint32_t GNB_TEID = 100, N3IWF_TEID = 200, GNB2_TEID = 300;

    memset(&s, 0, sizeof(s));
    s.index = 7;
    s.upfSeid = 77;

    /* 1. fresh session: gNB primary + N3IWF DC in one sync -> slots 0/1 */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.2", GNB_TEID);
    sync.desired[1] = mk_path(D, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 0 && s.dl_paths.count == 2, "fresh: n=%u count=%u", n, s.dl_paths.count);
    CHECK(find_teid(&s.dl_paths, GNB_TEID)->slot == 0, "fresh: gNB slot");
    CHECK(find_teid(&s.dl_paths, N3IWF_TEID)->slot == 1, "fresh: N3IWF slot");
    leg_map(&s.dl_paths, map0);
    for (uint32_t h = 0; h < 8; h++) {
        /* legacy rule: index = hash % 2, index 0 = primary */
        CHECK(map0[h] == ((h & 1) ? N3IWF_TEID : GNB_TEID), "fresh: legacy mapping h=%u", h);
    }
    printf("SELFTEST v2: fresh session slots gNB=0 N3IWF=1, legacy mapping kept\n");

    /* 2. role swap in one PathSwitch: FAR P gNB->N3IWF, FAR D N3IWF->gNB,
     *    SNDEM=1 on both: no path disappears -> no End Marker, no flow moves */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.1", N3IWF_TEID);
    sync.desired[1] = mk_path(D, "192.168.6.2", GNB_TEID);
    sync.count = 2;
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, P);
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, D);
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 0, "swap: removed=%u", n);
    leg_map(&s.dl_paths, map);
    CHECK(memcmp(map, map0, sizeof(map)) == 0, "swap: a flow changed leg");
    CHECK(find_teid(&s.dl_paths, GNB_TEID)->far_id == D, "swap: far id follows role");
    printf("SELFTEST v2: role swap moves no flow and sends no End Marker\n");

    /* 3. release the gNB SN leg (phase 1): FAR D DROP + SNDEM (its PDR removed) */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.1", N3IWF_TEID);
    sync.count = 1;
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, P);
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, D);
    UpfDlPathSyncAddId(sync.released_far_ids, &sync.released_count, D);
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 1 && rm[0].path.teid == GNB_TEID && rm[0].send_end_marker,
          "release: n=%u em=%d", n, n ? rm[0].send_end_marker : -1);
    CHECK(s.dl_paths.count == 1 && s.dl_paths.entries[0].slot == 1, "release: N3IWF keeps slot 1");
    leg_map(&s.dl_paths, map);
    for (uint32_t h = 0; h < 8; h++) CHECK(map[h] == N3IWF_TEID, "release: h=%u not on N3IWF", h);
    {
        /* a DL PDR still pointing at the DROPped released FAR keeps forwarding */
        UpfFAR drop_far, copy, *eff;
        fill_dl_far(&drop_far, D, "192.168.6.2", GNB_TEID);
        drop_far.applyAction = UPDK_FAR_APPLY_ACTION_DROP;
        eff = UpfSessionSelectDlFarByHash(&s, &drop_far, 0, &copy);
        CHECK(eff == &copy && (eff->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_FORW &&
              eff->forwardingParameters.outerHeaderCreation.teid == N3IWF_TEID,
              "release: released DROP FAR not redirected");
        /* an unrelated DROP FAR stays DROP */
        drop_far.farId = 99;
        eff = UpfSessionSelectDlFarByHash(&s, &drop_far, 0, &copy);
        CHECK(eff == &drop_far, "release: unrelated DROP FAR redirected");
    }
    printf("SELFTEST v2: release -> End Marker for gNB teid, all flows on N3IWF\n");

    /* 4. phase 2: Remove FAR D (and the DC UL FAR): path already gone ->
     *    no second End Marker; released list cleared */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.1", N3IWF_TEID);
    sync.count = 1;
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, D);
    UpfDlPathSyncAddId(sync.removed_far_ids, &sync.removed_count, D);
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 0, "phase2: removed=%u", n);
    CHECK(s.dl_paths.released_count == 0, "phase2: released list not cleared");
    printf("SELFTEST v2: phase 2 removal sends no second End Marker\n");

    /* 5. swap back: new gNB path as primary, N3IWF as DC (new FAR id) ->
     *    gNB takes free slot 0, mapping by leg equals the original */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.4", GNB2_TEID);
    sync.desired[1] = mk_path(D2, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, P);
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 0, "swapback: removed=%u", n);
    CHECK(find_teid(&s.dl_paths, GNB2_TEID)->slot == 0, "swapback: gNB slot");
    CHECK(find_teid(&s.dl_paths, N3IWF_TEID)->slot == 1, "swapback: N3IWF slot");
    leg_map(&s.dl_paths, map);
    for (uint32_t h = 0; h < 8; h++) {
        CHECK((map[h] == N3IWF_TEID) == (map0[h] == N3IWF_TEID), "swapback: h=%u leg differs", h);
    }
    printf("SELFTEST v2: swap back restores the original flow->leg mapping\n");

    /* 6. re-point without SNDEM: path removed, no End Marker;
     *    with SNDEM (PathSwitch MN->MN'): End Marker to the old gNB */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.2", GNB_TEID);
    sync.desired[1] = mk_path(D2, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 1 && rm[0].path.teid == GNB2_TEID && !rm[0].send_end_marker, "repoint no SNDEM");
    CHECK(find_teid(&s.dl_paths, GNB_TEID)->slot == 0, "repoint: new path takes freed slot");
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.4", GNB2_TEID);
    sync.desired[1] = mk_path(D2, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, P);
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 1 && rm[0].path.teid == GNB_TEID && rm[0].send_end_marker, "repoint SNDEM");
    printf("SELFTEST v2: re-point sends an End Marker only with SNDEM\n");

    /* 7. collect from a FAR list (order = primary first, dedupe ip/teid,
     *    non-FORW and CORE FARs skipped) */
    {
        UpfFAR f1, f2, f3, f4;
        UpfSession ls;
        list_t fl;
        list_node_t nodes[4];
        memset(&ls, 0, sizeof(ls));
        memset(&fl, 0, sizeof(fl));
        memset(nodes, 0, sizeof(nodes));
        ls.far_list = &fl;   /* built by hand: list_new() needs the DPDK heap */
        fill_dl_far(&f1, 11, "192.168.6.2", 500);
        fill_dl_far(&f2, 12, "192.168.6.1", 600);
        fill_dl_far(&f3, 13, "192.168.6.2", 500);       /* same path as f1 */
        fill_dl_far(&f4, 14, "192.168.6.9", 700);
        f4.applyAction = UPDK_FAR_APPLY_ACTION_DROP;
        nodes[0].val = &f1; nodes[1].val = &f2; nodes[2].val = &f3; nodes[3].val = &f4;
        for (int i = 0; i < 4; i++) {
            nodes[i].prev = i ? &nodes[i - 1] : NULL;
            nodes[i].next = i < 3 ? &nodes[i + 1] : NULL;
        }
        fl.head = &nodes[0];
        fl.tail = &nodes[3];
        fl.len = 4;
        UpfDlPathSyncInit(&sync, &ls);
        UpfDlPathSyncCollect(&sync, &ls);
        CHECK(sync.count == 2 && sync.desired[0].far_id == 11 && sync.desired[1].far_id == 12,
              "collect: count=%u", sync.count);
        /* both FARs on one path while one of them moves away: the path stays */
        UpfDlPathSet set;
        memset(&set, 0, sizeof(set));
        UpfDlPathApplySync(&set, &sync, rm, MAX_DL_PATHS);
        f1.forwardingParameters.outerHeaderCreation.teid = 501;
        UpfDlPathSyncInit(&sync, &ls);
        UpfDlPathSyncAddId(sync.em_far_ids, &sync.em_count, 11);
        UpfDlPathSyncCollect(&sync, &ls);
        n = UpfDlPathApplySync(&set, &sync, rm, MAX_DL_PATHS);
        CHECK(n == 0 && find_teid(&set, 500) && find_teid(&set, 500)->far_id == 13 &&
              find_teid(&set, 500)->slot == 0, "collect: shared path lost");
    }
    printf("SELFTEST v2: FAR-list collection and shared-path rule ok\n");

    /* 8. End Marker frame */
    {
        uint8_t buf[64];
        struct in_addr src, dst;
        inet_pton(AF_INET, "192.168.4.2", &src);
        inet_pton(AF_INET, "192.168.6.2", &dst);
        uint16_t len = UpfBuildEndMarker(buf, sizeof(buf), src.s_addr, dst.s_addr, 0x01020304u);
        static const uint8_t want_udp_gtp[16] = {
            0x08, 0x68, 0x08, 0x68, 0x00, 0x10, 0x00, 0x00,     /* UDP 2152->2152 len 16 */
            0x30, 0xfe, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04 };   /* GTPv1 EM, len 0, TEID */
        CHECK(len == 36, "em: len=%u", len);
        CHECK(buf[0] == 0x45 && buf[9] == 17 && buf[2] == 0 && buf[3] == 36, "em: ip header");
        CHECK(memcmp(buf + 12, &src, 4) == 0 && memcmp(buf + 16, &dst, 4) == 0, "em: ip addrs");
        {
            uint32_t sum = 0;
            for (int i = 0; i < 20; i += 2) sum += (uint32_t)(buf[i] << 8 | buf[i + 1]);
            while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
            CHECK(sum == 0xffff, "em: ip checksum 0x%x", sum);
        }
        CHECK(memcmp(buf + 20, want_udp_gtp, sizeof(want_udp_gtp)) == 0, "em: udp/gtp bytes");
        CHECK(UpfBuildEndMarker(buf, 10, 0, 0, 1) == 0, "em: short buffer");
    }
    printf("SELFTEST v2: End Marker frame ok\n");
    return 0;
}

/* ---- MN handover buffering (feat/mnho-upf-buffer) ----------------------- */
static int mnho_buffer_tests(void) {
    UpfSession s;
    UpfDlPathSync sync;
    UpfDlPathRemoved rm[MAX_DL_PATHS];
    UpfFAR prim, dc, copy, *eff;
    uint32_t map0[8], map[8], pf;
    uint8_t n;
    const uint32_t P = 1, D = 2;
    const uint32_t SRC_TEID = 100, N3IWF_TEID = 200, TGT_TEID = 300;

    memset(&s, 0, sizeof(s));
    s.index = 9;
    s.upfSeid = 99;
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.2", SRC_TEID);
    sync.desired[1] = mk_path(D, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    leg_map(&s.dl_paths, map0);

    /* 1. FAR P -> BUFF (OHC kept): still a DL path, same slot, marked buffering */
    fill_dl_far(&prim, P, "192.168.6.2", SRC_TEID);
    prim.applyAction = UPDK_FAR_APPLY_ACTION_BUFF;
    fill_dl_far(&dc, D, "192.168.6.1", N3IWF_TEID);
    CHECK(UpfFarIsDlAccessCandidate(&prim), "buff: BUFF FAR not a DL candidate");
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.2", SRC_TEID);
    sync.desired[0].buffering = 1;
    sync.desired[1] = mk_path(D, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 0 && s.dl_paths.count == 2, "buff: removed=%u count=%u", n, s.dl_paths.count);
    CHECK(find_teid(&s.dl_paths, SRC_TEID)->buffering, "buff: path not marked buffering");
    leg_map(&s.dl_paths, map);
    CHECK(memcmp(map, map0, sizeof(map)) == 0, "buff: a flow changed leg");

    /* 2. selection, whichever DL PDR matched (primary or DC FAR as base):
     *    MN-path flows -> BUFF, SN-path flows -> FORW on the N3IWF */
    for (int b = 0; b < 2; b++) {
        UpfFAR *base = b ? &dc : &prim;
        for (uint32_t h = 0; h < 8; h++) {
            eff = UpfSessionSelectDlFarByHashEx(&s, base, h, &copy, &pf);
            if (map0[h] == SRC_TEID) {
                CHECK((eff->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_BUFF && pf == P,
                      "buff: base=%u h=%u MN flow not buffered", base->farId, h);
            } else {
                CHECK((eff->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_FORW && pf == D &&
                      eff->forwardingParameters.outerHeaderCreation.teid == N3IWF_TEID,
                      "buff: base=%u h=%u SN flow not forwarded on the N3IWF", base->farId, h);
            }
        }
    }
    printf("SELFTEST buff: BUFF keeps the MN path, SN flows keep forwarding (either base PDR)\n");

    /* 3. PathSwitch: FAR P FORW to the target -> same slot, not buffering,
     *    source path gone, no End Marker (sent at BUFF time) */
    UpfDlPathSyncInit(&sync, &s);
    sync.desired[0] = mk_path(P, "192.168.6.4", TGT_TEID);
    sync.desired[1] = mk_path(D, "192.168.6.1", N3IWF_TEID);
    sync.count = 2;
    sync.drain = 1;
    n = UpfDlPathApplySync(&s.dl_paths, &sync, rm, MAX_DL_PATHS);
    CHECK(n == 1 && rm[0].path.teid == SRC_TEID && !rm[0].send_end_marker,
          "switch: removed=%u", n);
    CHECK(find_teid(&s.dl_paths, TGT_TEID) && find_teid(&s.dl_paths, TGT_TEID)->slot == 0 &&
          !find_teid(&s.dl_paths, TGT_TEID)->buffering, "switch: target not in slot 0 / still buffering");
    leg_map(&s.dl_paths, map);
    for (uint32_t h = 0; h < 8; h++) {
        CHECK(map[h] == (map0[h] == SRC_TEID ? TGT_TEID : N3IWF_TEID), "switch: h=%u", h);
    }
    for (uint32_t h = 0; h < 8; h++) {
        eff = UpfSessionSelectDlFarByHashEx(&s, &dc, h, &copy, &pf);
        CHECK((eff->applyAction & 0x07) == UPDK_FAR_APPLY_ACTION_FORW &&
              eff->forwardingParameters.outerHeaderCreation.teid == map[h] &&
              pf == (map[h] == TGT_TEID ? P : D), "switch: h=%u", h);
    }
    printf("SELFTEST buff: PathSwitch puts the target in the MN slot, flows map 1:1\n");
    return 0;
}

int main(void) {
    UpfSession session;
    UpfFAR master_far;
    UpfFAR secondary_far;
    UpfFAR invalid_far;
    UpfFAR selected_far_copy;
    UpfFAR *effective_far;
    const UpfDlPathEntry *entry;

    memset(&session, 0, sizeof(session));
    session.index = 42;

    UTLT_SetLogLevel("info");
    UTLT_SetReportCaller(0);

    fill_dl_far(&master_far, 1001, "10.0.1.2", 1111);
    fill_dl_far(&secondary_far, 1002, "10.0.1.3", 2222);
    fill_dl_far(&invalid_far, 2001, "10.0.9.9", 9999);
    invalid_far.forwardingParameters.destinationInterface = UPDK_INTERFACE_VALUE_CORE;

    printf("SELFTEST: session=%d begin\n", session.index);
    printf("SELFTEST: master FAR candidate=%s\n",
           UpfFarIsDlAccessCandidate(&master_far) ? "yes" : "no");
    printf("SELFTEST: secondary FAR candidate=%s\n",
           UpfFarIsDlAccessCandidate(&secondary_far) ? "yes" : "no");
    printf("SELFTEST: invalid CORE FAR candidate=%s\n",
           UpfFarIsDlAccessCandidate(&invalid_far) ? "yes" : "no");

    if (UpfSessionUpsertDlPathFromFar(&session, &master_far) != STATUS_OK) {
        fprintf(stderr, "failed to upsert master FAR\n");
        return 1;
    }
    if (UpfSessionUpsertDlPathFromFar(&session, &secondary_far) != STATUS_OK) {
        fprintf(stderr, "failed to upsert secondary FAR\n");
        return 1;
    }
    if (session.dl_paths.count != 2) {
        fprintf(stderr, "unexpected dl_paths.count after inserts: %u\n", session.dl_paths.count);
        return 1;
    }

    printf("SELFTEST: after insert count=%u\n", session.dl_paths.count);
    for (uint8_t i = 0; i < session.dl_paths.count; i++) {
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "SELFTEST: slot[%u] ", i);
        print_path_entry(prefix, &session.dl_paths.entries[i]);
    }

    entry = UpfSessionGetDlPathByHash(&session, 0u);
    print_path_entry("SELFTEST: hash=0 resolves to ", entry);
    if (!entry || entry->far_id != 1001 || entry->teid != 1111) {
        fprintf(stderr, "hash=0 did not resolve to master FAR\n");
        return 1;
    }

    memset(&selected_far_copy, 0, sizeof(selected_far_copy));
    effective_far = UpfSessionSelectDlFarByHash(&session, &master_far, 0u, &selected_far_copy);
    print_effective_far("SELFTEST: hash=0 effective ", effective_far,
                        effective_far == &selected_far_copy);
    if (effective_far != &master_far) {
        fprintf(stderr, "hash=0 should keep base FAR without copy\n");
        return 1;
    }

    effective_far = UpfSessionSelectDlFarByHash(&session, &master_far, 1u, &selected_far_copy);
    if (!effective_far) {
        fprintf(stderr, "failed to select effective FAR\n");
        return 1;
    }
    print_effective_far("SELFTEST: hash=1 effective ", effective_far,
                        effective_far == &selected_far_copy);
    if (effective_far != &selected_far_copy) {
        fprintf(stderr, "hash=1 should use far_copy override\n");
        return 1;
    }
    if (effective_far->forwardingParameters.outerHeaderCreation.teid != 2222) {
        fprintf(stderr, "unexpected selected TEID: %u\n",
                effective_far->forwardingParameters.outerHeaderCreation.teid);
        return 1;
    }
    if (effective_far->forwardingParameters.outerHeaderCreation.ipv4.s_addr !=
        secondary_far.forwardingParameters.outerHeaderCreation.ipv4.s_addr) {
        fprintf(stderr, "unexpected selected outer IP for secondary path\n");
        return 1;
    }

    entry = UpfSessionGetDlPathByHash(&session, 2u);
    print_path_entry("SELFTEST: hash=2 resolves to ", entry);
    if (!entry || entry->far_id != 1001) {
        fprintf(stderr, "hash=2 should wrap to slot 0 for 2-way ECMP\n");
        return 1;
    }

    if (UpfSessionUpsertDlPathFromFar(&session, &invalid_far) != STATUS_OK) {
        fprintf(stderr, "invalid FAR upsert should gracefully keep cache consistent\n");
        return 1;
    }
    printf("SELFTEST: after invalid CORE FAR count=%u\n", session.dl_paths.count);
    if (session.dl_paths.count != 2) {
        fprintf(stderr, "invalid FAR should not expand dl_paths\n");
        return 1;
    }

    if (UpfSessionRemoveDlPathByFarID(&session, secondary_far.farId) != STATUS_OK) {
        fprintf(stderr, "failed to remove secondary FAR\n");
        return 1;
    }
    printf("SELFTEST: after remove count=%u\n", session.dl_paths.count);
    if (session.dl_paths.count != 1) {
        fprintf(stderr, "unexpected dl_paths.count after remove: %u\n", session.dl_paths.count);
        return 1;
    }

    memset(&selected_far_copy, 0, sizeof(selected_far_copy));
    effective_far = UpfSessionSelectDlFarByHash(&session, &master_far, 1u, &selected_far_copy);
    print_effective_far("SELFTEST: post-remove effective ", effective_far,
                        effective_far == &selected_far_copy);
    if (effective_far != &master_far) {
        fprintf(stderr, "single-path fallback should return base FAR\n");
        return 1;
    }

    if (mnho_buffer_tests() != 0) {
        printf("SELFTEST: FAIL (mnho buffer)\n");
        return 1;
    }
    if (roleswap_v2_tests() != 0) {
        return 1;
    }

    printf("SELFTEST: PASS\n");

    return 0;
}
