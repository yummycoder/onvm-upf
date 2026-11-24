/*
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef N3IWF_UP_DOWNLINK_H
#define N3IWF_UP_DOWNLINK_H

#include "n3iwf_up_session.h"
#include "n3iwf_up_wire.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <rte_mbuf.h>

#include "onvm_common.h"

/*
 * Clear-GRE integration path only. Production downlink will call the same
 * strict GTP/session parser, then submit GRE to the selected ESP cryptodev SA.
 */
int
n3iwf_up_handle_clear_downlink(
    struct rte_mbuf *packet,
    struct onvm_pkt_meta *meta,
    const struct n3iwf_up_session_table *sessions,
    struct n3iwf_up_stats_wire *stats,
    uint16_t access_port,
    const uint8_t access_mac[N3IWF_UP_ETHER_ADDR_LEN]);

/* Production IPsec uses the session returned by the original TEID/QFI lookup
 * to select its active outbound SA. */
int
n3iwf_up_handle_clear_downlink_selected(
    struct rte_mbuf *packet,
    struct onvm_pkt_meta *meta,
    const struct n3iwf_up_session_table *sessions,
    struct n3iwf_up_stats_wire *stats,
    uint16_t access_port,
    const uint8_t access_mac[N3IWF_UP_ETHER_ADDR_LEN],
    const struct n3iwf_up_session **selected_session);

#define N3IWF_UP_GTPU_END_MARKER 254U

/* Count of DL GTP-U End Markers consumed (not forwarded to the UE). */
extern uint64_t g_n3iwf_up_end_markers;

/* True if gtp[] (start of the GTP-U header) is a GTPv1-U End Marker.
 * n3iwf_up_handle_clear_downlink*() consume such a packet: they count it,
 * log "end marker for TEID x", set meta DROP and return -ECANCELED. */
bool
n3iwf_up_is_end_marker(const uint8_t *gtp, size_t length);

#endif
