/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * NR-DC DL path ownership in upf_u and GTP-U End Marker on path removal.
 */

#ifndef UPF_U_ENDMARKER_H
#define UPF_U_ENDMARKER_H

#include <stdint.h>

#include "onvm_nflib.h"
#include "upf_context.h"

#define UPF_U_EM_MAX_WAIT_MS 50

/* Apply a UPF_EVENT_DL_PATH_SYNC (called from msg_handler, i.e. at a burst
 * boundary). Frees sync. Paths that disappeared with SNDEM / FAR removal
 * get an End Marker scheduled behind already encapsulated data. */
void upf_u_dl_path_sync(UpfDlPathSync *sync, struct onvm_nf *nf);

/* Send the End Markers whose path holds no more queued data (or whose
 * wait exceeded UPF_U_EM_MAX_WAIT_MS). Call after upf_u_shaper_drain. */
void upf_u_em_poll(struct onvm_nf *nf);

uint64_t upf_u_em_sent_total(void);

/* MN handover buffering: drain the session's BUFF ring at the next burst
 * boundary (implemented in upf_u.c, which owns the packet path). */
void upf_u_buff_request_drain(int sess_index, uint32_t peer_n3_ip_be);

#endif
