/* chronos-sn-default-v2 DL admission gate (n3iwf bed), see chronos_gate.c. */
#ifndef CHRONOS_GATE_H
#define CHRONOS_GATE_H

#include <stdint.h>

/* Starts the control thread (polls CHRONOS_GATE_CTL, default /dev/shm/chronos_dl_gate.ctl). */
void chronos_gate_init(void);

/* One admission decision for an inner IPv4 datagram that the DL path selection sent to the N3IWF (SN).
 * Returns 1 = admit, 0 = drop. Without an armed gate every datagram is admitted. */
int chronos_gate_dl(const uint8_t *ip, uint32_t len);
/* D063: event number + 1 of the last in-window decision on this thread (0: not an in-window decision) */
extern __thread uint64_t chronos_gate_last_ev;
extern int chronos_gate_ev_dynoff;   /* mbuf dynfield offset, -1 if unavailable */

#endif
