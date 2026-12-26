#include <stdint.h>

extern uint8_t *bt_find_dev_by_mac(const uint8_t *mac);

#define APP_VAR_BASE  0x00146600U
#define DST_DRAIN     0x06011762U
#define DST_PREEMPT   0x06011812U

static inline uint32_t avrcp_is_playing(const uint8_t *mac) {
    const uint8_t *dev = bt_find_dev_by_mac(mac);
    return (dev != (const uint8_t *)0 && (((uint32_t)dev[14] >> 4) == 1U)) ? 1U : 0U;
}

#define DEBOUNCE_MS 300U
/* Stock polls every 80 ms. Allow jitter, but restart after a missed poll. */
#define MAX_GAP_MS 120U

/*
 * Only qualifying packets reach this hook. Packet batches share a timestamp.
 * The stock energy and silence halfwords are local to this detector. Silence
 * and detector setup clear the start marker. Zero at wrap delays one poll.
 */
__attribute__((section(".text.patch"), noinline))
uint32_t smart_avrcp_on_energy(uint8_t *ctx, uint32_t now_ms) {
    uint16_t *start = (uint16_t *)(ctx + 2U);
    uint16_t *last = (uint16_t *)(ctx + 20U);
    if (*(volatile const uint32_t *)(APP_VAR_BASE + 636U) != 0U ||
        !avrcp_is_playing(ctx + 6U)) {
        *start = 0U;
        return DST_DRAIN;
    }

    if (!*start || (uint16_t)(now_ms - *last) > MAX_GAP_MS)
        *start = (uint16_t)now_ms;
    *last = (uint16_t)now_ms;
    return (uint16_t)(now_ms - *start) >= DEBOUNCE_MS ? DST_PREEMPT : DST_DRAIN;
}

/*
 * Hook at AVDTP sep->ops->start (0x06035cba), called by AVDTP_START (0x06034b04).
 * Returning 0 causes stock 0x06034b4c -> 0x06034b8c to reply AVDTP_START REJECT
 * with error code 0x13 (SEP_IN_USE), the sender decides how to route the rejected audio.
 *
 * Rejects AVDTP_START from Device B (mac = avdtp_conn - 8) when:
 *   1. An HFP/SCO call is active (Hard Call Shield), OR
 *   2. A different device (Device A) has active A2DP AND live AVRCP PLAYING == 1,
 *      while Device B does NOT have live AVRCP PLAYING == 1.
 *
 * When rejecting, clears bit 0x40 on avdtp_conn[156] that 0x06034b3e pre-set.
 */
__attribute__((section(".text.patch"), noinline))
uint32_t avdtp_start_allow(uint8_t *avdtp_conn) {
    const uint8_t *mac = avdtp_conn - 8U;

    /* 1. Hard Call Shield */
    if (*(volatile const uint32_t *)(APP_VAR_BASE + 636U) != 0U) {
        avdtp_conn[156] &= (uint8_t)~0x40U;
        return 0U;
    }

    /* A single device cannot simultaneously be PLAYING and not PLAYING.
     * No ROM memcmp is needed. Use the stock lookup for each MAC. */
    const uint8_t *active = *(const uint8_t * const *)(APP_VAR_BASE + 632U);
    if (active != (const uint8_t *)0 &&
        avrcp_is_playing(active) &&
        !avrcp_is_playing(mac)) {
        avdtp_conn[156] &= (uint8_t)~0x40U;
        return 0U;
    }

    return 1U;
}
