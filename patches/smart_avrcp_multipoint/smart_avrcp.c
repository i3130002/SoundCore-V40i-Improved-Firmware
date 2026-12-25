#include <stdint.h>

typedef uint8_t *(*bt_find_dev_fn)(const uint8_t *mac);
#define bt_find_dev_by_mac ((bt_find_dev_fn)0x060114b6U)

#define APP_VAR_BASE  0x00146600U
#define DST_DRAIN     0x06011762U
#define DST_PREEMPT   0x06011812U

/*
 * Hook in 1t2 A2DP energy/preemption detector (0x060115ba) replacing 0x060116a2..0x060116af (14 bytes).
 *   ctx          = r5 (detect struct: ctx+2 = u16 energy_cnt, ctx+6 = Device B 6-byte MAC)
 *   stock_thresh = r1 (40 for AAC, 50 for SBC, 70 for codec 6/7)
 *
 * Pure Smart AVRCP + Hard Call Shield:
 *   1. If an HFP/SCO call is active (APP_VAR[636] != 0), NEVER preempt A2DP.
 *   2. Look up Device B's live AVRCP playback status in dev[14] >> 4
 *      (populated by stock 0x06030ac0 on AVRCP EVENT_PLAYBACK_STATUS_CHANGED):
 *      - 1 = PLAYING -> intentional media playback on Phone OR Laptop; debounce ~15 frames (~300ms) then switch!
 *      - != 1        -> notification chime / system ping / non-AVRCP sound; reset counter & NEVER interrupt Device A!
 *
 * Returns exact continuation VA for `goto r0` (both targets immediately overwrite r0):
 *   0x06011762 -> do NOT preempt (drain packet & keep Device A uninterrupted)
 *   0x06011812 -> preempt Device A and switch cleanly to Device B
 */
__attribute__((section(".text.patch"), noinline))
uint32_t smart_avrcp_on_energy(uint8_t *ctx, uint32_t stock_thresh) {
    volatile uint16_t *energy_cnt = (volatile uint16_t *)(ctx + 2U);

    /* 1. Hard Call Shield: never allow A2DP preemption while an HFP/SCO call is active */
    if (*(volatile const uint32_t *)(APP_VAR_BASE + 636U) != 0U) {
        *energy_cnt = 0U;
        return DST_DRAIN;
    }

    /* 2. Pure Smart AVRCP check: require live AVRCP PLAYBACK_STATUS == PLAYING (1) */
    const uint8_t *dev = bt_find_dev_by_mac(ctx + 6U);
    uint32_t avrcp_state = (dev != (const uint8_t *)0) ? ((uint32_t)dev[14] >> 4) : 0U;
    if (avrcp_state != 1U) {
        *energy_cnt = 0U;
        return DST_DRAIN;
    }

    /* 3. Intentional media playback confirmed via AVRCP: quick 15-frame (~300ms) debounce */
    uint16_t cnt = (uint16_t)(*energy_cnt + 1U);
    *energy_cnt = cnt;
    uint32_t thresh = (stock_thresh < 15U) ? stock_thresh : 15U;
    return ((uint32_t)cnt >= thresh) ? DST_PREEMPT : DST_DRAIN;
}
