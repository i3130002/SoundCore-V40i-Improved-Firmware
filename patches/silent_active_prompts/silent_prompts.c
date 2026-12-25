#include <stdint.h>

typedef uint32_t (*u32_void_fn)(void);
typedef uint8_t *(*bt_find_dev_fn)(const uint8_t *mac);
#define tone_stock_busy_check ((u32_void_fn)0x06013554U)
#define bt_find_dev_by_mac    ((bt_find_dev_fn)0x060114b6U)

#define APP_VAR_BASE    0x00146600U
#define DST_PLAY_TONE   0x06015f5eU
#define DST_DEFER_RETRY 0x0601603cU
#define DST_SILENT_SKIP 0x060160baU

/*
 * Hook in tws_play_tone_list_sync (0x06015f2a) replacing 0x06015f4e..0x06015f5d (16 bytes).
 *   tone_type = r7 (32 = status/connect/disconnect/pairing/vol/low-bat tones; 96 = incoming call ring)
 *   file_list = r4 (char **; file_list[0] = prompt filename, e.g. "tone_en/bt_conn.*")
 *
 * Suppresses chimes when:
 *   - An HFP/SCO call is active (APP_VAR[636] != 0), OR
 *   - An A2DP stream is open AND its device is NOT explicitly AVRCP PAUSED (2) / STOPPED (5)
 *     (eliminates the ~15-20s Chrome/PipeWire A2DP suspend linger after pressing Pause!).
 *
 * Returns exact continuation address for `goto r0`:
 *   0x06015f5e -> play tone normally
 *   0x0601603c -> stock defer/retry in 200ms
 *   0x060160ba -> silently skip tone & cleanly invoke caller callback with event=10
 */
__attribute__((section(".text.patch"), noinline))
uint32_t silent_prompts_check(uint32_t tone_type, const char *const *file_list) {
    /* Incoming call ringtones (96) and non-status tones always behave identically to stock. */
    if (tone_type != 32U) {
        return DST_PLAY_TONE;
    }

    uint32_t esco_active = *(volatile const uint32_t *)(APP_VAR_BASE + 636U);
    uint32_t a2dp_ptr = *(volatile const uint32_t *)(APP_VAR_BASE + 632U);
    uint32_t a2dp_active = 0U;

    if (a2dp_ptr != 0U && *(volatile const uint32_t *)(a2dp_ptr + 12U) != 0U) {
        /* a2dp_ptr[0..5] is the active A2DP device's 6-byte MAC (verified at 0x06016758). */
        const uint8_t *dev = bt_find_dev_by_mac((const uint8_t *)a2dp_ptr);
        uint32_t st = (dev != (const uint8_t *)0) ? ((uint32_t)dev[14] >> 4) : 0U;
        /* Suppress if AVRCP PLAYING (1) or unknown (0); allow immediately once PAUSED (2) / STOPPED (5). */
        if (st <= 1U) {
            a2dp_active = 1U;
        }
    }

    if ((esco_active != 0U) || (a2dp_active != 0U)) {
        /* Still allow "tone_en/FindMe.*" so lost earbuds can be paged even if media is playing. */
        const char *fname = (file_list != 0) ? file_list[0] : (const char *)0;
        if (fname != 0) {
            if (fname[0] == 't' && fname[7] == '/' && fname[8] == 'F') {
                goto stock_checks;
            }
        }
        return DST_SILENT_SKIP;
    }

stock_checks:
    /* Exact original stock deferral checks from 0x06015f52..0x06015f5c */
    if (tone_stock_busy_check() != 0U) {
        return DST_DEFER_RETRY;
    }
    if (*(volatile const uint8_t *)(APP_VAR_BASE + 71U) != 0U) {
        return DST_DEFER_RETRY;
    }
    return DST_PLAY_TONE;
}
