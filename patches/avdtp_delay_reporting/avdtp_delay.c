#include <stdint.h>

typedef void (*avdtp_send_cmd_fn)(void *avdtp, uint32_t sig_id, const uint8_t *buf, uint32_t len);
#define avdtp_send_cmd ((avdtp_send_cmd_fn)0x060345ceU)

/*
 * Hook 1: Called from FUN_0603480c (AVDTP GET_CAPABILITIES / GET_ALL_CAPABILITIES)
 *   len         = original capability bytes written by SEP callback
 *   payload_buf = capability buffer at sp + 10 (r6; 126 bytes available, pre-zeroed)
 *   all_caps    = 0 for GET_CAPABILITIES (0x02), non-zero for GET_ALL_CAPABILITIES (0x0C)
 *   out_len     = pointer to [sp + 4] (6th argument slot for FUN_060345a6)
 * Returns: AVDTP signal ID (0x02 or 0x0C) in r0.
 */
__attribute__((section(".text.patch"), noinline))
uint32_t avdtp_prepare_caps_resp(uint32_t len, uint8_t *payload_buf, uint32_t all_caps, uint32_t *out_len) {
    if (all_caps != 0U) {
        if (len <= 122U) {
            payload_buf[len] = 0x08U;      /* Service Category: Delay Reporting */
            payload_buf[len + 1U] = 0x00U; /* LOSC = 0 */
            len += 2U;
        }
        *out_len = len;
        return 0x0CU; /* AVDTP_GET_ALL_CAPABILITIES */
    }
    *out_len = len;
    return 0x02U; /* AVDTP_GET_CAPABILITIES */
}

/*
 * Hook 2: Called from FUN_06034882 after sending AVDTP SET_CONFIGURATION ACCEPT.
 *   avdtp   = AVDTP session pointer (r9)
 *   sep     = local SEP pointer (r7; sep[8]=flags, sep[10]=state, sep[11]=codec 0=SBC/2=AAC)
 *   payload = incoming SET_CONFIGURATION payload (r5; [0]=ACP_SEID, [1]=INT_SEID<<2, [2..]=TLVs)
 *   len     = incoming SET_CONFIGURATION payload length (r4)
 */
__attribute__((section(".text.patch"), noinline))
void avdtp_on_set_config_acc(uint8_t *avdtp, uint8_t *sep, const uint8_t *payload, uint32_t len) {
    /* Exact original post-ACCEPT state updates from 0x06034914..0x06034923 */
    sep[8] |= 0x02U;
    sep[10] = (uint8_t)((sep[10] & 0xF0U) | 0x01U);

    /* Only send AVDTP_DELAY_REPORT if host negotiated category 0x08 in SET_CONFIGURATION */
    uint32_t i = 2U;
    uint32_t has_dr = 0U;
    while (i + 1U < len) {
        uint8_t cat = payload[i];
        uint8_t losc = payload[i + 1U];
        if (cat == 0x08U) {
            has_dr = 1U;
            break;
        }
        i += 2U + (uint32_t)losc;
    }

    if (has_dr == 0U) {
        return;
    }

    /* JieLi's measured delay constants from FUN_06034ee2: 250.0ms (SBC) / 340.0ms (AAC) */
    uint16_t delay_0p1ms = (sep[11] == 0U) ? 2500U : 3400U;
    uint8_t dr_pkt[3];
    dr_pkt[0] = (uint8_t)(payload[1] & 0xFCU); /* Remote ACP SEID (host's INT SEID << 2) */
    dr_pkt[1] = (uint8_t)(delay_0p1ms >> 8);
    dr_pkt[2] = (uint8_t)(delay_0p1ms & 0xFFU);
    avdtp_send_cmd(avdtp, 0x0DU, dr_pkt, 3U);
}
