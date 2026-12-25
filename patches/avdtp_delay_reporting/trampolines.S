    .section .hook1, "ax"
    .global _hook1
_hook1:
    /* Replaces 0x06034848..0x06034853 (12 bytes) in FUN_0603480c.
     * Entry: r0 = cap len, r5 = all_caps, r6 = sp + 10 (payload buf).
     * Calls C function avdtp_prepare_caps_resp(r0=len, r1=r6, r2=r5, r3=sp+4)
     * which writes updated len to [sp+4] and returns sig_id (2 or 12) in r0.
     * Falls directly into untouched stock 0x06034854: r1=sp+8; r3=2; goto 0x06034874!
     */
    r1 = r6
    r2 = r5
    r3 = sp + 4
    call avdtp_prepare_caps_resp
    nop

    .section .hook2, "ax"
    .global _hook2
_hook2:
    /* Replaces 0x06034914..0x06034925 (18 bytes) in FUN_06034882.
     * Entry (right after SET_CONFIGURATION ACCEPT sent by FUN_060345a6):
     *   r9 = avdtp, r7 = sep, r5 = incoming payload, r4 = payload len.
     * Calls C function avdtp_on_set_config_acc(r0=r9, r1=r7, r2=r5, r3=r4)
     * then jumps directly to untouched stock epilogue at 0x06034948!
     */
    r0 = r9
    r1 = r7
    r2 = r5
    r3 = r4
    call avdtp_on_set_config_acc
    goto fun_06034948
    nop
