    .section .hook_smart_avrcp, "ax"
    .global _hook_smart_avrcp
_hook_smart_avrcp:
    /* Replaces 0x060116a2..0x060116af (14 bytes) in 1t2 energy detector (0x060115ba).
     * Entry: r5 = detect_ctx* (r5+2 = u16 energy_cnt, r5+6 = Device B MAC),
     *        r1 = stock energy threshold (40 AAC / 50 SBC / 70 other).
     * smart_avrcp_on_energy(r0=r5, r1=r1) returns exact continuation VA in r0
     * (0x06011762 drain, or 0x06011812 preempt); both immediately overwrite r0 on entry.
     */
    r0 = r5
    call smart_avrcp_on_energy
    goto r0
    nop
    nop
    nop

    .section .hook_no_auto_resume, "ax"
    .global _hook_no_auto_resume
_hook_no_auto_resume:
    /* Replaces entry 0x0601709e..0x0601709f (2 bytes) of save_interrupted_device_for_auto_resume().
     * Stock multipoint calls 0x06017018(Device A) to send AVRCP PAUSE, then 0x0601709e(Device A)
     * to arm a 7s timer that sends AVRCP PLAY (cmd 66 at 0x0602f484) back to Device A if Device B
     * pauses/stops. Returning immediately here preserves AVRCP PAUSE on switch while preventing
     * unwanted auto-resume when the user manually pauses Device B to take a break.
     */
    rts

    .section .hook_no_silence_escape, "ax"
    .global _hook_no_silence_escape
_hook_no_silence_escape:
    /* Replaces 0x0601175e..0x06011761 (4 bytes: `if (r1 > 33) goto 0x06011818`) in 0x060115ba.
     * In stock V0.30, 34 quiet/silent trailing frames (~0.7s) after a rejected notification
     * bypassed our AVRCP check at 0x060116a2, jumped to 0x06011818, called bt_cmd(dev, 66),
     * and closed the packet dropper (EVENT 36) letting Device B interrupt Device A.
     * NOPing this jump keeps non-AVRCP streams drained until Device B suspends A2DP
     * (which cleans up via 0x06016a66) or Device A stops (which switches via 0x06016a86).
     */
    nop
    nop
