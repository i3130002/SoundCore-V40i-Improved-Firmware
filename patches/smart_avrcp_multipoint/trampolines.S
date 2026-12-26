    .section .hook_smart_avrcp, "ax"
    .global _hook_smart_avrcp
_hook_smart_avrcp:
    /* The stock millisecond clock returns the 10 ms tick count times ten.
     * Pass the detector and time, then resume at drain or preempt. */
    call stock_millis
    r1 = r0
    r0 = r5
    call smart_avrcp_on_energy
    goto r0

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
    /* A quiet packet cancels the window instead of forcing a switch. */
    r0 = 0
    h[r5+2] = r0

    .section .hook_defer_play, "ax"
    .global _hook_defer_play
_hook_defer_play:
    /* Event 40/68, different MAC and an existing A2DP stream. Leave
     * handover to the packet detector. Retain the idle and same-MAC paths. */
    goto stock_play_done
    nop

    .section .hook_competing_start, "ax"
    .global _hook_competing_start
_hook_competing_start:
    /* Competing event 54. Skip the immediate switch and use the stock
     * command-2 sender before entering the lock. Both buds receive B. */
    goto stock_send_competing
    nop

    .section .hook_tws_detector, "ax"
    .global _hook_tws_detector
_hook_tws_detector:
    /* CMD 2 normally starts a packet dropper. Keep its MAC cleanup and
     * use the mode-2 detector on both peers. Only the primary polls. */
    r1 = 2
    r0 = r5
    call _open_detector

    .section .text.patch, "ax"
_open_detector:
    r2 = 1
    goto stock_open_detector

    .section .hook_confirmed_media, "ax"
    .global _hook_confirmed_media
_hook_confirmed_media:
    /* The detector released the packet and stopped its timer. Snapshot A in
     * the event buffer. If A has gone, take the other stock event-36 exit. */
    r0 = sp + 16
    call stock_active_mac
    if (r0 == 0) goto _release_media
    r0 = r8
    call stock_is_active
    r1 = r8
    goto _confirmed_media
_release_media:
    goto stock_release_media

    .section .text.patch, "ax"
_confirmed_media:
    /* r8 points to B. The stock handover sends TWS commands 2 and 5 and
     * pauses A. Release normally instead if B has already become active. */
    if (r0 != 0) goto _already_active
    r0 = sp + 16
    call stock_handover
    goto stock_detector_done
_already_active:
    goto stock_release_media

    .section .hook_detector_init, "ax"
    .global _hook_detector_init
_hook_detector_init:
    /* Clear a reused detector before registering the periodic timer. */
    r0 = 0
    h[r5+2] = r0
    r0 = r5
    call _start_detector_timer

    .section .text.patch, "ax"
_start_detector_timer:
    r2 = 80
    goto stock_timer_add

    .section .hook_avdtp_start_reject, "ax"
    .global _hook_avdtp_start_reject
_hook_avdtp_start_reject:
    /* Stock already saved rets/r7-r4 and loaded r5 (connection) and r4
     * (MAC). Redirect just its call, replaying it only on acceptance. */
    goto _avdtp_start_trampoline

    .section .text.patch, "ax"
    .global _avdtp_start_trampoline
_avdtp_start_trampoline:
    r0 = r5
    call avdtp_start_allow
    if (r0 == 0) goto _avdtp_start_reject_ret
    call stock_060315fa
    goto stock_06035cc6
_avdtp_start_reject_ret:
    {pc, r7-r4} = [sp++]
