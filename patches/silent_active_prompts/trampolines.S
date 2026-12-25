    .section .hook_silent_prompts, "ax"
    .global _hook_silent_prompts
_hook_silent_prompts:
    /* Replaces 0x06015f4e..0x06015f5d (16 bytes) in tws_play_tone_list_sync (0x06015f2a).
     * Entry: r7 = tone_type (32 or 96), r4 = file_list (char **).
     * silent_prompts_check(r0=r7, r1=r4) returns exact continuation VA in r0
     * (0x06015f5e play, 0x0601603c defer, or 0x060160ba silent skip); all 3 overwrite r0 on entry.
     */
    r0 = r7
    r1 = r4
    call silent_prompts_check
    goto r0
    nop
    nop
    nop
