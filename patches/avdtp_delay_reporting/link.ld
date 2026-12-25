ENTRY(avdtp_prepare_caps_resp)
PROVIDE(fun_06034948 = 0x06034948);
SECTIONS
{
    .hook1 0x06034848 : { *(.hook1) }
    .hook2 0x06034914 : { *(.hook2) }
    .patch 0x060cadf4 : {
        *(.text.patch)
        *(.text*)
        *(.rodata*)
    }
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
