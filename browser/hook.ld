SECTIONS
{
    . = 0;
    .text : { *(.text.entry) *(.text .text.*) *(.rodata .rodata.*) }
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.attributes) *(.comment) }
}
