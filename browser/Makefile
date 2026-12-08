# make OSS=path/to/original/oss.cro.lex (new 3ds) or oss.cro (old 3ds) -> patched file of the same name
# patch_oss.py picks the hook that matches the file
include $(DEVKITARM)/base_tools

OSS    ?= ../re/oss.cro.lex
OUT    := $(notdir $(OSS))
CFLAGS := -march=armv6k -marm -mfloat-abi=soft -Os -fPIE -ffreestanding -fno-builtin -nostdlib -Wall

$(OUT): hook_skater.bin hook_spider.bin $(OSS)
	python3 ../tools/patch_oss.py $(OSS) hook_skater.bin hook_spider.bin $@

hook_%.bin: hook_%.elf
	$(OBJCOPY) -O binary $< $@
	@$(PREFIX)readelf -r $< | grep -q R_ARM_ABS && { echo "absolute relocation in hook code"; exit 1; } || true

hook_skater.elf: hook.c hook.ld
	$(CC) $(CFLAGS) -T hook.ld -Wl,--emit-relocs,-e,0,--no-warn-rwx-segments $< -o $@

hook_spider.elf: hook.c hook.ld
	$(CC) $(CFLAGS) -DSPIDER -T hook.ld -Wl,--emit-relocs,-e,0,--no-warn-rwx-segments $< -o $@

clean:
	rm -f *.elf *.bin oss.cro oss.cro.lex
