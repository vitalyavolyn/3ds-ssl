# make OSS=path/to/original/oss.cro.lex -> oss.cro.lex for /luma/titles/<browser>/romfs/
include $(DEVKITARM)/base_tools

OSS    ?= ../re/oss.cro.lex
CFLAGS := -march=armv6k -marm -mfloat-abi=soft -Os -fPIE -ffreestanding -fno-builtin -nostdlib -Wall

oss.cro.lex: hook.bin $(OSS)
	python3 ../tools/patch_oss.py $(OSS) hook.bin \
		0x$$($(PREFIX)nm hook.elf | awk '/ hook_close$$/ {print $$1}') $@

hook.bin: hook.elf
	$(OBJCOPY) -O binary $< $@
	@$(PREFIX)readelf -r $< | grep -q R_ARM_ABS && { echo "absolute relocation in hook code"; exit 1; } || true

hook.elf: hook.c hook.ld
	$(CC) $(CFLAGS) -T hook.ld -Wl,--emit-relocs,-e,0,--no-warn-rwx-segments $< -o $@

clean:
	rm -f hook.elf hook.bin oss.cro.lex
