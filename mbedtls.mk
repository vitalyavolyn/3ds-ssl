# make -f mbedtls.mk -> build/libmbedtls.a with config/mbedtls_config_3ds.h
include $(DEVKITARM)/base_tools

MBEDTLS  := third_party/mbedtls
OBJS     := $(patsubst $(MBEDTLS)/library/%.c,build/mbedtls/%.o,$(wildcard $(MBEDTLS)/library/*.c))
CPPFLAGS := -D__3DS__ -I$(MBEDTLS)/include -Iconfig -DMBEDTLS_CONFIG_FILE='"mbedtls_config_3ds.h"'
CFLAGS   := -march=armv6k -mtune=mpcore -mfloat-abi=hard -mtp=soft -marm -O2 -Wall \
            -ffunction-sections -fdata-sections -mword-relocations

build/libmbedtls.a: $(OBJS)
	@rm -f $@
	@$(AR) rcs $@ $^

build/mbedtls/%.o: $(MBEDTLS)/library/%.c config/mbedtls_config_3ds.h
	@mkdir -p $(dir $@)
	@echo $(notdir $<)
	@$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
