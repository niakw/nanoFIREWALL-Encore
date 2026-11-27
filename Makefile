ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined)
endif
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
CFLAGS := -Wall -Wextra -Werror -O2 -std=gnu11
all: nanofirewall-diagnostic.elf
nanofirewall-diagnostic.elf: src/diagnostic.c
	$(CC) $(CFLAGS) -o $@ $<
clean:
	rm -f nanofirewall-diagnostic.elf
.PHONY: all clean
