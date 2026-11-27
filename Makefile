ifndef PS5_PAYLOAD_SDK
    $(error PS5_PAYLOAD_SDK is undefined)
endif
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

CFLAGS := -Wall -Wextra -Werror -O2 -std=gnu11
ELF := nanofirewall-diagnostic.elf
CALIBRATION_ELF := nanofirewall-calibration.elf
SOURCES := src/diagnostic.c src/policy.c src/controller.c src/route_snapshot.c src/default_route_backend.c src/interface_trust.c src/config.c src/interface_identity.c src/local_scope.c src/status_wire.c src/verify_snapshot.c src/scope_builder.c src/interface_addresses.c src/native_abi_gate.c src/environment_builder.c

all: $(ELF) $(CALIBRATION_ELF)

$(ELF): $(SOURCES) src/policy.h src/controller.h src/route_snapshot.h src/default_route_backend.h src/interface_trust.h src/config.h src/interface_identity.h src/local_scope.h src/status_wire.h src/verify_snapshot.h src/scope_builder.h src/interface_addresses.h src/native_abi_gate.h src/environment_builder.h
	$(CC) $(CFLAGS) -o $@ $(SOURCES)

$(CALIBRATION_ELF): src/calibration.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(ELF) $(CALIBRATION_ELF)

.PHONY: all clean
