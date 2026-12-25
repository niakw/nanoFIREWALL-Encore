ifndef PS5_PAYLOAD_SDK
    $(error PS5_PAYLOAD_SDK is undefined)
endif
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

BEARSSL_ROOT ?= $(CURDIR)/build-deps
BEARSSL_FLAGS := -I$(BEARSSL_ROOT)/bearssl/inc -I$(BEARSSL_ROOT)
BEARSSL_LIB := $(BEARSSL_ROOT)/ps5/libbearssl.a

BUILD_SHA := $(shell git rev-parse HEAD)
CFLAGS := -Wall -Wextra -Werror -O2 -std=gnu11

DIAGNOSTIC_ELF := nanofirewall-diagnostic.elf
CALIBRATION_ELF := nanofirewall-calibration.elf
RUNTIME_CANDIDATE_ELF := nanofirewall-runtime-candidate.elf
MUTATION_PROBE_ELF := nanofirewall-mutation-probe-locked.elf
IPFW_PROBE_ELF := nanofirewall-ipfw-probe.elf
IPFW_CONTROL_PROBE_ELF := nanofirewall-ipfw-control-probe-locked.elf

DIAGNOSTIC_SOURCES := src/diagnostic.c src/firmware.c src/policy.c src/controller.c \
	src/route_snapshot.c src/default_route_backend.c src/interface_trust.c \
	src/config.c src/interface_identity.c src/local_scope.c src/status_wire.c \
	src/verify_snapshot.c src/scope_builder.c src/interface_addresses.c \
	src/native_abi_gate.c src/environment_builder.c

RUNTIME_SOURCES := src/safeguard_state.c src/traffic_trace.c src/sce_net_dump_ps5.c src/kernel_trace_ps5.c src/active_base.c src/active_table.c src/reject_counters.c src/database_update.c src/native_https_ps5.c src/third_party/sha256/sha256.c src/custom_ip_cache.c src/local_dns_ps5.c src/local_dns_fallback_ps5.c src/custom_startup_resolver_ps5.c src/domain_ip_database.c src/policy_split.c src/runtime_log.c src/ipfw_probe.c src/runtime_main.c src/policy.c src/controller.c \
	src/route_snapshot.c src/default_route_backend.c src/interface_trust.c \
	src/config.c src/local_scope.c src/status_wire.c src/verify_snapshot.c \
	src/scope_builder.c src/interface_addresses.c src/environment_builder.c \
	src/native_abi_gate.c src/qualification_gate.c src/runtime_core.c \
	src/sony_adapter.c src/route_containment_ps5.c src/selective_route_ps5.c src/native_selective_route_ps5.c src/snapshot_prepare.c src/firmware.c \
	src/ps5_snapshot_source.c src/ps5_runtime_io.c src/rule_engine.c src/domain_list.c src/dynamic_ipset.c src/policy_file.c src/policy_materialize.c src/ipfw_plan.c src/ipfw_transaction.c src/ipfw_dump.c src/ipfw_encode_ps5.c src/ipfw_request_ps5.c src/ipfw_verify_ps5.c src/ipfw_qualification.c src/ipfw_backend_ps5.c src/ipfw_table_plan.c src/ipfw_table_wire_ps5.c src/packet_runtime.c src/dns_packet.c src/dns_observation.c src/filter_caps.c src/policy_requirements.c src/filter_runtime.c

all: $(DIAGNOSTIC_ELF) $(CALIBRATION_ELF) $(RUNTIME_CANDIDATE_ELF) $(MUTATION_PROBE_ELF) $(IPFW_PROBE_ELF) \
		$(IPFW_CONTROL_PROBE_ELF)

$(DIAGNOSTIC_ELF): $(DIAGNOSTIC_SOURCES)
	$(CC) $(CFLAGS) -o $@ $(DIAGNOSTIC_SOURCES)

$(CALIBRATION_ELF): src/calibration.c src/firmware.c
	$(CC) $(CFLAGS) -o $@ src/calibration.c src/firmware.c

EMBEDDED_ASSETS := build-embedded/bootstrap_assets.inc
BOOTSTRAP_SOURCES := src/install_resources.c src/standalone_bootstrap.c

$(EMBEDDED_ASSETS): FORCE
	python3 tools/embed_install_resources.py --output $@

$(RUNTIME_CANDIDATE_ELF): $(RUNTIME_SOURCES) $(BOOTSTRAP_SOURCES) $(EMBEDDED_ASSETS) src/install_resources.h src/official_domain_names.inc src/ps5_power_state.h $(BEARSSL_LIB) $(BEARSSL_ROOT)/github_trust.inc
	$(CC) $(CFLAGS) $(BEARSSL_FLAGS) -DNF_BUILD_SHA='"$(BUILD_SHA)"' -DNF_IPFW_PROBE_EMBEDDED -DNF_STANDALONE_BOOTSTRAP -Ibuild-embedded -pthread -o $@ $(RUNTIME_SOURCES) $(BOOTSTRAP_SOURCES) $(BEARSSL_LIB)

$(MUTATION_PROBE_ELF): src/mutation_probe.c src/mutation_probe_profile.c \
		src/route_snapshot.c src/firmware.c
	$(CC) $(CFLAGS) -o $@ src/mutation_probe.c src/mutation_probe_profile.c \
		src/route_snapshot.c src/firmware.c

$(IPFW_PROBE_ELF): src/ipfw_probe.c src/ipfw_dump.c
	$(CC) $(CFLAGS) -o $@ src/ipfw_probe.c src/ipfw_dump.c

$(IPFW_CONTROL_PROBE_ELF): src/ipfw_control_probe.c \
		src/ipfw_control_probe_profile.c src/ipfw_request_ps5.c \
		src/ipfw_encode_ps5.c src/ipfw_verify_ps5.c src/ipfw_dump.c \
		src/runtime_log.c src/firmware.c
	$(CC) $(CFLAGS) -o $@ src/ipfw_control_probe.c \
		src/ipfw_control_probe_profile.c src/ipfw_request_ps5.c \
		src/ipfw_encode_ps5.c src/ipfw_verify_ps5.c src/ipfw_dump.c \
		src/runtime_log.c src/firmware.c

clean:
	rm -f $(DIAGNOSTIC_ELF) $(CALIBRATION_ELF) \
		$(RUNTIME_CANDIDATE_ELF) $(MUTATION_PROBE_ELF) $(IPFW_PROBE_ELF)

FORCE:

.PHONY: all clean FORCE
