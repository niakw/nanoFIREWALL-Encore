#ifndef NANOFIREWALL_STATUS_WIRE_H
#define NANOFIREWALL_STATUS_WIRE_H

#include "controller.h"
#include <stddef.h>
#include <stdint.h>

#define NF_STATUS_WIRE_SIZE 64u
#define NF_STATUS_SCHEMA_VERSION 2u

typedef enum {
    NF_STATUS_POLICY_NONE = 0,
    NF_STATUS_POLICY_ROUTE_ISOLATION_V1 = 1,
    NF_STATUS_POLICY_PACKET_FILTER_V1 = 2,
    NF_STATUS_POLICY_NATIVE_SELECTIVE_V1 = 3
} nf_status_policy_kind;

typedef struct {
    uint64_t boot_sec;
    uint64_t boot_usec;
    uint32_t writer_pid;
    nf_controller_state state;
    nf_status_policy_kind policy_kind;
    uint64_t monotonic_ms;
    uint64_t sequence;
    uint32_t heartbeat_ms;
} nf_status_record;

typedef enum {
    NF_STATUS_OK = 0,
    NF_STATUS_BAD_SIZE,
    NF_STATUS_BAD_MAGIC,
    NF_STATUS_BAD_VERSION,
    NF_STATUS_BAD_CHECKSUM,
    NF_STATUS_BAD_RESERVED,
    NF_STATUS_BAD_BOOT_TIME,
    NF_STATUS_WRONG_BOOT,
    NF_STATUS_BAD_PID,
    NF_STATUS_DEAD_WRITER,
    NF_STATUS_BAD_STATE,
    NF_STATUS_BAD_POLICY_KIND,
    NF_STATUS_BAD_HEARTBEAT,
    NF_STATUS_BAD_SEQUENCE,
    NF_STATUS_REPLAYED_SEQUENCE,
    NF_STATUS_TIME_WENT_BACKWARDS,
    NF_STATUS_STALE
} nf_status_result;

typedef int (*nf_status_pid_alive_fn)(void *ctx, uint32_t pid);

nf_status_result nf_status_encode(const nf_status_record *record,
                                  uint8_t out[NF_STATUS_WIRE_SIZE]);

nf_status_result nf_status_decode(const uint8_t *wire, size_t length,
                                  nf_status_record *record);

nf_status_result nf_status_validate(
    const uint8_t *wire,
    size_t length,
    uint64_t current_boot_sec,
    uint64_t current_boot_usec,
    uint64_t current_monotonic_ms,
    uint64_t max_age_ms,
    uint64_t previous_sequence,
    nf_status_pid_alive_fn pid_alive,
    void *pid_ctx,
    nf_status_record *record);

const char *nf_status_result_name(nf_status_result result);

#endif
