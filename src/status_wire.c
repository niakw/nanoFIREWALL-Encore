#include "status_wire.h"
#include <string.h>

enum {
    O_MAGIC = 0,
    O_VERSION = 4,
    O_SIZE = 6,
    O_BOOT_SEC = 8,
    O_BOOT_USEC = 16,
    O_PID = 24,
    O_STATE = 28,
    O_POLICY_KIND = 29,
    O_RESERVED16 = 30,
    O_MONO_MS = 32,
    O_SEQUENCE = 40,
    O_HEARTBEAT = 48,
    O_RESERVED = 52,
    O_CHECKSUM = 60,
};
static const uint8_t MAGIC[4] = {'N','F','S','1'};

static void put16(uint8_t *p, uint16_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8);
}
static void put32(uint8_t *p, uint32_t v) {
    for(unsigned i=0;i<4;++i) p[i]=(uint8_t)(v>>(i*8));
}
static void put64(uint8_t *p, uint64_t v) {
    for(unsigned i=0;i<8;++i) p[i]=(uint8_t)(v>>(i*8));
}
static uint16_t get16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1]<<8);
}
static uint32_t get32(const uint8_t *p) {
    uint32_t v=0; for(unsigned i=0;i<4;++i) v|=(uint32_t)p[i]<<(i*8); return v;
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v=0; for(unsigned i=0;i<8;++i) v|=(uint64_t)p[i]<<(i*8); return v;
}

static uint32_t crc32_bytes(const uint8_t *data, size_t len) {
    uint32_t crc=0xffffffffu;
    for(size_t i=0;i<len;++i) {
        crc^=data[i];
        for(unsigned b=0;b<8;++b)
            crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
    }
    return ~crc;
}

static int state_valid(nf_controller_state state) {
    return state>=NF_STATE_OBSERVE && state<=NF_STATE_DEGRADED;
}
static int policy_kind_valid(nf_status_policy_kind kind) {
    return kind==NF_STATUS_POLICY_NONE ||
           kind==NF_STATUS_POLICY_ROUTE_ISOLATION_V1 ||
           kind==NF_STATUS_POLICY_PACKET_FILTER_V1 ||
           kind==NF_STATUS_POLICY_NATIVE_SELECTIVE_V1;
}
static int state_policy_valid(nf_controller_state state,
                              nf_status_policy_kind kind) {
    if(!policy_kind_valid(kind)) return 0;
    if(state==NF_STATE_VERIFIED)
        return kind==NF_STATUS_POLICY_ROUTE_ISOLATION_V1 ||
               kind==NF_STATUS_POLICY_PACKET_FILTER_V1 ||
               kind==NF_STATUS_POLICY_NATIVE_SELECTIVE_V1;
    return 1;
}

nf_status_result nf_status_encode(const nf_status_record *record,
                                  uint8_t out[NF_STATUS_WIRE_SIZE]) {
    if(!record || !out) return NF_STATUS_BAD_SIZE;
    if(record->boot_sec==0 || record->boot_usec>=1000000u)
        return NF_STATUS_BAD_BOOT_TIME;
    if(record->writer_pid==0) return NF_STATUS_BAD_PID;
    if(!state_valid(record->state)) return NF_STATUS_BAD_STATE;
    if(!state_policy_valid(record->state,record->policy_kind))
        return NF_STATUS_BAD_POLICY_KIND;
    if(record->heartbeat_ms<50u || record->heartbeat_ms>5000u)
        return NF_STATUS_BAD_HEARTBEAT;
    if(record->sequence==0)
        return NF_STATUS_BAD_SEQUENCE;

    memset(out,0,NF_STATUS_WIRE_SIZE);
    memcpy(out+O_MAGIC,MAGIC,sizeof(MAGIC));
    put16(out+O_VERSION,NF_STATUS_SCHEMA_VERSION);
    put16(out+O_SIZE,NF_STATUS_WIRE_SIZE);
    put64(out+O_BOOT_SEC,record->boot_sec);
    put64(out+O_BOOT_USEC,record->boot_usec);
    put32(out+O_PID,record->writer_pid);
    out[O_STATE]=(uint8_t)record->state;
    out[O_POLICY_KIND]=(uint8_t)record->policy_kind;
    put64(out+O_MONO_MS,record->monotonic_ms);
    put64(out+O_SEQUENCE,record->sequence);
    put32(out+O_HEARTBEAT,record->heartbeat_ms);
    put32(out+O_CHECKSUM,crc32_bytes(out,O_CHECKSUM));
    return NF_STATUS_OK;
}

nf_status_result nf_status_decode(const uint8_t *wire, size_t length,
                                  nf_status_record *record) {
    if(!wire || !record || length!=NF_STATUS_WIRE_SIZE)
        return NF_STATUS_BAD_SIZE;
    if(memcmp(wire+O_MAGIC,MAGIC,sizeof(MAGIC))!=0)
        return NF_STATUS_BAD_MAGIC;
    if(get16(wire+O_VERSION)!=NF_STATUS_SCHEMA_VERSION ||
       get16(wire+O_SIZE)!=NF_STATUS_WIRE_SIZE)
        return NF_STATUS_BAD_VERSION;
    if(get32(wire+O_CHECKSUM)!=crc32_bytes(wire,O_CHECKSUM))
        return NF_STATUS_BAD_CHECKSUM;
    if(get16(wire+O_RESERVED16)!=0)
        return NF_STATUS_BAD_RESERVED;
    for(size_t i=O_RESERVED;i<O_CHECKSUM;++i)
        if(wire[i]!=0) return NF_STATUS_BAD_RESERVED;

    nf_status_record candidate={
        .boot_sec=get64(wire+O_BOOT_SEC),
        .boot_usec=get64(wire+O_BOOT_USEC),
        .writer_pid=get32(wire+O_PID),
        .state=(nf_controller_state)wire[O_STATE],
        .policy_kind=(nf_status_policy_kind)wire[O_POLICY_KIND],
        .monotonic_ms=get64(wire+O_MONO_MS),
        .sequence=get64(wire+O_SEQUENCE),
        .heartbeat_ms=get32(wire+O_HEARTBEAT),
    };
    if(candidate.boot_sec==0 || candidate.boot_usec>=1000000u)
        return NF_STATUS_BAD_BOOT_TIME;
    if(candidate.writer_pid==0) return NF_STATUS_BAD_PID;
    if(!state_valid(candidate.state)) return NF_STATUS_BAD_STATE;
    if(!state_policy_valid(candidate.state,candidate.policy_kind))
        return NF_STATUS_BAD_POLICY_KIND;
    if(candidate.heartbeat_ms<50u || candidate.heartbeat_ms>5000u)
        return NF_STATUS_BAD_HEARTBEAT;
    if(candidate.sequence==0)
        return NF_STATUS_BAD_SEQUENCE;

    *record=candidate;
    return NF_STATUS_OK;
}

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
    nf_status_record *record) {
    nf_status_record candidate;
    nf_status_result result=nf_status_decode(wire,length,&candidate);
    if(result!=NF_STATUS_OK) return result;

    if(candidate.boot_sec!=current_boot_sec ||
       candidate.boot_usec!=current_boot_usec)
        return NF_STATUS_WRONG_BOOT;
    if(candidate.monotonic_ms>current_monotonic_ms)
        return NF_STATUS_TIME_WENT_BACKWARDS;
    if(current_monotonic_ms-candidate.monotonic_ms>max_age_ms)
        return NF_STATUS_STALE;
    if(candidate.sequence<=previous_sequence)
        return NF_STATUS_REPLAYED_SEQUENCE;
    if(!pid_alive || pid_alive(pid_ctx,candidate.writer_pid)!=1)
        return NF_STATUS_DEAD_WRITER;

    if(record) *record=candidate;
    return NF_STATUS_OK;
}

const char *nf_status_result_name(nf_status_result result) {
    switch(result) {
    case NF_STATUS_OK:return "OK";
    case NF_STATUS_BAD_SIZE:return "BAD_SIZE";
    case NF_STATUS_BAD_MAGIC:return "BAD_MAGIC";
    case NF_STATUS_BAD_VERSION:return "BAD_VERSION";
    case NF_STATUS_BAD_CHECKSUM:return "BAD_CHECKSUM";
    case NF_STATUS_BAD_RESERVED:return "BAD_RESERVED";
    case NF_STATUS_BAD_BOOT_TIME:return "BAD_BOOT_TIME";
    case NF_STATUS_WRONG_BOOT:return "WRONG_BOOT";
    case NF_STATUS_BAD_PID:return "BAD_PID";
    case NF_STATUS_DEAD_WRITER:return "DEAD_WRITER";
    case NF_STATUS_BAD_STATE:return "BAD_STATE";
    case NF_STATUS_BAD_POLICY_KIND:return "BAD_POLICY_KIND";
    case NF_STATUS_BAD_HEARTBEAT:return "BAD_HEARTBEAT";
    case NF_STATUS_BAD_SEQUENCE:return "BAD_SEQUENCE";
    case NF_STATUS_REPLAYED_SEQUENCE:return "REPLAYED_SEQUENCE";
    case NF_STATUS_TIME_WENT_BACKWARDS:return "TIME_WENT_BACKWARDS";
    case NF_STATUS_STALE:return "STALE";
    default:return "UNKNOWN";
    }
}
