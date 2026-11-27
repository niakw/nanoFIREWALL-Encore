#include "../src/status_wire.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint32_t alive_pid; } pid_ctx;
static int alive(void *opaque,uint32_t pid) {
    return ((pid_ctx*)opaque)->alive_pid==pid ? 1 : 0;
}
static nf_status_record sample(void) {
    nf_status_record r={
        .boot_sec=1700000000u,
        .boot_usec=123456u,
        .writer_pid=4242u,
        .state=NF_STATE_VERIFIED,
        .monotonic_ms=500000u,
        .sequence=99u,
        .heartbeat_ms=250u,
    };
    return r;
}

static void valid_same_boot_fresh_live_record_passes(void) {
    nf_status_record in=sample(), out={0};
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    pid_ctx p={4242};
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,500500,1000,0,
        alive,&p,&out)==NF_STATUS_OK);
    assert(out.state==NF_STATE_VERIFIED);
    assert(out.sequence==99);
}

static void old_boot_is_rejected_even_if_pid_is_reused(void) {
    nf_status_record in=sample();
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    pid_ctx p={4242};
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec+10,in.boot_usec,500100,1000,0,
        alive,&p,NULL)==NF_STATUS_WRONG_BOOT);
}

static void stale_or_dead_writer_is_rejected(void) {
    nf_status_record in=sample();
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    pid_ctx live={4242}, dead={7};
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,510000,1000,0,
        alive,&live,NULL)==NF_STATUS_STALE);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,500100,1000,0,
        alive,&dead,NULL)==NF_STATUS_DEAD_WRITER);
}

static void future_monotonic_record_is_rejected(void) {
    nf_status_record in=sample();
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    pid_ctx p={4242};
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,499999,1000,0,
        alive,&p,NULL)==NF_STATUS_TIME_WENT_BACKWARDS);
}

static void sequence_must_be_nonzero_and_strictly_newer(void) {
    nf_status_record in=sample(), out={0};
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    pid_ctx p={4242};

    in.sequence=0;
    assert(nf_status_encode(&in,wire)==NF_STATUS_BAD_SEQUENCE);

    in=sample();
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,500100,1000,99,
        alive,&p,&out)==NF_STATUS_REPLAYED_SEQUENCE);
    assert(nf_status_validate(
        wire,sizeof(wire),in.boot_sec,in.boot_usec,500100,1000,98,
        alive,&p,&out)==NF_STATUS_OK);
    assert(out.sequence==99);
}

static void single_byte_corruption_is_detected(void) {
    nf_status_record in=sample();
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    assert(nf_status_encode(&in,wire)==NF_STATUS_OK);
    for(size_t i=0;i<NF_STATUS_WIRE_SIZE;++i) {
        uint8_t copy[NF_STATUS_WIRE_SIZE];
        memcpy(copy,wire,sizeof(copy));
        copy[i]^=0x01;
        nf_status_record out;
        assert(nf_status_decode(copy,sizeof(copy),&out)!=NF_STATUS_OK);
    }
}

static void invalid_record_cannot_be_encoded(void) {
    nf_status_record r=sample();
    uint8_t wire[NF_STATUS_WIRE_SIZE];
    r.writer_pid=0;
    assert(nf_status_encode(&r,wire)==NF_STATUS_BAD_PID);
    r=sample(); r.boot_usec=1000000u;
    assert(nf_status_encode(&r,wire)==NF_STATUS_BAD_BOOT_TIME);
    r=sample(); r.heartbeat_ms=1;
    assert(nf_status_encode(&r,wire)==NF_STATUS_BAD_HEARTBEAT);
}

int main(void) {
    valid_same_boot_fresh_live_record_passes();
    old_boot_is_rejected_even_if_pid_is_reused();
    stale_or_dead_writer_is_rejected();
    future_monotonic_record_is_rejected();
    sequence_must_be_nonzero_and_strictly_newer();
    single_byte_corruption_is_detected();
    invalid_record_cannot_be_encoded();
    puts("nanoSuite firewall status wire tests: PASS");
    return 0;
}
