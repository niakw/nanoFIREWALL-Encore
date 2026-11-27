#include "../src/interface_identity.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void names_resolve_to_route_indices_and_native_ids(void) {
    nf_config config;
    nf_config_defaults(&config);
    config.mode=NF_MODE_STRICT;
    strcpy(config.trusted_interfaces[0],"eth0");
    config.trusted_interface_count=1;

    nf_interface_identity ids[]={
        {"lo0",0,2,1},
        {"eth0",1,7,1},
        {"wlan0",4,11,1},
    };
    uint32_t route_ids[4]={0};
    size_t count=0;
    assert(nf_resolve_trusted_route_ifindices(
        &config,ids,3,route_ids,4,&count)==NF_IDENTITY_OK);
    assert(count==1 && route_ids[0]==7);

    uint32_t native=999;
    assert(nf_route_ifindex_to_native_id(ids,3,7,&native)==NF_IDENTITY_OK);
    assert(native==1);
}

static void route_ifindex_zero_is_rejected_but_native_zero_is_valid(void) {
    nf_interface_identity bad_route[]={{"eth0",4,0,1}};
    assert(nf_identity_validate(bad_route,1)==NF_IDENTITY_BAD_ROUTE_IFINDEX);

    nf_interface_identity native_zero[]={{"lo0",0,2,1}};
    assert(nf_identity_validate(native_zero,1)==NF_IDENTITY_OK);
    uint32_t native=99;
    assert(nf_route_ifindex_to_native_id(native_zero,1,2,&native)==NF_IDENTITY_OK);
    assert(native==0);
}

static void every_namespace_collision_is_rejected(void) {
    nf_interface_identity dup_name[]={{"eth0",1,7,1},{"eth0",4,11,1}};
    assert(nf_identity_validate(dup_name,2)==NF_IDENTITY_DUPLICATE_NAME);

    nf_interface_identity dup_native[]={{"eth0",1,7,1},{"wlan0",1,11,1}};
    assert(nf_identity_validate(dup_native,2)==NF_IDENTITY_DUPLICATE_NATIVE_ID);

    nf_interface_identity dup_route[]={{"eth0",1,7,1},{"wlan0",4,7,1}};
    assert(nf_identity_validate(dup_route,2)==NF_IDENTITY_DUPLICATE_ROUTE_IFINDEX);
}

static void unknown_trusted_name_or_route_fails_closed(void) {
    nf_config config;
    nf_config_defaults(&config);
    config.mode=NF_MODE_STRICT;
    strcpy(config.trusted_interfaces[0],"gbe0");
    config.trusted_interface_count=1;

    nf_interface_identity ids[]={{"eth0",1,7,1}};
    uint32_t out[4]; size_t count=0;
    assert(nf_resolve_trusted_route_ifindices(
        &config,ids,1,out,4,&count)==NF_IDENTITY_TRUSTED_NAME_NOT_FOUND);
    assert(count==0);

    uint32_t native;
    assert(nf_route_ifindex_to_native_id(ids,1,99,&native)==
           NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND);
}

static void absent_records_do_not_create_identity(void) {
    nf_interface_identity ids[]={{"eth0",1,7,0},{"wlan0",4,11,1}};
    assert(nf_identity_validate(ids,2)==NF_IDENTITY_OK);
    uint32_t native;
    assert(nf_route_ifindex_to_native_id(ids,2,7,&native)==
           NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND);
}

int main(void) {
    names_resolve_to_route_indices_and_native_ids();
    route_ifindex_zero_is_rejected_but_native_zero_is_valid();
    every_namespace_collision_is_rejected();
    unknown_trusted_name_or_route_fails_closed();
    absent_records_do_not_create_identity();
    puts("interface identity tests: PASS");
    return 0;
}
