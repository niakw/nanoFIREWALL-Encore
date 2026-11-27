#include "../src/policy_requirements.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static nf_filter_backend_caps packet_caps(void) {
    return (nf_filter_backend_caps){
        NF_FILTER_CAP_INBOUND | NF_FILTER_CAP_OUTBOUND |
        NF_FILTER_CAP_IPV4 | NF_FILTER_CAP_IPV6 |
        NF_FILTER_CAP_PROTOCOL | NF_FILTER_CAP_PORTS |
        NF_FILTER_CAP_PREFIX | NF_FILTER_CAP_INTERFACE |
        NF_FILTER_CAP_ORDERED_RULES |
        NF_FILTER_CAP_DEFAULT_ALLOW | NF_FILTER_CAP_DEFAULT_DENY
    };
}

static nf_firewall_policy parse(const char *text) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_OK);
    return p;
}

static void exact_allow_domain_requires_dynamic_set(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"
        "[allowlist]\ndomain=google.com\n");
    nf_filter_backend_caps caps=packet_caps();
    assert(nf_policy_requirements_check(&p,&caps,0)==
           NF_POLICY_REQ_DNS_COMPANION_REQUIRED);
    assert(nf_policy_requirements_check(&p,&caps,1)==
           NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED);
    caps.capabilities|=NF_FILTER_CAP_DYNAMIC_DNS_SET;
    assert(nf_policy_requirements_check(&p,&caps,1)==NF_POLICY_REQ_OK);
    nf_firewall_policy_free(&p);
}

static void wildcard_allow_domain_requires_observation(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"
        "[allowlist]\ndomain=*.google.com\n");
    nf_filter_backend_caps caps=packet_caps();
    caps.capabilities|=NF_FILTER_CAP_DYNAMIC_DNS_SET;
    assert(nf_policy_requirements_check(&p,&caps,1)==
           NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED);
    caps.capabilities|=NF_FILTER_CAP_DNS_OBSERVATION;
    assert(nf_policy_requirements_check(&p,&caps,1)==NF_POLICY_REQ_OK);
    nf_firewall_policy_free(&p);
}

static void nanodns_mirror_requires_live_companion(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "companion_dns_profile=nanodns4096\n"
        "[denylist]\ndomain=*playstation*\n");
    nf_filter_backend_caps caps=packet_caps();
    assert(nf_policy_requirements_check(&p,&caps,0)==
           NF_POLICY_REQ_DNS_COMPANION_REQUIRED);
    assert(nf_policy_requirements_check(&p,&caps,1)==
           NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED);
    caps.capabilities|=NF_FILTER_CAP_DYNAMIC_DNS_SET;
    assert(nf_policy_requirements_check(&p,&caps,1)==
           NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED);
    caps.capabilities|=NF_FILTER_CAP_DNS_OBSERVATION;
    assert(nf_policy_requirements_check(&p,&caps,1)==NF_POLICY_REQ_OK);
    nf_firewall_policy_free(&p);
}

static void inline_deny_domain_without_companion_is_rejected(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=sony.com\n");
    nf_filter_backend_caps caps=packet_caps();
    assert(nf_policy_requirements_check(&p,&caps,0)==
           NF_POLICY_REQ_INLINE_DENY_DOMAIN_UNSUPPORTED);
    nf_firewall_policy_free(&p);
}

int main(void) {
    exact_allow_domain_requires_dynamic_set();
    wildcard_allow_domain_requires_observation();
    nanodns_mirror_requires_live_companion();
    inline_deny_domain_without_companion_is_rejected();
    puts("policy requirement tests: PASS");
    return 0;
}
