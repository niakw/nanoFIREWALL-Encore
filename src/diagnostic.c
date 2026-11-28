/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "route_snapshot.h"
#include "interface_addresses.h"
#include "firmware.h"
#include "scope_builder.h"

#include <ps5/kernel.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/route.h>
#include <net/if.h>
#include <netinet/in.h>
#include <ifaddrs.h>
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_ROUTE_SNAPSHOT_BYTES (1024u * 1024u)
#define MAX_ROUTE_RECORDS 4096u
#define MAX_INTERFACE_ADDRESS_RECORDS 128u

static void inventory(const char *module, const char *const *names, size_t count) {
    void *handle = dlopen(module, RTLD_LAZY | RTLD_LOCAL);
    printf("module=%s load=%s\n", module, handle ? "available" : "unresolved");
    if (!handle) return;
    for (size_t i = 0; i < count; ++i) {
        void *symbol = dlsym(handle, names[i]);
        printf("symbol=%s lookup=%s\n", names[i], symbol ? "resolved" : "unresolved");
    }
    dlclose(handle);
}

static void native_default_route_contract(void) {
    static const char *const required[] = {
        "sceNetConfigGetDefaultRoute",
        "sceNetConfigDelDefaultRoute",
        "sceNetConfigSetDefaultRoute",
        "sceNetConfigGetDefaultRoute6",
        "sceNetConfigDelDefaultRoute6",
        "sceNetConfigSetDefaultRoute6",
    };
    void *handle = dlopen("libSceNet.sprx", RTLD_LAZY | RTLD_LOCAL);
    if (!handle) {
        puts("native_default_route_contract=incomplete reason=module-unresolved");
        return;
    }
    size_t resolved = 0;
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
        if (dlsym(handle, required[i]))
            ++resolved;
    printf("native_default_route_contract=%s resolved=%zu required=%zu calls=0\n",
           resolved == sizeof(required) / sizeof(required[0]) ?
           "complete" : "incomplete",
           resolved, sizeof(required) / sizeof(required[0]));
    dlclose(handle);
}

static void interface_summary(void) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) {
        printf("interfaces=unavailable errno=%d\n", errno);
        return;
    }

    char seen[32][IF_NAMESIZE];
    size_t seen_count = 0;

    for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !*ifa->ifa_name)
            continue;

        int duplicate = 0;
        for (size_t i = 0; i < seen_count; ++i) {
            if (strncmp(seen[i], ifa->ifa_name, IF_NAMESIZE) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        if (seen_count >= sizeof(seen) / sizeof(seen[0])) {
            puts("interfaces=truncated reason=too-many-names");
            break;
        }

        size_t name_len = strnlen(ifa->ifa_name, IF_NAMESIZE);
        if (name_len == 0 || name_len >= IF_NAMESIZE) {
            puts("interface=skipped reason=invalid-name");
            continue;
        }

        memcpy(seen[seen_count], ifa->ifa_name, name_len);
        seen[seen_count][name_len] = '\0';
        ++seen_count;

        unsigned int index = if_nametoindex(ifa->ifa_name);
        unsigned int flags = ifa->ifa_flags;
        printf("interface name=%s index=%u up=%u loopback=%u point_to_point=%u\n",
               ifa->ifa_name, index,
               (flags & IFF_UP) != 0,
               (flags & IFF_LOOPBACK) != 0,
               (flags & IFF_POINTOPOINT) != 0);
    }

    printf("interfaces_count=%zu addresses_logged=0\n", seen_count);
    freeifaddrs(list);
}


static void interface_address_evidence_summary(void) {
    nf_interface_address_record records[MAX_INTERFACE_ADDRESS_RECORDS];
    size_t count = 0;
    nf_address_result result = nf_collect_interface_address_records(
        records, MAX_INTERFACE_ADDRESS_RECORDS, &count);
    if (result == NF_ADDR_OK) {
        size_t ipv4 = 0, ipv6 = 0;
        for (size_t i = 0; i < count; ++i) {
            if (records[i].family == NF_AF_IPV4) ++ipv4;
            else if (records[i].family == NF_AF_IPV6) ++ipv6;
        }
        printf("interface_address_evidence=OK records=%zu ipv4=%zu ipv6=%zu addresses_logged=0\n",
               count, ipv4, ipv6);
    } else {
        printf("interface_address_evidence=%s records=0 addresses_logged=0\n",
               nf_address_result_name(result));
    }
}

static nf_route_wire_layout native_route_layout(void) {
    nf_route_wire_layout l = {
        .header_size = sizeof(struct rt_msghdr),
        .off_msglen = offsetof(struct rt_msghdr, rtm_msglen),
        .off_version = offsetof(struct rt_msghdr, rtm_version),
        .off_type = offsetof(struct rt_msghdr, rtm_type),
        .off_index = offsetof(struct rt_msghdr, rtm_index),
        .off_flags = offsetof(struct rt_msghdr, rtm_flags),
        .off_addrs = offsetof(struct rt_msghdr, rtm_addrs),
        .sockaddr_align = sizeof(long),
        .version = RTM_VERSION,
        .type_get = RTM_GET,
        .af_ipv4 = AF_INET,
        .af_ipv6 = AF_INET6,
        .rta_dst = RTA_DST,
        .rta_gateway = RTA_GATEWAY,
        .rta_netmask = RTA_NETMASK,
        .rta_known_mask = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_GENMASK |
                          RTA_IFP | RTA_IFA | RTA_AUTHOR | RTA_BRD,
        .rtf_gateway = RTF_GATEWAY,
        .ipv4_addr_offset = offsetof(struct sockaddr_in, sin_addr),
        .ipv6_addr_offset = offsetof(struct sockaddr_in6, sin6_addr),
        .rtf_host = RTF_HOST,
        .rtf_lldata = RTF_LLDATA,
        .af_link = AF_LINK,
    };
    return l;
}

static int routing_domain_count(void) {
    int fibs = 0;
    size_t size = sizeof(fibs);
    if (sysctlbyname("net.fibs", &fibs, &size, NULL, 0) != 0 ||
        size != sizeof(fibs) || fibs < 1) {
        printf("routing_domains=unknown errno=%d strict_eligible=0\n", errno);
        return -1;
    }
    printf("routing_domains=%d strict_eligible=%u\n", fibs, fibs == 1);
    return fibs;
}

static void route_summary(int family, const char *name, int fib) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0, fib};
    size_t size = 0;

    if (sysctl(mib, sizeof mib / sizeof mib[0], NULL, &size, NULL, 0) != 0) {
        printf("route_snapshot=%s fib=%d size_query=unavailable errno=%d\n",
               name, fib, errno);
        return;
    }
    if (size == 0) {
        printf("route_snapshot=%s fib=%d bytes=0 records=0\n", name, fib);
        return;
    }
    if (size > MAX_ROUTE_SNAPSHOT_BYTES) {
        printf("route_snapshot=%s fib=%d refused=oversize bytes=%zu\n",
               name, fib, size);
        return;
    }

    uint8_t *buffer = malloc(size);
    if (!buffer) {
        printf("route_snapshot=%s fib=%d allocation=failed bytes=%zu\n",
               name, fib, size);
        return;
    }

    size_t actual = size;
    if (sysctl(mib, sizeof mib / sizeof mib[0], buffer, &actual, NULL, 0) != 0) {
        int saved = errno;
        free(buffer);
        printf("route_snapshot=%s fib=%d read=unavailable errno=%d\n",
               name, fib, saved);
        return;
    }
    if (actual > size) {
        free(buffer);
        printf("route_snapshot=%s fib=%d refused=growth-race bytes=%zu requested=%zu\n",
               name, fib, actual, size);
        return;
    }

    size_t capacity = actual / sizeof(struct rt_msghdr) + 1u;
    if (capacity > MAX_ROUTE_RECORDS) {
        free(buffer);
        printf("route_snapshot=%s fib=%d refused=too-many-records bound=%zu\n",
               name, fib, capacity);
        return;
    }

    nf_route *routes = calloc(capacity ? capacity : 1u, sizeof(*routes));
    nf_route_network_detail *details =
        calloc(capacity ? capacity : 1u, sizeof(*details));
    if (!routes || !details) {
        free(details);
        free(routes);
        free(buffer);
        printf("route_snapshot=%s fib=%d route_array=allocation-failed\n",
               name, fib);
        return;
    }

    nf_route_wire_layout layout = native_route_layout();
    size_t count = 0;
    nf_route_parse_result result =
        nf_parse_route_snapshot_detailed(
            buffer, actual, &layout, routes, details, capacity, &count);

    if (result == NF_ROUTE_PARSE_OK) {
        size_t defaults = 0, connected = 0, specific = 0, other = 0;
        for (size_t i = 0; i < count; ++i) {
            switch (routes[i].kind) {
            case NF_ROUTE_DEFAULT: ++defaults; break;
            case NF_ROUTE_CONNECTED: ++connected; break;
            case NF_ROUTE_GATEWAY_SPECIFIC: ++specific; break;
            default: ++other; break;
            }
        }
        printf("route_snapshot=%s fib=%d bytes=%zu records=%zu defaults=%zu connected=%zu gateway_specific=%zu other=%zu parse=OK\n",
               name, fib, actual, count, defaults, connected, specific, other);

        nf_interface_address_record addresses[MAX_INTERFACE_ADDRESS_RECORDS];
        size_t address_count = 0;
        nf_address_result address_result = nf_collect_interface_address_records(
            addresses, MAX_INTERFACE_ADDRESS_RECORDS, &address_count);
        size_t matchable = 0, unmatched = 0;
        if (address_result == NF_ADDR_OK) {
            for (size_t i = 0; i < count; ++i) {
                if (routes[i].kind != NF_ROUTE_CONNECTED)
                    continue;
                nf_route route = routes[i];
                route.trusted_lan = 1;
                nf_scope_evidence evidence;
                size_t evidence_count = 0;
                nf_scope_build_result scope = nf_build_scope_evidence(
                    &route, &details[i], 1,
                    addresses, address_count,
                    &evidence, 1, &evidence_count);
                if (scope == NF_SCOPE_BUILD_OK && evidence_count == 1)
                    ++matchable;
                else
                    ++unmatched;
                memset(&evidence, 0, sizeof(evidence));
            }
        } else {
            unmatched = connected;
        }
        memset(addresses, 0, sizeof(addresses));
        printf("route_scope=%s connected=%zu matchable=%zu unmatched=%zu addresses_logged=0\n",
               name, connected, matchable, unmatched);
    } else {
        printf("route_snapshot=%s fib=%d bytes=%zu parse=%s\n",
               name, fib, actual, nf_route_parse_result_name(result));
    }

    free(details);
    free(routes);
    free(buffer);
}

int main(void) {
    static const char *const net[] = {
        "sceNetConfigGetDefaultRoute", "sceNetConfigGetDefaultRoute6",
        "sceNetConfigDelDefaultRoute", "sceNetConfigDelDefaultRoute6",
        "sceNetConfigSetDefaultRoute", "sceNetConfigSetDefaultRoute6",
        "sceNetConfigDelDefaultRouteDev", "sceNetConfigSetDefaultRouteDev",
        "sceNetConfigAddRoute",
        "sceNetConfigAddRoute6", "sceNetConfigAddRouteWithInterface",
        "sceNetConfigDelRoute", "sceNetConfigDelRoute6",
        "sceNetAllocateAllRouteInfo", "sceNetConfigRoutingShowRoutingConfig",
        "sceNetConfigGetIfaddr", "sceNetConfigGetIfaddr6", "sceNetSysctl"
    };
    static const char *const ctl[] = {
        "sceNetCtlInit", "sceNetCtlGetInfo", "sceNetCtlGetInfoV6", "sceNetCtlTerm"
    };

    puts("nanoFirewall-Encore diagnostic: OBSERVE ONLY; no enforcement");
    uint32_t raw_firmware = kernel_get_fw_version();
    nf_firmware_version firmware;
    if (nf_firmware_decode(raw_firmware, &firmware) != 0) {
        puts("firmware=unreadable target_13_60=0");
        return 2;
    }
    printf("firmware=%u.%02u raw=0x%08x target_13_60=%u\n",
           (unsigned)firmware.major, (unsigned)firmware.minor,
           raw_firmware,
           (unsigned)(firmware.major == 13 && firmware.minor == 60));
    inventory("libSceNet.sprx", net, sizeof net / sizeof net[0]);
    inventory("libSceNetCtl.sprx", ctl, sizeof ctl / sizeof ctl[0]);
    native_default_route_contract();
    interface_summary();
    interface_address_evidence_summary();
    printf("route_wire=SDK header=%zu align=%zu version=%u\n",
           sizeof(struct rt_msghdr), sizeof(long), (unsigned)RTM_VERSION);
    int fibs = routing_domain_count();
    if (fibs == 1) {
        route_summary(AF_INET, "IPv4", 0);
        route_summary(AF_INET6, "IPv6", 0);
    } else if (fibs > 1) {
        puts("route_snapshot=skipped reason=multiple-routing-domains strict_eligible=0");
    } else {
        puts("route_snapshot=skipped reason=unknown-routing-domain-count strict_eligible=0");
    }
    puts("Diagnostic finished; no route changes attempted.");
    return 0;
}
