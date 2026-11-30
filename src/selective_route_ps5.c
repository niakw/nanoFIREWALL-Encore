#include "selective_route_ps5.h"
#include "route_sockaddr_bytes.h"
#include "legacy_route_cleanup_guard.h"
#include "runtime_log.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/route.h>
#include <net/if.h>
#include <netinet/in.h>

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NF_ROUTE_DUMP_MAX (8u * 1024u * 1024u)
#define NF_ROUTE_OWNER_FLAGS (RTF_REJECT | RTF_STATIC | RTF_PROTO1 | RTF_GATEWAY)
#define NF_ROUTE_STATE_ABSENT 0u
#define NF_ROUTE_STATE_OWNED 1u
#define NF_ROUTE_STATE_FOREIGN 2u
#define NF_ROUTE_STATE_AMBIGUOUS 3u
#define NF_ROUTE_STATE_BYPASS 4u
#define NF_ROUTE_STATE_OWNED_BYPASS 5u

static size_t sa_span(size_t n) {
    size_t a = sizeof(long);
    if (!n)
        return a;
    return (n + a - 1u) & ~(a - 1u);
}

static int route_dump_size(int family, int fib, size_t *bytes, int *error) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0, fib};
    size_t n = 0;
    errno = 0;
    int rc = sysctl(mib, 7u, NULL, &n, NULL, 0);
    int e = errno;
    if (bytes)
        *bytes = n;
    if (error)
        *error = rc == 0 ? 0 : e;
    return rc;
}

static int fib_is_exactly_one(void) {
    int fibs = -1;
    size_t n = sizeof(fibs);
    errno = 0;
    if (sysctlbyname("net.fibs", &fibs, &n, NULL, 0) == 0)
        return n == sizeof(fibs) && fibs == 1;
    if (errno != ENOENT)
        return 0;

    const int families[] = {AF_INET, AF_INET6};
    for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); ++i) {
        size_t b0 = 0, b1 = 0, bx = 0;
        int e0 = 0, e1 = 0, ex = 0;
        if (route_dump_size(families[i], 0, &b0, &e0) != 0 ||
            route_dump_size(families[i], 1, &b1, &e1) != -1 ||
            e1 != EINVAL ||
            route_dump_size(families[i], 32767, &bx, &ex) != -1 ||
            ex != EINVAL)
            return 0;
    }
    return 1;
}

static int prefix_mask(uint8_t *out, size_t bytes, uint8_t prefix) {
    if (!out || prefix > bytes * 8u)
        return -1;
    memset(out, 0, bytes);
    unsigned bits = prefix;
    for (size_t i = 0; i < bytes; ++i) {
        unsigned use = bits >= 8u ? 8u : bits;
        out[i] = use ? (uint8_t)(0xffu << (8u - use)) : 0u;
        bits = bits > use ? bits - use : 0u;
    }
    return 0;
}

static int canonical(const nf_cidr *c) {
    if (!c || c->any)
        return 0;
    size_t bytes = c->family == NF_RULE_AF_IPV4 ? 4u :
                   c->family == NF_RULE_AF_IPV6 ? 16u : 0u;
    unsigned bits = (unsigned)bytes * 8u;
    if (!bytes || !c->prefix_length || c->prefix_length > bits)
        return 0;
    uint8_t mask[16] = {0};
    if (prefix_mask(mask, bytes, c->prefix_length))
        return 0;
    for (size_t i = 0; i < bytes; ++i)
        if ((c->address[i] & mask[i]) != c->address[i])
            return 0;
    return 1;
}

static int cidr_overlap(const nf_cidr *c, nf_rule_family family,
                        const uint8_t *network, uint8_t prefix) {
    if (!c || c->family != family || !network)
        return 0;
    uint8_t common = c->prefix_length < prefix ? c->prefix_length : prefix;
    size_t full = common / 8u;
    unsigned rem = common % 8u;
    if (full && memcmp(c->address, network, full))
        return 0;
    if (rem && ((c->address[full] ^ network[full]) &
                (uint8_t)(0xffu << (8u - rem))))
        return 0;
    return 1;
}

static int public_route_target(const nf_cidr *c) {
    if (!canonical(c))
        return 0;
    if (c->family == NF_RULE_AF_IPV4) {
        static const struct {
            uint8_t a[4];
            uint8_t p;
        } bad[] = {
            {{0, 0, 0, 0}, 8},
            {{10, 0, 0, 0}, 8},
            {{100, 64, 0, 0}, 10},
            {{127, 0, 0, 0}, 8},
            {{169, 254, 0, 0}, 16},
            {{172, 16, 0, 0}, 12},
            {{192, 168, 0, 0}, 16},
            {{224, 0, 0, 0}, 4},
            {{240, 0, 0, 0}, 4},
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
            if (cidr_overlap(c, NF_RULE_AF_IPV4, bad[i].a, bad[i].p))
                return 0;
        return 1;
    }

    static const struct {
        uint8_t a[16];
        uint8_t p;
    } bad6[] = {
        {{0}, 128},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 128},
        {{0xfc}, 7},
        {{0xfe, 0x80}, 10},
        {{0xff}, 8},
    };
    for (size_t i = 0; i < sizeof(bad6) / sizeof(bad6[0]); ++i)
        if (cidr_overlap(c, NF_RULE_AF_IPV6, bad6[i].a, bad6[i].p))
            return 0;
    return 1;
}

static int cidr_cmp(const void *ap, const void *bp) {
    const nf_cidr *a = ap;
    const nf_cidr *b = bp;
    if (a->family != b->family)
        return a->family < b->family ? -1 : 1;
    size_t n = a->family == NF_RULE_AF_IPV4 ? 4u : 16u;
    int cmp = memcmp(a->address, b->address, n);
    if (cmp)
        return cmp;
    return (a->prefix_length > b->prefix_length) -
           (a->prefix_length < b->prefix_length);
}

static int cidr_contains(const nf_cidr *parent,const nf_cidr *child) {
    if(!parent||!child||parent->family!=child->family||
       parent->prefix_length>=child->prefix_length)return 0;
    return cidr_overlap(child,parent->family,parent->address,parent->prefix_length);
}

static void mark_more_specific_bypass(const nf_selective_route_ps5 *c,
                                      const nf_cidr *route,uint8_t *state) {
    if(!c||!route||!state)return;
    for(size_t i=0;i<c->owned_count;++i){
        if(!cidr_contains(&c->owned[i],route))continue;
        if(state[i]==NF_ROUTE_STATE_ABSENT)
            state[i]=NF_ROUTE_STATE_BYPASS;
        else if(state[i]==NF_ROUTE_STATE_OWNED)
            state[i]=NF_ROUTE_STATE_OWNED_BYPASS;
        else if(state[i]!=NF_ROUTE_STATE_BYPASS&&
                state[i]!=NF_ROUTE_STATE_OWNED_BYPASS)
            state[i]=NF_ROUTE_STATE_AMBIGUOUS;
    }
}

static ssize_t cidr_find(const nf_selective_route_ps5 *c,
                         const nf_cidr *key) {
    size_t lo = 0, hi = c->owned_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int cmp = cidr_cmp(&c->owned[mid], key);
        if (cmp < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < c->owned_count && cidr_cmp(&c->owned[lo], key) == 0)
        return (ssize_t)lo;
    return -1;
}

static int append_sockaddr(uint8_t *buf, size_t cap, size_t *off,
                           const void *sa, size_t logical) {
    size_t span = sa_span(logical);
    if (!buf || !off || !sa || *off > cap || span > cap - *off)
        return -1;
    memcpy(buf + *off, sa, logical);
    if (span > logical)
        memset(buf + *off + logical, 0, span - logical);
    *off += span;
    return 0;
}

static int build_route_message(nf_selective_route_ps5 *c,
                               const nf_cidr *cidr,
                               int type,
                               uint8_t *buf,
                               size_t cap,
                               size_t *used) {
    if (used)
        *used = 0;
    if (!c || !cidr || !buf || !used || !public_route_target(cidr) ||
        cap < sizeof(struct rt_msghdr))
        return -1;

    memset(buf, 0, cap);
    struct rt_msghdr *rtm = (struct rt_msghdr *)buf;
    rtm->rtm_version = RTM_VERSION;
    rtm->rtm_type = (uint8_t)type;
    rtm->rtm_flags = RTF_UP | RTF_STATIC | RTF_REJECT | RTF_PROTO1 |
                     RTF_GATEWAY;
    rtm->rtm_addrs = RTA_DST | RTA_GATEWAY;
    /* Bind every owned selective reject route explicitly to the current
     * kernel loopback interface. Do not guess wlan0/wlan1/eth0, which
     * change with live routing. Never reconfigure physical interfaces. */
    unsigned lo0_ifindex=if_nametoindex("lo0");
    if(!lo0_ifindex||lo0_ifindex>UINT16_MAX)return -1;
    rtm->rtm_index=(uint16_t)lo0_ifindex;
    rtm->rtm_pid = getpid();
    rtm->rtm_seq = (int)++c->sequence;

    size_t off = sizeof(*rtm);
    unsigned bits = cidr->family == NF_RULE_AF_IPV4 ? 32u : 128u;
    int host = cidr->prefix_length == bits;
    if (host)
        rtm->rtm_flags |= RTF_HOST;

    if (cidr->family == NF_RULE_AF_IPV4) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_len = sizeof(dst);
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr, cidr->address, 4);
        if (append_sockaddr(buf, cap, &off, &dst, sizeof(dst)))
            return -1;
        struct sockaddr_in gateway;
        memset(&gateway, 0, sizeof(gateway));
        gateway.sin_len = sizeof(gateway);
        gateway.sin_family = AF_INET;
        gateway.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (append_sockaddr(buf, cap, &off, &gateway, sizeof(gateway)))
            return -1;
        if (!host) {
            struct sockaddr_in mask;
            memset(&mask, 0, sizeof(mask));
            mask.sin_len = sizeof(mask);
            mask.sin_family = AF_INET;
            if (prefix_mask((uint8_t *)&mask.sin_addr, 4,
                            cidr->prefix_length))
                return -1;
            rtm->rtm_addrs |= RTA_NETMASK;
            if (append_sockaddr(buf, cap, &off, &mask, sizeof(mask)))
                return -1;
        }
    } else if (cidr->family == NF_RULE_AF_IPV6) {
        struct sockaddr_in6 dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin6_len = sizeof(dst);
        dst.sin6_family = AF_INET6;
        memcpy(&dst.sin6_addr, cidr->address, 16);
        if (append_sockaddr(buf, cap, &off, &dst, sizeof(dst)))
            return -1;
        struct sockaddr_in6 gateway;
        memset(&gateway, 0, sizeof(gateway));
        gateway.sin6_len = sizeof(gateway);
        gateway.sin6_family = AF_INET6;
        gateway.sin6_addr = in6addr_loopback;
        if (append_sockaddr(buf, cap, &off, &gateway, sizeof(gateway)))
            return -1;
        if (!host) {
            struct sockaddr_in6 mask;
            memset(&mask, 0, sizeof(mask));
            mask.sin6_len = sizeof(mask);
            mask.sin6_family = AF_INET6;
            if (prefix_mask((uint8_t *)&mask.sin6_addr, 16,
                            cidr->prefix_length))
                return -1;
            rtm->rtm_addrs |= RTA_NETMASK;
            if (append_sockaddr(buf, cap, &off, &mask, sizeof(mask)))
                return -1;
        }
    } else {
        return -1;
    }

    if (off > UINT16_MAX)
        return -1;
    rtm->rtm_msglen = (uint16_t)off;
    *used = off;
    return 0;
}

static int send_route(nf_selective_route_ps5 *c,
                      const nf_cidr *cidr,
                      int type) {
    /* Worst case is an IPv6 network route: destination + gateway + netmask.
     * Every sockaddr is rounded to sizeof(long), so two sockaddr_in6 plus a
     * fixed tail was 8 bytes too small on the PS5 ABI. */
    uint8_t buf[sizeof(struct rt_msghdr) +
                3u * (sizeof(struct sockaddr_in6) + sizeof(long))];
    size_t n = 0;
    if (build_route_message(c, cidr, type, buf, sizeof(buf), &n)) {
        nf_log_printf("[nanofirewall] selective-route build=FAILED type=%d family=%u prefix=%u cap=%zu\n",
                      type,(unsigned)cidr->family,(unsigned)cidr->prefix_length,
                      sizeof(buf));
        return -1;
    }

    ssize_t written;
    do {
        errno = 0;
        written = write(c->fd, buf, n);
    } while (written < 0 && errno == EINTR);
    int saved = errno;
    memset(buf, 0, sizeof(buf));
    if (written != (ssize_t)n) {
        nf_log_printf("[nanofirewall] selective-route write type=%d rc=%lld errno=%d\n",
                      type, (long long)written, saved);
        return -1;
    }
    return 0;
}

static int dump_family(int family, uint8_t **out, size_t *bytes) {
    if (out)
        *out = NULL;
    if (bytes)
        *bytes = 0;
    if (!out || !bytes)
        return -1;

    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        size_t n = 0;
        int error = 0;
        if (route_dump_size(family, 0, &n, &error) != 0 ||
            !n || n > NF_ROUTE_DUMP_MAX)
            return -1;
        uint8_t *buf = malloc(n);
        if (!buf)
            return -1;
        int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0, 0};
        size_t actual = n;
        errno = 0;
        if (sysctl(mib, 7u, buf, &actual, NULL, 0) == 0) {
            if (actual > n) {
                free(buf);
                return -1;
            }
            *out = buf;
            *bytes = actual;
            return 0;
        }
        int saved = errno;
        free(buf);
        if (saved != ENOMEM)
            return -1;
    }
    return -1;
}

static int mask_prefix(const uint8_t *mask, size_t bytes, uint8_t *prefix) {
    unsigned count = 0;
    int saw_zero = 0;
    for (size_t i = 0; i < bytes; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            int one = (mask[i] & (uint8_t)(0x80u >> bit)) != 0;
            if (one) {
                if (saw_zero)
                    return -1;
                ++count;
            } else {
                saw_zero = 1;
            }
        }
    }
    *prefix = (uint8_t)count;
    return 0;
}

static int extract_route(const uint8_t *msg,
                         size_t len,
                         nf_cidr *out,
                         uint32_t *flags) {
    if (!msg || len < sizeof(struct rt_msghdr) || !out || !flags)
        return -1;

    const struct rt_msghdr *rtm = (const struct rt_msghdr *)msg;
    if (rtm->rtm_version != RTM_VERSION ||
        rtm->rtm_msglen > len ||
        rtm->rtm_msglen < sizeof(*rtm) ||
        !(rtm->rtm_addrs & RTA_DST))
        return -1;

    const struct sockaddr *dst = NULL;
    const struct sockaddr *gateway = NULL;
    const struct sockaddr *mask = NULL;
    size_t off = sizeof(*rtm);

    for (unsigned bit = 0; bit < RTAX_MAX; ++bit) {
        uint32_t flag = (uint32_t)1u << bit;
        if (!(rtm->rtm_addrs & flag))
            continue;
        if (off + 2u > rtm->rtm_msglen)
            return -1;
        const struct sockaddr *sa =
            (const struct sockaddr *)(msg + off);
        size_t span = sa_span(sa->sa_len);
        if (span > rtm->rtm_msglen - off)
            return -1;
        if (flag == RTA_DST)
            dst = sa;
        else if (flag == RTA_GATEWAY)
            gateway = sa;
        else if (flag == RTA_NETMASK)
            mask = sa;
        off += span;
    }

    if (!dst)
        return -1;

    memset(out, 0, sizeof(*out));
    size_t bytes = 0;
    size_t addr_off = 0;
    if (dst->sa_family == AF_INET) {
        out->family = NF_RULE_AF_IPV4;
        bytes = 4u;
        addr_off = offsetof(struct sockaddr_in, sin_addr);
    } else if (dst->sa_family == AF_INET6) {
        out->family = NF_RULE_AF_IPV6;
        bytes = 16u;
        addr_off = offsetof(struct sockaddr_in6, sin6_addr);
    } else {
        return 1;
    }

    /* Routing dumps compact sockaddr payloads by trimming trailing zero
     * bytes, but full BSD structures also include zero padding. */
    size_t sockaddr_bytes = out->family == NF_RULE_AF_IPV4 ?
                             sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    int destination_rc = out->family == NF_RULE_AF_IPV6 ?
        nf_route_sockaddr_copy_ipv6_destination((const uint8_t *)dst,
                   dst->sa_len,addr_off,out->address,sockaddr_bytes) :
        nf_route_sockaddr_copy_address((const uint8_t *)dst,
                   dst->sa_len,addr_off,out->address,bytes,sockaddr_bytes);
    if (destination_rc != 0) {
        nf_log_printf("[nanofirewall] selective-route decode=REFUSED field=destination family=%d sa-len=%u reason=NONZERO_OR_OVERSIZE_TRAILER\n",
                      dst->sa_family,(unsigned)dst->sa_len);
        return -1;
    }

    if (rtm->rtm_flags & RTF_HOST) {
        out->prefix_length = (uint8_t)(bytes * 8u);
    } else {
        if (!mask)
            return 1;
        uint8_t mask_bytes[16] = {0};
        if (mask->sa_len != 0u &&
            nf_route_sockaddr_copy_address((const uint8_t *)mask,
                                           mask->sa_len,addr_off,
                                           mask_bytes,bytes,sockaddr_bytes)!=0) {
            nf_log_printf("[nanofirewall] selective-route decode=REFUSED field=netmask family=%d sa-len=%u reason=NONZERO_OR_OVERSIZE_TRAILER\n",
                          dst->sa_family,(unsigned)mask->sa_len);
            return -1;
        }
        if (mask_prefix(mask_bytes, bytes, &out->prefix_length))
            return -1;
        if (out->prefix_length == 0)
            return 1; /* default route: never part of selective ownership */
        for (size_t i = 0; i < bytes; ++i)
            out->address[i] &= mask_bytes[i];
    }

    out->any = 0;
    *flags = (uint32_t)rtm->rtm_flags;
    if(!canonical(out))
        return -1;

    /* An owned route must also point at the exact loopback gateway used by
     * this backend; RTF_PROTO1 alone is not enough to claim ownership. */
    if((*flags & NF_ROUTE_OWNER_FLAGS)==NF_ROUTE_OWNER_FLAGS){
        int loopback=0;
        if(out->family==NF_RULE_AF_IPV4&&gateway&&
           gateway->sa_family==AF_INET&&
           gateway->sa_len>=offsetof(struct sockaddr_in,sin_addr)+4u){
            const struct sockaddr_in *g=(const struct sockaddr_in *)gateway;
            loopback=g->sin_addr.s_addr==htonl(INADDR_LOOPBACK);
        }else if(out->family==NF_RULE_AF_IPV6&&gateway&&
                 gateway->sa_family==AF_INET6&&
                 gateway->sa_len>=offsetof(struct sockaddr_in6,sin6_addr)+16u){
            const struct sockaddr_in6 *g=(const struct sockaddr_in6 *)gateway;
            loopback=IN6_IS_ADDR_LOOPBACK(&g->sin6_addr);
        }
        if(!loopback)
            *flags&=~RTF_PROTO1;
    }
    return 0;
}

/* Route-state map for each current-policy deny prefix. Exact ownership and
 * more-specific foreign bypasses are tracked independently enough to make
 * admission, reconciliation and restoration fail closed. */
static int scan_owned(nf_selective_route_ps5 *c, uint8_t *state) {
    if (!c || (!state && c->owned_count))
        return -1;
    memset(state, 0, c->owned_count);

    const int families[] = {AF_INET, AF_INET6};
    for (size_t f = 0; f < 2; ++f) {
        uint8_t *buf = NULL;
        size_t bytes = 0;
        if (dump_family(families[f], &buf, &bytes))
            return -1;

        size_t off = 0;
        while (off < bytes) {
            if (bytes - off < sizeof(struct rt_msghdr)) {
                free(buf);
                return -1;
            }
            const struct rt_msghdr *rtm =
                (const struct rt_msghdr *)(buf + off);
            if (rtm->rtm_msglen < sizeof(*rtm) ||
                rtm->rtm_msglen > bytes - off) {
                free(buf);
                return -1;
            }

            nf_cidr cidr;
            uint32_t flags = 0;
            int parsed = extract_route(buf + off, rtm->rtm_msglen,
                                       &cidr, &flags);
            if (parsed == 0) {
                ssize_t index = cidr_find(c, &cidr);
                uint32_t need = NF_ROUTE_OWNER_FLAGS;
                if (index >= 0) {
                    uint8_t found = ((flags & need) == need) ?
                                    NF_ROUTE_STATE_OWNED :
                                    NF_ROUTE_STATE_FOREIGN;
                    /* Preserve a previously observed more-specific bypass
                     * while recording whether the exact reject is ours. */
                    if(state[index]==NF_ROUTE_STATE_BYPASS&&
                       found==NF_ROUTE_STATE_OWNED)
                        state[index]=NF_ROUTE_STATE_OWNED_BYPASS;
                    else if(state[index]!=NF_ROUTE_STATE_ABSENT)
                        state[index]=NF_ROUTE_STATE_AMBIGUOUS;
                    else
                        state[index]=found;
                } else if ((flags & need) == need) {
                    /*
                     * A prior nanoFirewall generation may have left an owned
                     * reject route for a CIDR no longer present in today's
                     * policy. Never silently call the routing state clean:
                     * without a persisted ownership manifest, automatic
                     * deletion of an out-of-policy PROTO1 route is unsafe.
                     */
                    nf_log_printf("[nanofirewall] selective-route scan=FAILED family=%d reason=STALE_OWNED_ROUTE_OUTSIDE_CURRENT_POLICY prefix=%u recovery=REBOOT_OR_NETWORK_RESET\n",
                                  families[f],(unsigned)cidr.prefix_length);
                    /* Scan itself is read-only. Preflight callers may safely
                     * undo their own IPFW transaction without modifying a
                     * foreign/stale routing state; callers which have already
                     * written routes mark the transaction compromised. */
                    free(buf);
                    return -1;
                } else {
                    /* A foreign route that is more specific than an owned
                     * deny prefix wins longest-prefix match and can bypass
                     * the reject route even though there is no exact
                     * collision. Track that condition explicitly. */
                    mark_more_specific_bypass(c,&cidr,state);
                }
            } else if (parsed < 0) {
                uint32_t flags = (uint32_t)rtm->rtm_flags;
                if ((flags & NF_ROUTE_OWNER_FLAGS) == NF_ROUTE_OWNER_FLAGS) {
                    nf_log_printf("[nanofirewall] selective-route scan=FAILED family=%d offset=%zu reason=UNDECODABLE_OWNED_ROUTE flags=0x%x recovery=REBOOT_OR_NETWORK_RESET\n",
                                  families[f], off, (unsigned)flags);
                    /* Unreadable pre-existing ownership does not prove this
                     * session mutated routes. Restore IPFW on clean preflight
                     * failure; preserve compromise on later mutation failure. */
                    free(buf);
                    return -1;
                }
                /*
                 * After compact BSD destination/netmask handling, a negative
                 * decode result means the route cannot be proven harmless.
                 * It could be a more-specific forwarding route, so selective
                 * enforcement must not claim coverage around it.
                 */
                nf_log_printf("[nanofirewall] selective-route scan=FAILED family=%d offset=%zu reason=UNDECODABLE_FOREIGN_IP_ROUTE flags=0x%x addrs=0x%x msglen=%u coverage=UNPROVEN\n",
                              families[f],off,(unsigned)flags,(unsigned)rtm->rtm_addrs,(unsigned)rtm->rtm_msglen);
                free(buf);
                return -1;
            }
            off += rtm->rtm_msglen;
        }
        free(buf);
    }
    return 0;
}

int nf_selective_route_ps5_open(nf_selective_route_ps5 *c) {
    if (!c)
        return -1;
    memset(c, 0, sizeof(*c));
    c->fd = -1;

    if (!fib_is_exactly_one()) {
        nf_log_puts("[nanofirewall] selective-route open=REFUSED reason=FIB_SCOPE_UNPROVEN");
        return -1;
    }

    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) {
        nf_log_printf("[nanofirewall] selective-route open=FAILED errno=%d\n",
                      errno);
        return -1;
    }
    c->fd = fd;

    if (shutdown(fd, SHUT_RD) != 0) {
        nf_log_printf("[nanofirewall] selective-route open=FAILED stage=shutdown-read errno=%d\n",
                      errno);
        close(fd);
        c->fd = -1;
        return -1;
    }

    nf_log_puts("[nanofirewall] selective-route open=READY transport=PF_ROUTE fib=0");
    return 0;
}

/*
 * One-shot pre-clean for historical reject routes outside the current deny
 * table. Strictly distinguish old nanoFirewall routes from kernel routing:
 * full owner marker, loopback gateway, lo0 ifindex, public canonical CIDR,
 * exact old flag whitelist. Never remove default/on-link/interface routes.
 * Re-read the full snapshot before and after modification.
 */
static int plan_historical_stale(nf_selective_route_ps5 *c,
                                 nf_cidr *stale,size_t capacity,size_t *out_count){
    if(!c||!stale||!out_count)return -1;
    *out_count=0;
    unsigned lo0=if_nametoindex("lo0");
    if(!lo0){
        nf_log_puts("[nanofirewall] historical-preclean=REFUSED reason=LOOPBACK_INTERFACE_UNAVAILABLE");
        return -1;
    }
    size_t skipped_nonowner=0;
    const int families[]={AF_INET,AF_INET6};
    for(size_t family_index=0;family_index<2;++family_index){
        uint8_t *buf=NULL;
        size_t bytes=0;
        if(dump_family(families[family_index],&buf,&bytes)!=0)
            return -1;
        size_t off=0;
        while(off<bytes){
            if(bytes-off<sizeof(struct rt_msghdr)){
                free(buf);return -1;
            }
            const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
            if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){
                free(buf);return -1;
            }
            uint32_t raw_flags=(uint32_t)rtm->rtm_flags;
            int potentially_owned=(raw_flags&NF_ROUTE_OWNER_FLAGS)==NF_ROUTE_OWNER_FLAGS;
            nf_cidr cidr;
            uint32_t validated_flags=0;
            int parsed=extract_route(buf+off,rtm->rtm_msglen,&cidr,&validated_flags);
            if(parsed<0 && !potentially_owned){
                /*
                 * Cleanup never deletes foreign routes. An opaque route
                 * without the complete nanoFirewall ownership signature
                 * cannot be a cleanup candidate, so preserve it untouched.
                 * The later enforcement scanner still rejects any opaque
                 * foreign route whose forwarding coverage is unproven.
                 */
                ++skipped_nonowner;
                off+=rtm->rtm_msglen;
                continue;
            }
            if(parsed<0){
                nf_log_printf("[nanofirewall] historical-preclean=REFUSED reason=UNDECODABLE_POTENTIAL_OWNER family=%d offset=%zu flags=0x%x\n",
                              families[family_index],off,(unsigned)raw_flags);
                free(buf);return -1;
            }
            if(parsed==1){
                if(potentially_owned){
                    nf_log_puts("[nanofirewall] historical-preclean=REFUSED reason=UNKNOWN_OWNER_ROUTE_SHAPE");
                    free(buf);return -1;
                }
            }else if(potentially_owned){
                int public_cidr=public_route_target(&cidr);
                unsigned family_bits=cidr.family==NF_RULE_AF_IPV4?32u:128u;
                if(!nf_legacy_route_cleanup_allowed(validated_flags,
                         NF_ROUTE_OWNER_FLAGS,RTF_UP,RTF_HOST,
                         (unsigned)rtm->rtm_index,lo0,
                         (unsigned)cidr.prefix_length,family_bits,public_cidr)){
                    nf_log_printf("[nanofirewall] historical-preclean=REFUSED reason=UNVERIFIED_OWNER_IDENTITY family=%d prefix=%u ifindex=%u loopback=%u flags=0x%x\n",
                                  families[family_index],(unsigned)cidr.prefix_length,
                                  (unsigned)rtm->rtm_index,lo0,(unsigned)validated_flags);
                    free(buf);return -1;
                }
                if(cidr_find(c,&cidr)<0){
                    if(*out_count>=capacity){
                        nf_log_puts("[nanofirewall] historical-preclean=REFUSED reason=BOUND_EXCEEDED");
                        free(buf);return -1;
                    }
                    stale[(*out_count)++]=cidr;
                }
            }
            off+=rtm->rtm_msglen;
        }
        free(buf);
    }
    if(skipped_nonowner)
        nf_log_printf("[nanofirewall] historical-preclean foreign-opaque-preserved=%zu ownership=NONE mutation=NONE\n",
                      skipped_nonowner);
    qsort(stale,*out_count,sizeof(*stale),cidr_cmp);
    for(size_t i=1;i<*out_count;++i){
        if(cidr_cmp(&stale[i-1u],&stale[i])==0){
            nf_log_puts("[nanofirewall] historical-preclean=REFUSED reason=DUPLICATE_OWNED_CIDR");
            return -1;
        }
    }
    return 0;
}

static int cleanup_historical_stale(nf_selective_route_ps5 *c,size_t *removed_out){
    if(removed_out)*removed_out=0;
    nf_cidr *plan=calloc(NF_CIDR_TABLE_MAX_ENTRIES,sizeof(*plan));
    nf_cidr *check=calloc(NF_CIDR_TABLE_MAX_ENTRIES,sizeof(*check));
    if(!plan||!check){
        free(plan);free(check);return -1;
    }
    size_t count=0;
    if(plan_historical_stale(c,plan,NF_CIDR_TABLE_MAX_ENTRIES,&count)!=0){
        free(plan);free(check);return -1;
    }
    if(!count){
        nf_log_puts("[nanofirewall] historical-preclean=CLEAN stale-prefixes=0");
        free(plan);free(check);return 0;
    }
    /* Refuse races detected by an independent fresh prewrite readback. */
    size_t fresh_count=0;
    if(plan_historical_stale(c,check,NF_CIDR_TABLE_MAX_ENTRIES,&fresh_count)!=0||
       fresh_count!=count||
       memcmp(plan,check,count*sizeof(*plan))!=0){
        nf_log_puts("[nanofirewall] historical-preclean=REFUSED reason=BASELINE_CHANGED mutations=0");
        free(plan);free(check);return -1;
    }
    nf_log_printf("[nanofirewall] historical-preclean=BEGIN stale-prefixes=%zu lo0-owner-signature=VERIFIED mutations=PENDING\n",count);
    size_t removed=0;
    for(size_t i=0;i<count;++i){
        if(send_route(c,&plan[i],RTM_DELETE)!=0){
            nf_log_printf("[nanofirewall] historical-preclean=FAILED removed=%zu of=%zu recovery=REBOOT_OR_NETWORK_RESET\n",removed,count);
            c->compromised=1;
            free(plan);free(check);return -1;
        }
        ++removed;
        if((removed&255u)==0u)
            nf_log_printf("[nanofirewall] historical-preclean progress=%zu/%zu\n",removed,count);
    }
    size_t residual=0;
    int recheck=plan_historical_stale(c,check,NF_CIDR_TABLE_MAX_ENTRIES,&residual);
    free(plan);free(check);
    if(recheck!=0||residual!=0){
        nf_log_printf("[nanofirewall] historical-preclean=FAILED stage=FINAL_READBACK remaining=%zu state=COMPROMISED\n",residual);
        c->compromised=1;return -1;
    }
    nf_log_printf("[nanofirewall] historical-preclean=COMPLETE removed=%zu final-readback=CLEAN\n",removed);
    if(removed_out)*removed_out=removed;
    return 0;
}

int nf_selective_route_ps5_recover_current_orphans(
                                   nf_selective_route_ps5 *c,
                                   const nf_cidr *entries,
                                   size_t count) {
    if(!c||c->fd<0||c->active||c->owned_count||c->compromised||
       !entries||!count||count>NF_CIDR_TABLE_MAX_ENTRIES)return -1;
    c->owned=calloc(count,sizeof(*c->owned));
    if(!c->owned)return -1;
    c->owned_capacity=count;
    for(size_t i=0;i<count;++i){
        if(!public_route_target(&entries[i])){
            nf_log_printf("[nanofirewall] selective-route preflight=REFUSED index=%zu reason=NON_PUBLIC_OR_NONCANONICAL\n",i);
            goto fail;
        }
        c->owned[i]=entries[i];
    }
    qsort(c->owned,count,sizeof(*c->owned),cidr_cmp);
    size_t unique=0;
    for(size_t i=0;i<count;++i){
        if(unique&&cidr_cmp(&c->owned[unique-1u],&c->owned[i])==0)continue;
        c->owned[unique++]=c->owned[i];
    }
    c->owned_count=unique;
    /* Clean former generations' strictly identified reject routes before
     * staging any new PF_ROUTE DENY routes. No global route-table flush. */
    size_t historical_removed=0;
    if(cleanup_historical_stale(c,&historical_removed)!=0){
        nf_log_puts("[nanofirewall] selective-route preflight=REFUSED stage=HISTORICAL_OWNED_CLEANUP");
        goto fail_preserve_compromise;
    }
    uint8_t *state=calloc(unique,1u);
    if(!state)goto fail;
    if(scan_owned(c,state)!=0){
        free(state);
        /* The current-policy scan did not mutate routes; a prior successful
         * historical cleanup may have removed stale legacy reject routes. */
        nf_log_printf("[nanofirewall] selective-route preflight-orphan-scan=REFUSED current-policy-routes-mutated=0 historical-rejects-removed=%zu\n",historical_removed);
        goto fail_preserve_compromise;
    }
    size_t removed=0;
    for(size_t i=0;i<unique;++i){
        if(state[i]==NF_ROUTE_STATE_AMBIGUOUS){
            nf_log_printf("[nanofirewall] selective-route preflight=REFUSED conflict-index=%zu state=AMBIGUOUS_DUPLICATE recovery=REBOOT_OR_NETWORK_RESET\n",i);
            c->compromised=1;
            free(state);
            goto fail_preserve_compromise;
        }
        if(state[i]==NF_ROUTE_STATE_OWNED_BYPASS){
            nf_log_printf("[nanofirewall] selective-route preflight=REFUSED conflict-index=%zu state=OWNED_WITH_MORE_SPECIFIC_BYPASS recovery=REBOOT_OR_NETWORK_RESET\n",i);
            c->compromised=1;
            free(state);
            goto fail_preserve_compromise;
        }
        if(state[i]==NF_ROUTE_STATE_BYPASS){
            nf_log_printf("[nanofirewall] selective-route preflight=REFUSED conflict-index=%zu state=MORE_SPECIFIC_FOREIGN_BYPASS\n",i);
            free(state);
            goto fail;
        }
        if(state[i]==NF_ROUTE_STATE_FOREIGN){
            nf_log_printf("[nanofirewall] selective-route preflight=REFUSED conflict-index=%zu state=FOREIGN_EXACT_ROUTE\n",i);
            free(state);
            goto fail;
        }
        if(state[i]==NF_ROUTE_STATE_OWNED){
            if(send_route(c,&c->owned[i],RTM_DELETE)!=0){
                nf_log_printf("[nanofirewall] selective-route preflight-orphan-delete=FAILED index=%zu\n",i);
                c->compromised=1;
                free(state);
                goto fail_preserve_compromise;
            }
            ++removed;
        }
    }
    free(state);
    if(removed){
        state=calloc(unique,1u);
        if(!state){c->compromised=1;goto fail_preserve_compromise;}
        if(scan_owned(c,state)!=0){
            free(state);c->compromised=1;goto fail_preserve_compromise;
        }
        for(size_t i=0;i<unique;++i){
            if(state[i]!=0u){
                nf_log_printf("[nanofirewall] selective-route preflight-orphan-delete=FAILED residual-index=%zu state=%u\n",
                              i,(unsigned)state[i]);
                free(state);c->compromised=1;goto fail_preserve_compromise;
            }
        }
        free(state);
        nf_log_printf("[nanofirewall] selective-route preflight-orphan-cleanup=COMPLETE removed=%zu\n",removed);
    }else{
        nf_log_puts("[nanofirewall] selective-route preflight-orphan-cleanup=CLEAN removed=0");
    }
    free(c->owned);c->owned=NULL;c->owned_count=0;c->owned_capacity=0;
    return 0;

fail:
    free(c->owned);c->owned=NULL;c->owned_count=0;c->owned_capacity=0;
    return -1;
fail_preserve_compromise:
    if(!c->compromised){
        free(c->owned);c->owned=NULL;c->owned_count=0;c->owned_capacity=0;
    }
    return -1;
}

int nf_selective_route_ps5_enforce(nf_selective_route_ps5 *c,
                                   const nf_cidr *entries,
                                   size_t count) {
    if (!c || c->fd < 0 || c->active || c->owned_count ||
        !entries || !count || count > NF_CIDR_TABLE_MAX_ENTRIES)
        return -1;

    c->owned = calloc(count, sizeof(*c->owned));
    if (!c->owned)
        return -1;
    c->owned_capacity = count;

    for (size_t i = 0; i < count; ++i) {
        if (!public_route_target(&entries[i])) {
            nf_log_printf("[nanofirewall] selective-route enforce=REFUSED index=%zu reason=NON_PUBLIC_OR_NONCANONICAL\n",
                          i);
            goto fail;
        }
        c->owned[i] = entries[i];
    }

    qsort(c->owned, count, sizeof(*c->owned), cidr_cmp);
    size_t unique = 0;
    for (size_t i = 0; i < count; ++i) {
        if (unique &&
            cidr_cmp(&c->owned[unique - 1u], &c->owned[i]) == 0)
            continue;
        c->owned[unique++] = c->owned[i];
    }
    c->owned_count = unique;

    uint8_t *state = calloc(unique, 1u);
    if (!state)
        goto fail;
    if (scan_owned(c, state) != 0) {
        nf_log_puts("[nanofirewall] selective-route enforce=FAILED stage=PREEXISTING_ROUTE_SCAN");
        free(state);
        goto fail;
    }
    size_t recovered=0;
    for (size_t i = 0; i < unique; ++i) {
        if(state[i]==NF_ROUTE_STATE_AMBIGUOUS){
            nf_log_printf("[nanofirewall] selective-route enforce=REFUSED conflict-index=%zu state=AMBIGUOUS_DUPLICATE\n",i);
            c->compromised=1;
            free(state);
            return -1;
        }
        if(state[i]==NF_ROUTE_STATE_OWNED_BYPASS){
            nf_log_printf("[nanofirewall] selective-route enforce=REFUSED conflict-index=%zu state=OWNED_WITH_MORE_SPECIFIC_BYPASS\n",i);
            c->compromised=1;
            free(state);
            return -1;
        }
        if(state[i]==NF_ROUTE_STATE_BYPASS){
            nf_log_printf("[nanofirewall] selective-route enforce=REFUSED conflict-index=%zu state=MORE_SPECIFIC_FOREIGN_BYPASS\n",i);
            free(state);
            goto fail;
        }
        if(state[i]==NF_ROUTE_STATE_FOREIGN){
            nf_log_printf("[nanofirewall] selective-route enforce=REFUSED conflict-index=%zu state=FOREIGN_EXACT_ROUTE\n",i);
            free(state);
            goto fail;
        }
        if(state[i]==NF_ROUTE_STATE_OWNED){
            if(send_route(c,&c->owned[i],RTM_DELETE)!=0){
                nf_log_printf("[nanofirewall] selective-route orphan-cleanup=FAILED index=%zu\n",i);
                c->active=1;c->compromised=1;
                free(state);
                return -1;
            }
            ++recovered;
        }
    }
    free(state);
    if(recovered){
        uint8_t *verify=calloc(unique,1u);
        if(!verify||scan_owned(c,verify)!=0){
            free(verify);c->active=1;c->compromised=1;return -1;
        }
        for(size_t i=0;i<unique;++i)if(verify[i]!=0u){
            nf_log_printf("[nanofirewall] selective-route orphan-cleanup=FAILED residual-index=%zu state=%u\n",
                          i,(unsigned)verify[i]);
            free(verify);c->active=1;c->compromised=1;return -1;
        }
        free(verify);
        nf_log_printf("[nanofirewall] selective-route orphan-cleanup=COMPLETE removed=%zu\n",recovered);
    }

    size_t intended = unique;
    c->owned_count = 0;
    for (size_t i = 0; i < intended; ++i) {
        if (send_route(c, &c->owned[i], RTM_ADD) != 0) {
            nf_log_printf("[nanofirewall] selective-route add=FAILED index=%zu installed=%zu family=%u prefix=%u\n",
                          i,c->owned_count,(unsigned)c->owned[i].family,
                          (unsigned)c->owned[i].prefix_length);
            goto rollback;
        }
        c->owned_count = i + 1u;
        if ((i & 255u) == 0u)
            nf_log_printf("[nanofirewall] selective-route add progress=%zu/%zu\n",
                          i + 1u, intended);
    }

    state = calloc(c->owned_count, 1u);
    if (!state)
        goto rollback;
    int scan_rc = scan_owned(c, state);
    int ok = scan_rc == 0;
    for (size_t i = 0; ok && i < c->owned_count; ++i)
        if (state[i] != 1u)
            ok = 0;
    free(state);
    if (!ok) {
        nf_log_puts("[nanofirewall] selective-route verify=FAILED after-add; rolling back");
        goto rollback;
    }

    c->active = 1;
    nf_log_printf("[nanofirewall] selective-route=INSTALLED_READBACK_OK reject-prefixes=%zu owner=RTF_PROTO1 default-route=UNCHANGED packet-effect=PENDING\n",
                  c->owned_count);
    return 0;

rollback:
    if (c->owned_count) {
        c->active = 1;
        if (nf_selective_route_ps5_restore(c) != 0) {
            c->compromised = 1;
            /* Preserve the exact owned-prefix list for later recovery. */
            return -1;
        }
    }
fail:
    free(c->owned);
    c->owned = NULL;
    c->owned_count = 0;
    c->owned_capacity = 0;
    return -1;
}

int nf_selective_route_ps5_verify(nf_selective_route_ps5 *c) {
    if (!c || !c->active || !c->owned_count)
        return -1;
    uint8_t *state = calloc(c->owned_count, 1u);
    if (!state)
        return -1;
    int rc = scan_owned(c, state);
    if (rc == 0) {
        for (size_t i = 0; i < c->owned_count; ++i) {
            if (state[i] != 1u) {
                rc = -1;
                break;
            }
        }
    }
    free(state);
    if (rc != 0)
        c->compromised = 1;
    return rc;
}

int nf_selective_route_ps5_reconcile(nf_selective_route_ps5 *c) {
    if (!c || !c->active || !c->owned_count || c->compromised)
        return -1;
    uint8_t *state = calloc(c->owned_count, 1u);
    if (!state)
        return -1;
    if (scan_owned(c, state) != 0) {
        free(state);
        c->compromised = 1;
        return -1;
    }
    size_t restored = 0;
    for (size_t i = 0; i < c->owned_count; ++i) {
        if (state[i] == NF_ROUTE_STATE_OWNED)
            continue;
        if (state[i] == NF_ROUTE_STATE_FOREIGN ||
            state[i] == NF_ROUTE_STATE_AMBIGUOUS ||
            state[i] == NF_ROUTE_STATE_BYPASS ||
            state[i] == NF_ROUTE_STATE_OWNED_BYPASS) {
            const char *reason=
                state[i]==NF_ROUTE_STATE_AMBIGUOUS?"AMBIGUOUS_DUPLICATE_EXACT_ROUTE":
                state[i]==NF_ROUTE_STATE_BYPASS?"MORE_SPECIFIC_FOREIGN_BYPASS":
                state[i]==NF_ROUTE_STATE_OWNED_BYPASS?"OWNED_WITH_MORE_SPECIFIC_BYPASS":
                "FOREIGN_EXACT_ROUTE";
            nf_log_printf("[nanofirewall] selective-route reconcile=REFUSED index=%zu reason=%s\n",
                          i,reason);
            free(state);
            c->compromised = 1;
            return -1;
        }
        if (send_route(c, &c->owned[i], RTM_ADD) != 0) {
            nf_log_printf("[nanofirewall] selective-route reconcile=FAILED index=%zu restored=%zu\n",
                          i, restored);
            free(state);
            c->compromised = 1;
            return -1;
        }
        ++restored;
    }
    free(state);
    if (nf_selective_route_ps5_verify(c) != 0)
        return -1;
    if (restored)
        nf_log_printf("[nanofirewall] selective-route reconcile=RESTORED missing-prefixes=%zu\n",
                      restored);
    return 0;
}

int nf_selective_route_ps5_restore(nf_selective_route_ps5 *c) {
    if (!c || c->fd < 0)
        return -1;
    if (!c->owned_count) {
        c->active = 0;
        return 0;
    }

    uint8_t *state = calloc(c->owned_count, 1u);
    if (!state)
        return -1;
    if (scan_owned(c, state) != 0) {
        free(state);
        c->compromised = 1;
        return -1;
    }

    int failed = 0;
    for (size_t i = c->owned_count; i > 0; --i) {
        size_t index = i - 1u;
        if (state[index] == NF_ROUTE_STATE_ABSENT ||
            state[index] == NF_ROUTE_STATE_BYPASS)
            continue;
        if (state[index] != NF_ROUTE_STATE_OWNED &&
            state[index] != NF_ROUTE_STATE_OWNED_BYPASS) {
            failed = 1;
            nf_log_printf("[nanofirewall] selective-route restore=REFUSED index=%zu reason=EXACT_ROUTE_NOT_OWNED\n",
                          index);
            continue;
        }
        if (send_route(c, &c->owned[index], RTM_DELETE) != 0) {
            failed = 1;
            nf_log_printf("[nanofirewall] selective-route delete=FAILED index=%zu\n",
                          index);
        }
    }
    free(state);

    state = calloc(c->owned_count, 1u);
    if (!state) {
        c->compromised = 1;
        return -1;
    }
    if (scan_owned(c, state) != 0) {
        failed = 1;
    } else {
        for (size_t i = 0; i < c->owned_count; ++i)
            if (state[i] == NF_ROUTE_STATE_OWNED ||
                state[i] == NF_ROUTE_STATE_OWNED_BYPASS)
                failed = 1;
    }
    free(state);

    if (failed) {
        c->compromised = 1;
        nf_log_puts("[nanofirewall] selective-route restore=FAILED residual-or-foreign-route; reboot/network-reset may be required");
        return -1;
    }

    nf_log_printf("[nanofirewall] selective-route restore=COMPLETE removed-prefixes=%zu\n",
                  c->owned_count);
    c->active = 0;
    c->owned_count = 0;
    free(c->owned);
    c->owned = NULL;
    c->owned_capacity = 0;
    return 0;
}

int nf_selective_route_ps5_close(nf_selective_route_ps5 *c) {
    if (!c)
        return -1;
    if (c->active || c->owned_count || c->compromised) {
        nf_log_printf("[nanofirewall] selective-route close=REFUSED active=%u owned=%zu compromised=%u\n",
                      (unsigned)c->active, c->owned_count,
                      (unsigned)c->compromised);
        return -1;
    }
    if (c->fd >= 0)
        close(c->fd);
    free(c->owned);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    nf_log_puts("[nanofirewall] selective-route close=COMPLETE");
    return 0;
}
