/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/route.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>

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
static void route_size(int family, const char *name) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    size_t size = 0;
    if (sysctl(mib, sizeof mib / sizeof mib[0], NULL, &size, NULL, 0) == 0)
        printf("route_snapshot=%s size=%zu (not parsed)\n", name, size);
    else
        printf("route_snapshot=%s unavailable errno=%d\n", name, errno);
}
int main(void) {
    static const char *const net[] = {
        "sceNetConfigGetDefaultRoute", "sceNetConfigGetDefaultRoute6",
        "sceNetConfigDelDefaultRoute", "sceNetConfigDelDefaultRoute6",
        "sceNetConfigDelDefaultRouteDev", "sceNetConfigAddRoute",
        "sceNetConfigAddRoute6", "sceNetConfigAddRouteWithInterface",
        "sceNetConfigDelRoute", "sceNetConfigDelRoute6",
        "sceNetAllocateAllRouteInfo", "sceNetConfigRoutingShowRoutingConfig",
        "sceNetConfigGetIfaddr", "sceNetConfigGetIfaddr6"
    };
    static const char *const ctl[] = {
        "sceNetCtlInit", "sceNetCtlGetInfo", "sceNetCtlGetInfoV6", "sceNetCtlTerm"
    };
    puts("nanoFirewall-Encore diagnostic: OBSERVE ONLY; no enforcement");
    inventory("libSceNet.sprx", net, sizeof net / sizeof net[0]);
    inventory("libSceNetCtl.sprx", ctl, sizeof ctl / sizeof ctl[0]);
    route_size(AF_INET, "IPv4");
    route_size(AF_INET6, "IPv6");
    puts("Diagnostic finished; no route changes attempted.");
    return 0;
}
