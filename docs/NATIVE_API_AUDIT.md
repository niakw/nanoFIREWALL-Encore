# Native API audit — 2026-11-27

SDK source snapshot: [ps5-payload-dev/sdk @ 4122b714c7e7a9449d403812b9d640bf7a55af3f](https://github.com/ps5-payload-dev/sdk/tree/4122b714c7e7a9449d403812b9d640bf7a55af3f).

| Interface | Source evidence | 13.60 runtime |
|---|---|---|
| sceNetConfigGetDefaultRoute / GetDefaultRoute6 | SDK libSceNet assembly exports | Unknown ABI and permissions |
| sceNetConfigDelDefaultRoute / DelDefaultRoute6 / DelDefaultRouteDev | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetConfigAddRoute / AddRoute6 / AddRouteWithInterface / DelRoute / DelRoute6 | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetAllocateAllRouteInfo / sceNetConfigRoutingShowRoutingConfig | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetConfigGetIfaddr / GetIfaddr6 | SDK libSceNet assembly exports | Not invoked; unknown ABI |
| sceNetCtlInit / GetInfo / GetInfoV6 / Term | SDK libSceNetCtl assembly exports | Not invoked; unknown ABI |
| sysctl CTL_NET / PF_ROUTE / NET_RT_DUMP | SDK FreeBSD headers | Read-only size query planned; availability not proven |

References: [libSceNet stubs](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/sce_stubs/libSceNet.c), [libSceNetCtl stubs](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/sce_stubs/libSceNetCtl.c), [FreeBSD route header](https://github.com/ps5-payload-dev/sdk/blob/4122b714c7e7a9449d403812b9d640bf7a55af3f/include/freebsd/net/route.h). Historical 3.20 export reference: https://github.com/DNNDHH/PS5-3.20_Libs/blob/main/libSceNet.c .

Stubs are link-time symbol declarations, NOT a typed SDK API or proof of access. A dynamic lookup is not proof of callable ABI; missing names may reflect loader/module resolution rather than missing firmware functionality. The prototype performs only symbol lookup and route snapshot size queries; never calls Sony route functions, opens a packet socket, sends network packets, changes routing or logs IPs. Route size success is not evidence of isolation or of a parsed route inventory.

Next: obtain reproducible 13.60 symbol/typed ABI evidence, inventory all routing domains and routes, implement and test read-only parser, then design reversible native route transactions. No hard-coded kernel offsets.
