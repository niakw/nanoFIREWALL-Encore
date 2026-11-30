#ifndef NF_SCE_NET_DUMP_PS5_H
#define NF_SCE_NET_DUMP_PS5_H

#include "ipfw_table_plan.h"

/*
 * Read-only libSceNet traffic observer. This is diagnostic evidence only:
 * it never changes interfaces, routes, DNS, sockets owned by other
 * processes, or firewall state.
 */
int nf_sce_net_dump_start(void);
void nf_sce_net_dump_poll(const nf_ipfw_table_plan *table);
void nf_sce_net_dump_stop(void);

#endif
