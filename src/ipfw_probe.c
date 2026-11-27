/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Manual read-only capability probe. It does not add, delete, flush, enable
 * or disable firewall rules and never sends a packet.
 */
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void probe_sysctl(const char *name) {
    int value = 0;
    size_t size = sizeof(value);
    errno = 0;
    int rc = sysctlbyname(name, &value, &size, NULL, 0);
    printf("ipfw_sysctl=%s rc=%d errno=%d size=%zu present=%d\n",
           name, rc, errno, size,
           rc == 0 && size == sizeof(value));
}

int main(void) {
    puts("nanoFirewall-Encore IPFW probe: READ ONLY / MANUAL ONLY");
    puts("No firewall mutation calls are made.");

    probe_sysctl("net.inet.ip.fw.enable");
    probe_sysctl("net.inet.ip.fw.one_pass");
    probe_sysctl("net.inet.ip.fw.verbose");

    struct stat st;
    errno = 0;
    int pf_rc = stat("/dev/pf", &st);
    printf("pf_device_present=%d errno=%d\n",
           pf_rc == 0 && S_ISCHR(st.st_mode), errno);

    errno = 0;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        printf("ipfw_control_socket=unavailable errno=%d\n", errno);
        return 0;
    }

    /*
     * Legacy IP_FW_GET is a read operation. A fixed bounded buffer is enough
     * to distinguish an implemented/permission-checked control plane from
     * ENOPROTOOPT-style absence without logging any rule contents.
     */
    uint8_t buffer[4096];
    memset(buffer, 0, sizeof(buffer));
    socklen_t length = (socklen_t)sizeof(buffer);
    errno = 0;
    int rc = getsockopt(fd, IPPROTO_IP, IP_FW_GET, buffer, &length);
    printf("ipfw_get rc=%d errno=%d bytes=%u\n",
           rc, errno, (unsigned)length);

    memset(buffer, 0, sizeof(buffer));
    (void)close(fd);
    puts("IPFW probe finished; no rules changed.");
    return 0;
}
