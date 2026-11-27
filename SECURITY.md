# Security model

This repository currently provides a read-only diagnostic, not a firewall. No claim of protection against direct IP, encrypted DNS, cached connections, or firmware updates is made. It cannot enforce rules before exploit/autoload, when activation fails, or when another privileged component changes networking. An independently enforced WAN-deny boundary is necessary for strict isolation. No guarantee is made about system lifecycle or other firmwares.

Even a future route-based backend must demonstrate coverage for IPv4 and IPv6, all network interfaces/routing domains, pre-existing sockets, route recreation, and local proxies. Removing defaults is not a packet firewall. Strict mode must not permit public DNS upstreams. Keep local loader/FTP recovery available. Do not test against actual firmware-update endpoints; use controlled test destinations and external captures. Report only sanitized diagnostic information.
