/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "install_resources.h"
#include "bootstrap_assets.inc"

int nf_standalone_install_resources(int dirfd) {
    return nf_bootstrap_install_at(dirfd, nf_embedded_assets,
            sizeof(nf_embedded_assets)/sizeof(nf_embedded_assets[0]));
}
