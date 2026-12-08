/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "install_resources.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

static int simple_name(const char *s) {
    return s && *s && *s != '.' && strlen(s) <= 64u && !strchr(s, '/');
}

static int directory_fd(int fd) {
    struct stat st;
    return fd >= 0 && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode);
}

int nf_bootstrap_open_dir(const char *parent, const char *name) {
    if (!parent || !simple_name(name)) { errno = EINVAL; return -1; }
    int p = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK);
    if (!directory_fd(p)) { if (p >= 0) close(p); return -1; }
    if (mkdirat(p, name, 0755) != 0 && errno != EEXIST) {
        int saved = errno; close(p); errno = saved; return -1;
    }
    int fd = openat(p, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK);
    int saved = errno;
    close(p);
    if (!directory_fd(fd)) {
        if (fd >= 0) close(fd);
        errno = saved ? saved : ENOTDIR;
        return -1;
    }
    return fd;
}

static int stat_entry(int fd, const char *name, struct stat *st) {
    if (fstatat(fd, name, st, AT_SYMLINK_NOFOLLOW) == 0) return 1;
    return errno == ENOENT ? 0 : -1;
}

static int sync_dir(int fd) {
    if (fsync(fd) == 0) return 0;
    if (errno == EINVAL || errno == ENOTSUP || errno == EOPNOTSUPP) return 0;
    return -1;
}

static int put_bytes(int fd, const unsigned char *data, size_t size) {
    while (size) {
        size_t chunk = size > 65536u ? 65536u : size;
        ssize_t n = write(fd, data, chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; return -1; }
        data += (size_t)n;
        size -= (size_t)n;
    }
    return fsync(fd);
}

static int install_one(int dirfd, const nf_bootstrap_asset *a) {
    char tmp[96];
    struct stat target, staged;
    if (!simple_name(a->name) || !a->data || !a->size) {
        errno = EINVAL; return -1;
    }
    int n = snprintf(tmp, sizeof(tmp), ".nf-install-%s", a->name);
    if (n < 0 || (size_t)n >= sizeof(tmp)) { errno = EINVAL; return -1; }
    int present = stat_entry(dirfd, a->name, &target);
    int pending = stat_entry(dirfd, tmp, &staged);
    if (present < 0 || pending < 0) return -1;
    if (present && !S_ISREG(target.st_mode)) { errno = EINVAL; return -1; }
    if (pending) {
        if (!S_ISREG(staged.st_mode) || (staged.st_mode & 0777) != 0600) {
            errno = EINVAL; return -1;
        }
        /* Interrupted publication may leave our two hard links. */
        int same = present && target.st_dev == staged.st_dev &&
                   target.st_ino == staged.st_ino;
        if ((same && staged.st_nlink != 2) ||
            (!same && staged.st_nlink != 1)) { errno = EINVAL; return -1; }
        if (unlinkat(dirfd, tmp, 0) != 0 || sync_dir(dirfd) != 0) return -1;
        if (same) {
            if (stat_entry(dirfd, a->name, &target) != 1) return -1;
        }
    }
    if (present) {
        if (!S_ISREG(target.st_mode) || target.st_nlink != 1) {
            errno = EINVAL; return -1;
        }
        return 0;
    }
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int rc = put_bytes(fd, a->data, a->size);
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) {
        (void)unlinkat(dirfd, tmp, 0); errno = saved; return -1;
    }
    /* Atomic no-replacement publication. Never overwrite an existing target. */
    if (linkat(dirfd, tmp, dirfd, a->name, 0) != 0) {
        saved = errno;
        (void)unlinkat(dirfd, tmp, 0);
        errno = saved;
        return -1;
    }
    if (unlinkat(dirfd, tmp, 0) != 0 || sync_dir(dirfd) != 0) return -1;
    return 1;
}

int nf_bootstrap_install_at(int dirfd, const nf_bootstrap_asset *assets, size_t count) {
    if (!directory_fd(dirfd) || !assets || !count) { errno = EINVAL; return -1; }
    int changed = 0;
    for (size_t i = 0; i < count; ++i) {
        int rc = install_one(dirfd, &assets[i]);
        if (rc < 0) return -1;
        if (rc > 0) changed = 1;
    }
    return changed;
}

/* Missing-only recovery, using the existing durable, no-replace installer.
 * Never reinterpret an existing regular/corrupted/symlinked target as
 * successful auto-repair. */
int nf_bootstrap_publish_missing_at(int dirfd,const char *name,
                                   const unsigned char *data,size_t size){
    struct stat st;
    if(!directory_fd(dirfd)||!simple_name(name)||!data||!size){
        errno=EINVAL;return -1;
    }
    int present=stat_entry(dirfd,name,&st);
    if(present!=0){if(present>0)errno=EEXIST;return -1;}
    nf_bootstrap_asset asset={name,data,size};
    int rc=install_one(dirfd,&asset);
    if(rc==1)return 0;
    if(rc==0)errno=EEXIST;
    return -1;
}
