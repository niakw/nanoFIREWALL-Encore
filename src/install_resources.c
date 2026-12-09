/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "install_resources.h"
#include <errno.h>
#include <stdint.h>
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

/* Path-only fallback for PS5 environments where *at directory calls fail.
 * All targets use O_EXCL staging and link() without replacing existing files.
 * A durable marker permits recovery of interrupted fresh installations only
 * when already-published resources still equal the exact embedded bytes. */
#define NF_BOOTSTRAP_COMPAT_PATH 512u
#define NF_BOOTSTRAP_COMPAT_MARKER "bootstrap-incomplete.state"
static const unsigned char nf_bootstrap_marker_bytes[] = "nanoFirewall-ELF-install-v1\n";

static int compat_path(char out[NF_BOOTSTRAP_COMPAT_PATH], const char *dir, const char *leaf) {
    if (!out || !dir || dir[0] != '/' || !leaf || !*leaf ||
        strchr(leaf, '/') || !strcmp(leaf, ".") || !strcmp(leaf, "..")) {
        errno = EINVAL;
        return -1;
    }
    int n = snprintf(out, NF_BOOTSTRAP_COMPAT_PATH, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= NF_BOOTSTRAP_COMPAT_PATH) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int compat_open_dir(const char *dir, struct stat *identity) {
    struct stat actual;
    if (!dir || dir[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    /* CWE-367: never authorize a pathname with lstat() before opening it.
     * O_NOFOLLOW refuses final-component symlinks. Validate the very inode
     * returned by open() through fstat(), not a potentially stale name.
     * PS5 compatibility still requires absolute paths for later operations. */
    int fd = open(dir, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &actual) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(actual.st_mode)) {
        close(fd);
        errno = ENOTDIR;
        return -1;
    }
    if (identity) *identity = actual;
    return fd;
}

static int compat_dir_unchanged(const char *dir, const struct stat *expected) {
    struct stat observed;
    if (lstat(dir, &observed) != 0 || !S_ISDIR(observed.st_mode) ||
        observed.st_dev != expected->st_dev || observed.st_ino != expected->st_ino) {
        errno = ESTALE;
        return -1;
    }
    return 0;
}

int nf_bootstrap_prepare_dir_compat(const char *parent, const char *name) {
    char path[NF_BOOTSTRAP_COMPAT_PATH];
    struct stat st;
    if (!parent || parent[0] != '/' || !simple_name(name) ||
        compat_path(path, parent, name) != 0) { errno = EINVAL; return -1; }
    if (lstat(parent, &st) != 0 || !S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    int created = 0;
    if (lstat(path, &st) != 0) {
        if (errno != ENOENT) return -1;
        if (mkdir(path, 0755) != 0 && errno != EEXIST) return -1;
        created = 1;
    }
    if (lstat(parent, &st) != 0 || !S_ISDIR(st.st_mode) ||
        lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    int fd = compat_open_dir(path, NULL);
    if (fd < 0) return -1;
    if (close(fd) != 0) return -1;
    return created;
}

static int compat_stat_entry(const char *dir, const char *name, struct stat *st) {
    char path[NF_BOOTSTRAP_COMPAT_PATH];
    if (compat_path(path, dir, name) != 0) return -1;
    if (lstat(path, st) == 0) return 1;
    return errno == ENOENT ? 0 : -1;
}

int nf_bootstrap_any_existing_path(const char *dir, const char *const *names, size_t count) {
    struct stat identity, observed;
    int fd = compat_open_dir(dir, &identity);
    if (fd < 0) return -1;
    if (!names || !count) { close(fd); errno = EINVAL; return -1; }
    int found = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!simple_name(names[i]) || compat_dir_unchanged(dir, &identity) != 0) {
            found = -1;
            break;
        }
        int state = compat_stat_entry(dir, names[i], &observed);
        if (state != 0) {
            found = state;
            break;
        }
    }
    close(fd);
    return found;
}

int nf_bootstrap_path_marker_present(const char *dir) {
    struct stat identity, marker;
    int fd = compat_open_dir(dir, &identity);
    if (fd < 0) return -1;
    int rc = compat_dir_unchanged(dir, &identity) == 0 ?
        compat_stat_entry(dir, NF_BOOTSTRAP_COMPAT_MARKER, &marker) : -1;
    close(fd);
    if (rc > 0 && (!S_ISREG(marker.st_mode) || marker.st_nlink != 1 ||
                   (marker.st_mode & 0777) != 0600)) {
        errno = EINVAL;
        return -1;
    }
    return rc;
}

static int compat_verify_bytes(const char *dir, const struct stat *identity,
                               const char *name, const unsigned char *data, size_t size) {
    char path[NF_BOOTSTRAP_COMPAT_PATH];
    struct stat st;
    if (compat_dir_unchanged(dir, identity) != 0 ||
        compat_path(path, dir, name) != 0) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_size < 0 || (uint64_t)st.st_size != (uint64_t)size) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    unsigned char buf[8192];
    size_t off = 0;
    while (off < size) {
        size_t want = size - off < sizeof(buf) ? size - off : sizeof(buf);
        ssize_t got = read(fd, buf, want);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0 || memcmp(buf, data + off, (size_t)got) != 0) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        off += (size_t)got;
    }
    char extra;
    ssize_t tail;
    do { tail = read(fd, &extra, 1); } while (tail < 0 && errno == EINTR);
    int saved = tail < 0 ? errno : 0;
    if (close(fd) != 0 && tail == 0) { tail = -1; saved = errno; }
    if (tail != 0 || compat_dir_unchanged(dir, identity) != 0) {
        errno = saved ? saved : EINVAL;
        return -1;
    }
    return 0;
}

static int compat_install_one(int dfd, const char *dir, const struct stat *identity,
                              const nf_bootstrap_asset *a) {
    if (!simple_name(a->name) || !a->data || !a->size) {
        errno = EINVAL;
        return -1;
    }
    char tmp_name[96], tmp[NF_BOOTSTRAP_COMPAT_PATH], dest[NF_BOOTSTRAP_COMPAT_PATH];
    int n = snprintf(tmp_name, sizeof(tmp_name), ".nf-install-%s", a->name);
    if (n < 0 || (size_t)n >= sizeof(tmp_name) ||
        compat_path(tmp, dir, tmp_name) != 0 ||
        compat_path(dest, dir, a->name) != 0) return -1;
    struct stat target, staged;
    if (compat_dir_unchanged(dir, identity) != 0) return -1;
    int present = compat_stat_entry(dir, a->name, &target);
    int pending = compat_stat_entry(dir, tmp_name, &staged);
    if (present < 0 || pending < 0) return -1;
    if (present && !S_ISREG(target.st_mode)) { errno = EINVAL; return -1; }
    if (pending) {
        if (!S_ISREG(staged.st_mode) || (staged.st_mode & 0777) != 0600) {
            errno = EINVAL;
            return -1;
        }
        int same = present && target.st_dev == staged.st_dev &&
                   target.st_ino == staged.st_ino;
        if ((same && staged.st_nlink != 2) || (!same && staged.st_nlink != 1)) {
            errno = EINVAL;
            return -1;
        }
        if (compat_dir_unchanged(dir, identity) != 0 ||
            unlink(tmp) != 0 || sync_dir(dfd) != 0) return -1;
    }
    if (present) {
        if (target.st_nlink != 1) { errno = EINVAL; return -1; }
        return 0;
    }
    if (compat_dir_unchanged(dir, identity) != 0) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int rc = put_bytes(fd, a->data, a->size);
    int saved = errno;
    if (close(fd) != 0 && rc == 0) { rc = -1; saved = errno; }
    if (rc != 0) { (void)unlink(tmp); errno = saved; return -1; }
    if (compat_dir_unchanged(dir, identity) != 0 || link(tmp, dest) != 0) {
        saved = errno;
        (void)unlink(tmp);
        errno = saved;
        return -1;
    }
    if (unlink(tmp) != 0 || sync_dir(dfd) != 0) return -1;
    return 1;
}

int nf_bootstrap_install_path(const char *dir,
                              const nf_bootstrap_asset *assets, size_t count) {
    if (!assets || !count) { errno = EINVAL; return -1; }
    struct stat identity, existing;
    int fd = compat_open_dir(dir, &identity);
    if (fd < 0) return -1;
    int rc = -1;
    int marked = compat_stat_entry(dir, NF_BOOTSTRAP_COMPAT_MARKER, &existing);
    if (marked < 0) goto done;
    if (marked > 0) {
        if (compat_verify_bytes(dir, &identity, NF_BOOTSTRAP_COMPAT_MARKER,
                                nf_bootstrap_marker_bytes, sizeof(nf_bootstrap_marker_bytes)-1) != 0)
            goto done;
        /* Resume only if every previously published asset is unmodified. */
        for (size_t i = 0; i < count; ++i) {
            int state = compat_stat_entry(dir, assets[i].name, &existing);
            if (state < 0) goto done;
            if (state > 0 && compat_verify_bytes(dir, &identity, assets[i].name,
                         assets[i].data, assets[i].size) != 0) goto done;
        }
    } else {
        const nf_bootstrap_asset marker = {
            NF_BOOTSTRAP_COMPAT_MARKER, nf_bootstrap_marker_bytes,
            sizeof(nf_bootstrap_marker_bytes)-1
        };
        if (compat_install_one(fd, dir, &identity, &marker) != 1) goto done;
    }
    for (size_t i = 0; i < count; ++i) {
        if (compat_install_one(fd, dir, &identity, &assets[i]) < 0) goto done;
    }
    for (size_t i = 0; i < count; ++i) {
        if (compat_verify_bytes(dir, &identity, assets[i].name,
                                assets[i].data, assets[i].size) != 0) goto done;
    }
    char marker_path[NF_BOOTSTRAP_COMPAT_PATH];
    if (compat_path(marker_path, dir, NF_BOOTSTRAP_COMPAT_MARKER) != 0 ||
        compat_dir_unchanged(dir, &identity) != 0 ||
        unlink(marker_path) != 0 || sync_dir(fd) != 0) goto done;
    rc = 1;
done:
    close(fd);
    return rc;
}
