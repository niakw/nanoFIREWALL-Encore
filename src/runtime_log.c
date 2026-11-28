#define _POSIX_C_SOURCE 200809L
#include "runtime_log.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOG_MAX (1024u * 1024u)
static int log_fd = -1;
static size_t log_size;
static char current_path[256], previous_path[256];

void nf_log_close(void) {
    if (log_fd >= 0) {
        (void)close(log_fd);
        log_fd = -1;
    }
}

static int rotate(void) {
    nf_log_close();
    struct stat st;
    if (lstat(current_path, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1 ||
            rename(current_path, previous_path) != 0)
            return -1;
    } else if (errno != ENOENT) {
        return -1;
    }
    log_fd = open(current_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    log_size = 0;
    return log_fd < 0 ? -1 : 0;
}

int nf_log_open(const char *path, const char *previous) {
    if (!path || !previous || !strcmp(path, previous) ||
        strlen(path) >= sizeof(current_path) ||
        strlen(previous) >= sizeof(previous_path))
        return -1;
    nf_log_close();
    strcpy(current_path, path);
    strcpy(previous_path, previous);
    return rotate();
}

int nf_log_printf(const char *format, ...) {
    int saved = errno;
    char message[1024], line[1152], stamp[40] = "time-unavailable";
    va_list args;
    va_start(args, format);
    int n = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (n < 0) { errno = saved; return -1; }
    message[sizeof(message)-1] = 0;
    (void)fputs(message, stdout);
    (void)fflush(stdout);
    if (log_fd >= 0) {
        time_t now = time(NULL);
        struct tm utc;
        if (gmtime_r(&now, &utc))
            (void)strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
        int length = snprintf(line, sizeof(line), "[%s] %s%s", stamp, message,
                              message[0] && message[strlen(message)-1]=='\n' ? "" : "\n");
        if (length > 0 && (size_t)length < sizeof(line)) {
            if (log_size + (size_t)length > LOG_MAX && rotate() != 0)
                (void)fputs("[nanofirewall] log rotation failed\n", stderr);
            if (log_fd >= 0) {
                size_t off = 0;
                while (off < (size_t)length) {
                    ssize_t w = write(log_fd, line + off, (size_t)length - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) {
                        (void)fputs("[nanofirewall] persistent log write failed\n", stderr);
                        nf_log_close();
                        break;
                    }
                    off += (size_t)w;
                    log_size += (size_t)w;
                }
            }
        }
    }
    errno = saved;
    return n;
}

int nf_log_puts(const char *message) {
    return nf_log_printf("%s\n", message);
}
