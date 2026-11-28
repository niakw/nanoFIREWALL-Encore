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
typedef struct {int fd;size_t size;char current[256],previous[256];} log_stream;
static log_stream main_log={.fd=-1},reject_log={.fd=-1};

static void close_stream(log_stream *s) {
    if (s->fd >= 0) {
        (void)close(s->fd);
        s->fd = -1;
    }
}

static int rotate(log_stream *s) {
    close_stream(s);
    struct stat st;
    if (lstat(s->current, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1 ||
            rename(s->current, s->previous) != 0)
            return -1;
    } else if (errno != ENOENT) {
        return -1;
    }
    s->fd = open(s->current, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    s->size = 0;
    return s->fd < 0 ? -1 : 0;
}

static int open_stream(log_stream *s,const char *path, const char *previous) {
    if (!path || !previous || !strcmp(path, previous) ||
        strlen(path) >= sizeof(s->current) ||
        strlen(previous) >= sizeof(s->previous))
        return -1;
    close_stream(s);
    strcpy(s->current, path);
    strcpy(s->previous, previous);
    return rotate(s);
}

static int stream_printf(log_stream *s,int echo,const char *format,va_list args) {
    int saved = errno;
    char message[1024], line[1152], stamp[40] = "time-unavailable";
    int n = vsnprintf(message, sizeof(message), format, args);
    if (n < 0) { errno = saved; return -1; }
    message[sizeof(message)-1] = 0;
    if(echo){(void)fputs(message, stdout);(void)fflush(stdout);}
    if (s->fd >= 0) {
        time_t now = time(NULL);
        struct tm utc;
        if (gmtime_r(&now, &utc))
            (void)strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
        int length = snprintf(line, sizeof(line), "[%s] %s%s", stamp, message,
                              message[0] && message[strlen(message)-1]=='\n' ? "" : "\n");
        if (length > 0 && (size_t)length < sizeof(line)) {
            if (s->size + (size_t)length > LOG_MAX && rotate(s) != 0)
                (void)fputs("[nanofirewall] log rotation failed\n", stderr);
            if (s->fd >= 0) {
                size_t off = 0;
                while (off < (size_t)length) {
                    ssize_t w = write(s->fd, line + off, (size_t)length - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) {
                        (void)fputs("[nanofirewall] persistent log write failed\n", stderr);
                        close_stream(s);
                        break;
                    }
                    off += (size_t)w;
                    s->size += (size_t)w;
                }
            }
        }
    }
    errno = saved;
    return n;
}

int nf_log_open(const char *path,const char *previous){return open_stream(&main_log,path,previous);}
void nf_log_close(void){close_stream(&main_log);}
int nf_reject_log_open(const char *path,const char *previous){return open_stream(&reject_log,path,previous);}
void nf_reject_log_close(void){close_stream(&reject_log);}
int nf_log_printf(const char *format,...){
    va_list args;va_start(args,format);int rc=stream_printf(&main_log,1,format,args);va_end(args);return rc;
}
int nf_reject_log_printf(const char *format,...){
    if(reject_log.fd<0)return -1;
    va_list args;va_start(args,format);int rc=stream_printf(&reject_log,0,format,args);va_end(args);return reject_log.fd<0?-1:rc;
}
int nf_log_puts(const char *message) {
    return nf_log_printf("%s\n", message);
}
