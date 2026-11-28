#ifndef NF_RUNTIME_LOG_H
#define NF_RUNTIME_LOG_H
int nf_log_open(const char *path, const char *previous);
void nf_log_close(void);
int nf_log_printf(const char *format, ...) __attribute__((format(printf,1,2)));
int nf_log_puts(const char *message);
int nf_reject_log_open(const char *,const char *);
void nf_reject_log_close(void);
int nf_reject_log_printf(const char *,...) __attribute__((format(printf,1,2)));
#endif
