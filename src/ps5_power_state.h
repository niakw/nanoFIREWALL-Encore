#ifndef PS5_POWER_STATE_H
#define PS5_POWER_STATE_H

/* Shared, allocation-free PS5 power request helpers.
 *
 * The event flag names are the public SceSystemStateMgrInfo and
 * SceSystemStateMgrStatus flags used by the firmware. Polling is
 * best-effort: when a flag cannot be opened or polled, the caller keeps its
 * existing signal-based stop path. A detected request is never proof that the
 * console completed a power transition. */

#include <stdint.h>

#define PS5_POWER_STATE_INVALID 0u
#define PS5_POWER_STATE_INITIALIZING 10u
#define PS5_POWER_STATE_SHUTDOWN_ON_GOING 100u
#define PS5_POWER_STATE_POWER_SAVING 200u
#define PS5_POWER_STATE_SUSPEND_ON_GOING 300u
#define PS5_POWER_STATE_MAIN_ON_STANDBY 500u
#define PS5_POWER_STATE_WORKING 1000u

#define PS5_POWER_STATUS_TURN_OFF_REQUEST 0x100ULL
#define PS5_POWER_STATUS_REBOOT_REQUEST 0x200ULL
#define PS5_POWER_STATUS_ENTER_STANDBY_REQUEST 0x400ULL
#define PS5_POWER_STATUS_SHELLUI_SHUTDOWN_IN_PROGRESS 0x200000ULL

#define PS5_POWER_EVENT_FLAG_ALL_BITS UINT64_MAX
#define PS5_POWER_EVENT_WAITMODE_OR 2u
/* ShellUI shutdown alone can overlap a rest-mode entry. Confirm it over
 * several consecutive polls before using the one-way stop path. */
#define PS5_POWER_SHELLUI_CONFIRM_POLLS 3u

typedef intptr_t ps5_power_event_flag_t;

int sceKernelOpenEventFlag(ps5_power_event_flag_t *event_flag, const char *name);
int sceKernelPollEventFlag(ps5_power_event_flag_t event_flag, uint64_t bit_pattern,
                           unsigned int wait_mode, uint64_t *result_pattern);
int sceKernelCloseEventFlag(ps5_power_event_flag_t event_flag);

typedef struct {
    ps5_power_event_flag_t state_flag;
    ps5_power_event_flag_t status_flag;
    int opened;
    int stop_requested;
    int stop_reported;
    unsigned shellui_pending_polls;
    unsigned stop_state;
    uint64_t stop_status;
} ps5_power_monitor;

static inline unsigned ps5_power_state_from_pattern(uint64_t pattern)
{
    return (unsigned)(pattern & 0xffffu);
}

static inline int ps5_power_status_requests_standby(uint64_t status)
{
    return (status & PS5_POWER_STATUS_ENTER_STANDBY_REQUEST) != 0 &&
           (status & (PS5_POWER_STATUS_TURN_OFF_REQUEST |
                      PS5_POWER_STATUS_REBOOT_REQUEST)) == 0;
}

static inline int ps5_power_requests_stop_now(unsigned state, uint64_t status)
{
    if(state == PS5_POWER_STATE_SHUTDOWN_ON_GOING)
        return 1;
    return (status & (PS5_POWER_STATUS_TURN_OFF_REQUEST |
                      PS5_POWER_STATUS_REBOOT_REQUEST)) != 0;
}

static inline int ps5_power_status_shutdown_in_progress_only(unsigned state,
                                                             uint64_t status)
{
    return (status & PS5_POWER_STATUS_SHELLUI_SHUTDOWN_IN_PROGRESS) != 0 &&
           state != PS5_POWER_STATE_MAIN_ON_STANDBY &&
           !ps5_power_status_requests_standby(status);
}

static inline void ps5_power_monitor_open(ps5_power_monitor *monitor)
{
    uint64_t pattern = 0;
    if(!monitor || monitor->opened)
        return;
    monitor->opened = 1;
    monitor->state_flag = -1;
    monitor->status_flag = -1;
    monitor->stop_requested = 0;
    monitor->stop_reported = 0;
    monitor->shellui_pending_polls = 0;
    if(sceKernelOpenEventFlag(&monitor->state_flag,
                              "SceSystemStateMgrInfo") < 0)
        monitor->state_flag = -1;
    else if(sceKernelPollEventFlag(monitor->state_flag,
                                   PS5_POWER_EVENT_FLAG_ALL_BITS,
                                   PS5_POWER_EVENT_WAITMODE_OR,
                                   &pattern) < 0) {
        (void)sceKernelCloseEventFlag(monitor->state_flag);
        monitor->state_flag = -1;
    }
    if(sceKernelOpenEventFlag(&monitor->status_flag,
                              "SceSystemStateMgrStatus") < 0)
        monitor->status_flag = -1;
    else if(sceKernelPollEventFlag(monitor->status_flag,
                                   PS5_POWER_EVENT_FLAG_ALL_BITS,
                                   PS5_POWER_EVENT_WAITMODE_OR,
                                   &pattern) < 0) {
        (void)sceKernelCloseEventFlag(monitor->status_flag);
        monitor->status_flag = -1;
    }
}

static inline void ps5_power_monitor_close(ps5_power_monitor *monitor)
{
    if(!monitor)
        return;
    if(monitor->state_flag >= 0)
        (void)sceKernelCloseEventFlag(monitor->state_flag);
    if(monitor->status_flag >= 0)
        (void)sceKernelCloseEventFlag(monitor->status_flag);
    monitor->state_flag = -1;
    monitor->status_flag = -1;
    monitor->opened = 0;
}

static inline int ps5_power_monitor_available(const ps5_power_monitor *monitor)
{
    return monitor && monitor->opened &&
           (monitor->state_flag >= 0 || monitor->status_flag >= 0);
}

/* Returns 1 once when a stop request is accepted. state_out/status_out are
 * valid for that call. Later calls return 0 because stop_reported is set. */
static inline int ps5_power_monitor_poll(ps5_power_monitor *monitor,
                                         unsigned *state_out,
                                         uint64_t *status_out)
{
    uint64_t state_pattern = 0;
    uint64_t status_pattern = 0;
    unsigned state = PS5_POWER_STATE_INVALID;
    int have_state = 0;
    int have_status = 0;
    int stop_now;
    int possible_shutdown;

    if(!monitor)
        return 0;
    if(!monitor->opened)
        ps5_power_monitor_open(monitor);
    if(monitor->stop_reported)
        return 0;
    if(monitor->state_flag >= 0) {
        if(sceKernelPollEventFlag(monitor->state_flag,
                                  PS5_POWER_EVENT_FLAG_ALL_BITS,
                                  PS5_POWER_EVENT_WAITMODE_OR,
                                  &state_pattern) < 0) {
            (void)sceKernelCloseEventFlag(monitor->state_flag);
            monitor->state_flag = -1;
        } else {
            state = ps5_power_state_from_pattern(state_pattern);
            have_state = 1;
        }
    }
    if(monitor->status_flag >= 0) {
        if(sceKernelPollEventFlag(monitor->status_flag,
                                  PS5_POWER_EVENT_FLAG_ALL_BITS,
                                  PS5_POWER_EVENT_WAITMODE_OR,
                                  &status_pattern) < 0) {
            (void)sceKernelCloseEventFlag(monitor->status_flag);
            monitor->status_flag = -1;
            status_pattern = 0;
        } else {
            have_status = 1;
        }
    }
    if(!have_state && !have_status)
        return 0;

    stop_now = ps5_power_requests_stop_now(state, status_pattern);
    possible_shutdown = have_status &&
        ps5_power_status_shutdown_in_progress_only(state, status_pattern);
    if(possible_shutdown) {
        if(monitor->shellui_pending_polls < PS5_POWER_SHELLUI_CONFIRM_POLLS)
            monitor->shellui_pending_polls++;
    } else {
        monitor->shellui_pending_polls = 0;
    }
    if(!stop_now &&
       monitor->shellui_pending_polls < PS5_POWER_SHELLUI_CONFIRM_POLLS)
        return 0;

    monitor->stop_requested = 1;
    monitor->stop_reported = 1;
    monitor->stop_state = state;
    monitor->stop_status = status_pattern;
    if(state_out)
        *state_out = state;
    if(status_out)
        *status_out = status_pattern;
    return 1;
}

#endif
