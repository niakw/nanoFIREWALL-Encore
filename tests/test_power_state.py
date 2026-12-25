"""Host tests for PS5 power-request monitoring in nanoFirewall-Encore."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ps5_power_state.h"

static uint64_t fake_state_pattern;
static uint64_t fake_status_pattern;
static int fake_state_open_rc;
static int fake_status_open_rc;
static int fake_state_poll_rc;
static int fake_status_poll_rc;
static int fake_state_opens;
static int fake_status_opens;
static int fake_state_polls;
static int fake_status_polls;
static int fake_state_closes;
static int fake_status_closes;

int sceKernelOpenEventFlag(ps5_power_event_flag_t *event_flag, const char *name)
{
    if(!event_flag || !name)
        return -1;
    if(!strcmp(name, "SceSystemStateMgrInfo")) {
        fake_state_opens++;
        if(fake_state_open_rc < 0)
            return fake_state_open_rc;
        *event_flag = 10;
        return 0;
    }
    if(!strcmp(name, "SceSystemStateMgrStatus")) {
        fake_status_opens++;
        if(fake_status_open_rc < 0)
            return fake_status_open_rc;
        *event_flag = 20;
        return 0;
    }
    return -1;
}

int sceKernelPollEventFlag(ps5_power_event_flag_t event_flag, uint64_t bit_pattern,
                           unsigned int wait_mode, uint64_t *result_pattern)
{
    if(bit_pattern != UINT64_MAX || wait_mode != 2u || !result_pattern)
        return -1;
    if(event_flag == 10) {
        fake_state_polls++;
        if(fake_state_poll_rc < 0)
            return fake_state_poll_rc;
        *result_pattern = fake_state_pattern;
        return 0;
    }
    if(event_flag == 20) {
        fake_status_polls++;
        if(fake_status_poll_rc < 0)
            return fake_status_poll_rc;
        *result_pattern = fake_status_pattern;
        return 0;
    }
    return -1;
}

int sceKernelCloseEventFlag(ps5_power_event_flag_t event_flag)
{
    if(event_flag == 10)
        fake_state_closes++;
    if(event_flag == 20)
        fake_status_closes++;
    return 0;
}

static void reset_fakes(void)
{
    fake_state_pattern = 0;
    fake_status_pattern = 0;
    fake_state_open_rc = 0;
    fake_status_open_rc = 0;
    fake_state_poll_rc = 0;
    fake_status_poll_rc = 0;
    fake_state_opens = 0;
    fake_status_opens = 0;
    fake_state_polls = 0;
    fake_status_polls = 0;
    fake_state_closes = 0;
    fake_status_closes = 0;
}

static int poll_monitor(ps5_power_monitor *monitor, unsigned *state,
                        uint64_t *status)
{
    return ps5_power_monitor_poll(monitor, state, status);
}

int main(void)
{
    ps5_power_monitor monitor;
    unsigned state = 999u;
    uint64_t status = 999u;

    if(ps5_power_state_from_pattern(0x123403e8ULL) != 1000u)
        return 1;
    if(!ps5_power_status_requests_standby(0x400ULL))
        return 2;
    if(ps5_power_status_requests_standby(0x400ULL | 0x100ULL) ||
       ps5_power_status_requests_standby(0x400ULL | 0x200ULL))
        return 3;
    if(!ps5_power_status_shutdown_in_progress_only(1000u, 0x200000ULL) ||
       ps5_power_status_shutdown_in_progress_only(500u, 0x200000ULL) ||
       ps5_power_status_shutdown_in_progress_only(1000u, 0x200400ULL))
        return 4;

    /* Rest mode request is not a stop request. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 500u;
    fake_status_pattern = 0x400ULL | 0x200000ULL;
    for(int i = 0; i < 10; ++i) {
        if(poll_monitor(&monitor, &state, &status))
            return 5;
    }
    if(!ps5_power_monitor_available(&monitor) ||
       fake_state_opens != 1 || fake_status_opens != 1)
        return 6;
    ps5_power_monitor_close(&monitor);
    if(fake_state_closes != 1 || fake_status_closes != 1)
        return 7;

    /* ShellUI shutdown alone requires three consecutive polls. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 1000u;
    fake_status_pattern = 0x200000ULL;
    if(poll_monitor(&monitor, &state, &status))
        return 8;
    if(poll_monitor(&monitor, &state, &status))
        return 9;
    if(!poll_monitor(&monitor, &state, &status))
        return 10;
    if(state != 1000u || status != 0x200000ULL)
        return 11;
    if(poll_monitor(&monitor, &state, &status))
        return 12;

    /* Standby resets the ShellUI confirmation sequence. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 1000u;
    fake_status_pattern = 0x200000ULL;
    if(poll_monitor(&monitor, &state, &status))
        return 13;
    fake_status_pattern = 0x400ULL;
    if(poll_monitor(&monitor, &state, &status))
        return 14;
    fake_status_pattern = 0x200000ULL;
    if(poll_monitor(&monitor, &state, &status))
        return 15;
    if(poll_monitor(&monitor, &state, &status))
        return 16;
    if(!poll_monitor(&monitor, &state, &status))
        return 17;

    /* State 500 with ShellUI alone is not enough to confirm shutdown. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 500u;
    fake_status_pattern = 0x200000ULL;
    for(int i = 0; i < 5; ++i) {
        if(poll_monitor(&monitor, &state, &status))
            return 18;
    }

    /* SHUTDOWN_ON_GOING stops immediately. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 100u;
    fake_status_pattern = 0;
    if(!poll_monitor(&monitor, &state, &status) || state != 100u)
        return 19;

    /* Turn-off and reboot request bits stop immediately. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 1000u;
    fake_status_pattern = 0x100ULL;
    if(!poll_monitor(&monitor, &state, &status) || status != 0x100ULL)
        return 20;

    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 1000u;
    fake_status_pattern = 0x200ULL;
    if(!poll_monitor(&monitor, &state, &status) || status != 0x200ULL)
        return 21;

    /* Missing event flags fall back silently to the signal path. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_open_rc = -1;
    fake_status_open_rc = -1;
    if(poll_monitor(&monitor, &state, &status))
        return 22;
    if(ps5_power_monitor_available(&monitor) || fake_state_polls != 0 ||
       fake_status_polls != 0)
        return 23;

    /* Poll failure closes the handle and does not fake a stop. */
    reset_fakes();
    memset(&monitor, 0, sizeof(monitor));
    fake_state_pattern = 1000u;
    fake_status_pattern = 0;
    if(poll_monitor(&monitor, &state, &status))
        return 24;
    fake_state_poll_rc = -1;
    fake_status_poll_rc = -1;
    if(poll_monitor(&monitor, &state, &status))
        return 25;
    if(ps5_power_monitor_available(&monitor) ||
       fake_state_closes != 1 || fake_status_closes != 1)
        return 26;
    if(poll_monitor(&monitor, &state, &status))
        return 27;

    puts("power-state-ok");
    return 0;
}
"""


class PowerStateTests(unittest.TestCase):
    def test_header_contract_and_runtime_integration(self):
        src = (ROOT / "src" / "runtime_main.c").read_text(encoding="utf-8")
        header = (ROOT / "src" / "ps5_power_state.h").read_text(encoding="utf-8")
        self.assertIn('#include "ps5_power_state.h"', src)
        for token in (
            '"SceSystemStateMgrInfo"',
            '"SceSystemStateMgrStatus"',
            "PS5_POWER_STATE_SHUTDOWN_ON_GOING 100u",
            "PS5_POWER_STATUS_TURN_OFF_REQUEST 0x100ULL",
            "PS5_POWER_STATUS_REBOOT_REQUEST 0x200ULL",
            "PS5_POWER_STATUS_ENTER_STANDBY_REQUEST 0x400ULL",
            "PS5_POWER_STATUS_SHELLUI_SHUTDOWN_IN_PROGRESS 0x200000ULL",
            "PS5_POWER_SHELLUI_CONFIRM_POLLS 3u",
        ):
            self.assertIn(token, header)
        self.assertIn("static int check_power_stop(void);", src)
        self.assertIn("if(check_power_stop()) return 1;", src)
        self.assertIn("pthread_mutex_lock(&g_power_monitor_lock);", src)
        self.assertIn("pthread_mutex_unlock(&g_power_monitor_lock);", src)
        self.assertIn('lifecycle power-request=SHUTDOWN state=%u status=0x%llx', src)
        self.assertIn('"SceSystemStateMgrInfo"', header)
        self.assertIn('"SceSystemStateMgrStatus"', header)

        main = src.split("int main(void) {", 1)[1]
        self.assertIn("ps5_power_monitor_open(&g_power_monitor);", main)
        self.assertIn("ps5_power_monitor_close(&g_power_monitor);", main)
        self.assertIn('power-monitor=%s', main)
        self.assertIn("startup cancelled before policy load; no network changes", main)
        self.assertIn("startup cancelled before runtime admission", main)

        sleep_fn = src.split("static void sleep_ms(uint32_t milliseconds) {", 1)[1]
        sleep_fn = sleep_fn.split("\n}\n", 1)[0]
        self.assertGreaterEqual(sleep_fn.count("(void)check_power_stop();"), 2)

        packet = src.split("static int run_packet_runtime(", 1)[1]
        packet = packet.split("static int run_observe_runtime(", 1)[0]
        self.assertLess(packet.index("if(check_power_stop() || !g_running) return 0;"),
                        packet.index("nf_ipfw_backend_ps5_open("))
        start = packet.index("nf_packet_runtime_start(&runtime, monotonic_ms());")
        self.assertLess(packet.index("(void)check_power_stop();", start),
                        packet.index("if(result==NF_PACKET_RUNTIME_OK && g_running)", start))
        self.assertIn("if (!g_running) break;", packet)

        observe = src.split("static int run_observe_runtime(", 1)[1]
        observe = observe.split("static int run_route_runtime(", 1)[0]
        self.assertIn("if(check_power_stop()) return 0;", observe)
        self.assertIn("(void)check_power_stop();", observe.split("while(g_running) {", 1)[1])

        route = src.split("static int run_route_runtime(", 1)[1]
        route = route.split("int main(void) {", 1)[0]
        self.assertIn("if(check_power_stop() || !g_running) return 0;", route)
        self.assertLess(route.rindex("(void)check_power_stop();"),
                        route.index("nf_runtime_start(&runtime);"))
        self.assertIn("lifecycle phase=STOP_BEGIN path=route signal=%d", route)

        self.assertIn("lifecycle phase=STOP_BEGIN path=packet signal=%d runtime=%s",
                      src)
        self.assertIn(
            "lifecycle phase=STOP_RETURN signal=%d exit=%d; power-transition=UNVERIFIED",
            src,
        )

    def test_power_state_machine_with_mock_event_flags(self):
        with tempfile.TemporaryDirectory() as td:
            c = Path(td) / "power_test.c"
            exe = Path(td) / "power_test"
            c.write_text(HARNESS, encoding="utf-8")
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 f"-I{ROOT / 'src'}", str(c), "-o", str(exe)],
                check=True,
            )
            out = subprocess.check_output([str(exe)], text=True)
            self.assertEqual(out.strip(), "power-state-ok")


if __name__ == "__main__":
    unittest.main()
