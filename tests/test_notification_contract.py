"""Native PS5 startup notifications must never claim unqualified filtering."""
from pathlib import Path
import unittest

RUNTIME = (Path(__file__).resolve().parents[1] / "src" / "runtime_main.c")


class StartupNotificationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = RUNTIME.read_text(encoding="utf-8")

    def test_native_ps5_notification_abi_and_bounded_message(self):
        src = self.src
        self.assertIn("int sceKernelSendNotificationRequest(int, void *, size_t, int);", src)
        self.assertIn("char unused[45];", src)
        self.assertIn("char message[3075];", src)
        self.assertIn("snprintf(request.message, sizeof(request.message)", src)
        self.assertIn("sceKernelSendNotificationRequest(0, &request, sizeof(request), 0)", src)
        self.assertIn("if (rc != 0)", src)

    def test_notification_never_runs_in_signal_handler(self):
        handler = self.src.split("static void on_signal(int signal_number) {", 1)[1].split("}", 1)[0]
        self.assertNotIn("notify", handler.lower())
        self.assertNotIn("log", handler.lower())

    def test_initial_toast_does_not_claim_enforcement(self):
        launch = self.src.split("int main(void) {", 1)[1]
        self.assertIn('nf_notify_launch("startup", "LOADING - policy not yet active")', launch)
        self.assertLess(launch.index("LOADING - policy not yet active"),
                        launch.index("nf_ps5_load_policy("))

    def test_observe_mode_never_claims_filtering(self):
        observe = self.src.split("static int run_observe_runtime(", 1)[1].split(
            "static int run_route_runtime(", 1)[0]
        self.assertIn('"OBSERVE ONLY - no filtering"', observe)

    def test_success_only_after_runtime_admission(self):
        packet = self.src.split("static int run_packet_runtime(", 1)[1].split(
            "static int run_observe_runtime(", 1)[0]
        self.assertIn("if (g_running && result == NF_PACKET_RUNTIME_OK)", packet)
        self.assertLess(packet.index("(void)publish_packet_status(app, result"),
                        packet.index("RUNNING - filtering unverified"))
        self.assertIn("NF_STATUS_POLICY_ROUTE_ISOLATION_V1", packet)
        self.assertIn("NF_STATUS_POLICY_NATIVE_SELECTIVE_V1", packet)
        self.assertIn("NF_STATUS_POLICY_PACKET_FILTER_V1", packet)
        self.assertIn('"RUNNING - filtering unverified"', packet)
        route = self.src.split("static int run_route_runtime(", 1)[1].split(
            "int main(void) {", 1)[0]
        self.assertIn("result == NF_RUNTIME_OK &&", route)
        self.assertIn("runtime.session.state == NF_STATE_VERIFIED", route)
        self.assertIn('"NOT VERIFIED - see logs"', route)


if __name__ == "__main__":
    unittest.main()
