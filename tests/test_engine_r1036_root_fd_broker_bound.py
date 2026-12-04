"""R1036 root-FD replay adapter allowlist; no installation or elevation.

Only a GitHub ephemeral root fixture may execute the Linux protected adapter;
source tests here run on both Windows and Linux under any user.
"""
from pathlib import Path
import unittest

from installer_engine.engine import EngineError
from installer_engine.broker_replay import BrokerReplayFixtureLedger
from tests import test_engine_universal_install as _common_tests

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "installer_engine/universal_install.py"
RUNNER = ROOT / "tests/r1036_hosted_root_broker_bound_qa.py"
CI = ROOT / ".github/workflows/ci.yml"


class RootFdBrokerBoundary(unittest.TestCase):
    def test_exact_root_adapter_is_explicitly_checked_not_any_subclass(self):
        src = ENGINE.read_text("utf8")
        self.assertIn("def _broker_fixture_ledger_allowed(", src)
        self.assertIn("type(ledger) is BrokerReplayFixtureLedger", src)
        self.assertIn("type(ledger) is LinuxProtectedReplayLedger", src)
        self.assertIn('self.platform == "linux-x86_64"', src)
        self.assertIn("os.geteuid() == 0", src)
        self.assertIn("ledger.control.platform == self.platform", src)
        self.assertEqual(src.count('require(self._broker_fixture_ledger_allowed(ledger),'), 2)

    def test_subclass_masquerading_as_ordinary_fixture_is_denied(self):
        case = _common_tests.UniversalInstallCrossPlatform()
        case.setUp()
        try:
            class ForgedLedger(BrokerReplayFixtureLedger):
                pass

            ledger = ForgedLedger(case.base / "forged-broker", case.platform)
            with self.assertRaisesRegex(EngineError, "UNIVERSAL_BROKER_LEDGER_REQUIRED"):
                case.core.execute_broker_bound(
                    ledger, *case.broker_bound_install_inputs())
            self.assertFalse(case.core.journal.exists())
            self.assertEqual(ledger.inspect_fixture()["used_ids"], 0)
        finally:
            case.doCleanups()

    def test_root_qa_has_native_runner_authority_and_no_product_promotion(self):
        src = RUNNER.read_text("utf8")
        for marker in (
            "root_identity_guard()",
            "LinuxProtectedReplayLedger",
            "TrustedLinuxRootFD",
            "UniversalInstallCrossPlatform",
            "execute_broker_bound(",
            "recover_broker_bound(",
            "R1036_ROOT_FD_BROKER_COMMON_ENGINE_PASS_FIXTURE",
            '"native_product_installation_accepted": False',
            '"publisher_authenticated": False',
            '"privileged_broker_implemented": False',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, src)
        self.assertNotIn("systemctl", src)
        self.assertNotIn("sudo ", src)
        workflow = CI.read_text("utf8")
        self.assertIn("R1036 exact protected root-ledger through SAME common engine", workflow)
        self.assertIn("r1036_hosted_root_broker_bound_qa.py", workflow)
        self.assertIn("R1036_ROOT_FD_BROKER_COMMON_ENGINE_PASS_FIXTURE", workflow)


if __name__ == "__main__":
    unittest.main()