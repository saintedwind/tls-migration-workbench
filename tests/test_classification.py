import unittest
from tls_workbench.runner import classify


class GroupClassification(unittest.TestCase):
    def test_unrecognized_group_is_unknown(self):
        raw = "Verification: OK\nNegotiated TLS1.3 group: FutureHybridGroup\n"
        self.assertEqual(classify(raw, 0)["status"], "unknown")

    def test_known_groups_and_missing_evidence(self):
        for group, expected in [("X25519", "classical_observed"),
                                ("X25519MLKEM768", "hybrid_observed")]:
            with self.subTest(group=group):
                raw = f"Verification: OK\nPeer Temp Key: {group}, 253 bits\n"
                self.assertEqual(classify(raw, 0)["status"], expected)
                self.assertEqual(classify(raw.replace("Verification: OK", ""), 0)["status"], "unknown")
                self.assertEqual(classify(raw, 1)["status"], "connection_failed")
