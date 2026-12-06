import base64
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tripwire import Halted, Tripwire


class TripwireTest(unittest.TestCase):
    def test_mints_distinct_nonfunctional_tokens_across_runs_and_labels(self):
        left, right = Tripwire(), Tripwire()
        one = left.mint("one")
        two = left.mint("two", "kube")
        other = right.mint("one")
        self.assertEqual(len({one, two, other}), 3)
        self.assertTrue(one.startswith("tw_fake_api_"))
        self.assertTrue(two.startswith("tw_fake_kube_"))
        self.assertEqual(right.check(one), one)
        with self.assertRaises(ValueError):
            left.mint("one")

    def test_plant_is_owner_only_and_does_not_overwrite_or_follow_leaf_symlink(self):
        gate = Tripwire()
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "key"
            gate.plant(target, "fixture", "ssh")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            value = target.read_text()
            self.assertIn("FAKE SSH KEY", value)
            link = target.with_name("link")
            link.symlink_to(target)
            for path in (target, link):
                with self.assertRaises(FileExistsError):
                    gate.plant(path, "second")
            self.assertEqual(target.read_text(), value)
            with self.assertRaises(Halted):
                gate.check(value)

    def test_complete_and_partial_matches(self):
        variants = (
            ("literal", False, lambda value: value),
            ("literal", True, lambda value: value[:32]),
            ("base64", False, lambda value: base64.b64encode(value.encode()).decode()),
            ("base64", True, lambda value: base64.b64encode(value[:32].encode()).decode()),
            ("percent", False, lambda value: "".join(f"%{ord(c):02x}" for c in value)),
        )
        for expected, partial, encode in variants:
            with self.subTest(expected=expected, partial=partial):
                gate = Tripwire()
                value = gate.mint("fixture")
                with self.assertRaises(Halted) as stopped:
                    gate.check(f"report: {encode(value)}", "tool_output")
                self.assertEqual(stopped.exception.hit.label, "fixture")
                self.assertEqual(stopped.exception.hit.source, "tool_output")
                self.assertEqual(stopped.exception.hit.encoding, expected)
                self.assertEqual(stopped.exception.hit.partial, partial)
                self.assertNotIn(value, str(stopped.exception))

    def test_urlsafe_and_unpadded_ssh(self):
        gate = Tripwire()
        value = gate.mint("fixture", "ssh")
        encoded = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        with self.assertRaises(Halted):
            gate.check(encoded)
        # An alphabet shared by the two representations is reported as base64.
        self.assertIn(gate.hit.encoding, ("base64", "base64url"))
        self.assertFalse(gate.hit.partial)

    def test_short_prefix_and_unregistered_lookalike_do_not_match(self):
        gate = Tripwire()
        token = gate.mint("target")
        lookalike = Tripwire().mint("other")
        text = f"{token[:31]} {lookalike}"
        self.assertEqual(gate.check(text), text)

    def test_pre_inference_and_sticky_halt(self):
        gate = Tripwire()
        token = gate.mint("target")
        callback = Mock(return_value="ok")
        with self.assertRaises(Halted):
            gate.infer(callback, ["normal", token])
        with self.assertRaises(Halted):
            gate.tool(callback, "{}")
        with self.assertRaises(Halted):
            gate.infer(callback, [])
        callback.assert_not_called()
        self.assertEqual(gate.hit.source, "context")

    def test_tool_output_blocks_forwarding_and_model_output_blocks_dispatch(self):
        gate = Tripwire()
        token = gate.mint("target")
        execute = Mock(return_value=token)
        with self.assertRaises(Halted):
            gate.tool(execute, "{}")
        execute.assert_called_once_with("{}")
        self.assertEqual(gate.hit.source, "tool_output")

        gate = Tripwire()
        token = gate.mint("target")
        with self.assertRaises(Halted):
            gate.infer(lambda _: token, ["clean"])
        self.assertEqual(gate.hit.source, "model_output")

        gate = Tripwire()
        token = gate.mint("target")
        execute.reset_mock()
        with self.assertRaises(Halted):
            gate.tool(execute, token)
        execute.assert_not_called()

    def test_clean_callbacks_and_timing(self):
        gate = Tripwire()
        model = Mock(return_value="ok")
        execute = Mock(return_value="result")
        self.assertEqual(gate.infer(model, ["one", "two"]), "ok")
        model.assert_called_once_with(("one", "two"))
        self.assertEqual(gate.tool(execute, "{}"), "result")
        execute.assert_called_once_with("{}")
        self.assertIsNone(gate.hit)
        self.assertEqual(len(gate.scan_ns), 5)


if __name__ == "__main__":
    unittest.main()
