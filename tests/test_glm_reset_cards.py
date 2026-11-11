"""Offline checks: never contact a vendor or consume a real reset card."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "glm_reset_cards", Path(__file__).resolve().parents[1] / "scripts/glm_reset_cards.py")
glm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(glm)


def card(**changes):
    return {"recordId": 123, "available": True, "expireTime": "2099-01-01 12:00:00",
            "grantType": "GIFT", "resetType": "FIVE_HOUR", **changes}


class FakeClient:
    def __init__(self, changed=False):
        self.reads = 0
        self.used = []
        self.changed = changed

    def cards(self):
        self.reads += 1
        return [card(available=not (self.changed and self.reads > 1))]

    def use(self, value):
        self.used.append(value)


class ResetTests(unittest.TestCase):
    def test_cancel_and_list_only_never_spend(self):
        for answers, listing in [(["1", "no"], False), ([], True), (["q"], False)]:
            client = FakeClient()
            with patch("builtins.input", side_effect=answers), patch("builtins.print"):
                glm.interact(client, listing)
            self.assertEqual(client.used, [])

    def test_selected_card_spent_once_after_confirmation(self):
        client = FakeClient()
        with patch("builtins.input", side_effect=["1", "USE"]), patch("builtins.print"):
            glm.interact(client)
        self.assertEqual(client.used, [card()])

    def test_changed_card_never_spent(self):
        client = FakeClient(changed=True)
        with patch("builtins.input", side_effect=["1"]), patch("builtins.print"):
            glm.interact(client)
        self.assertEqual(client.used, [])

    def test_invalid_or_expired_card_cannot_send_post(self):
        client = glm.Client("bigmodel", "offline-test")
        for changes in [{"recordId": None}, {"recordId": 0}, {"recordId": False},
                        {"available": False}, {"expireTime": "unknown"},
                        {"expireTime": "2000-01-01 00:00:00"}]:
            with patch.object(client, "call") as call:
                with self.assertRaises(glm.ApiError):
                    client.use(card(**changes))
                call.assert_not_called()

    def test_payload_preserves_id_grant_and_unique_request_id(self):
        client = glm.Client("zai", "offline-test")
        with patch.object(client, "call") as call:
            client.use(card())
            first = call.call_args.args
            client.use(card())
            second = call.call_args.args
        self.assertEqual(first[0], "use")
        self.assertEqual(first[1]["recordId"], 123)
        self.assertEqual(first[1]["grantType"], "GIFT")
        self.assertEqual(first[1]["targetType"], "PERSONAL")
        self.assertNotEqual(first[1]["requestId"], second[1]["requestId"])

    def test_unknown_format_and_beijing_expiry(self):
        with self.assertRaises(glm.ApiError):
            glm.parse_cards({"unexpected": []})
        self.assertEqual(glm.expiry("2099-01-01 12:00:00").utcoffset().total_seconds(), 28800)
        self.assertEqual(glm.parse_cards({"fiveHourResets": [], "weekResets": []}), [])


if __name__ == "__main__":
    unittest.main()
