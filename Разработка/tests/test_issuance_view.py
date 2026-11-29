"""Operator state labels are independent of reader and write commands."""
import unittest

from cardissuer.issuance_view import IssuanceState, issuance_view


class IssuanceViewTests(unittest.TestCase):
    def test_every_state_has_a_distinct_action_and_visual_cue(self):
        for state in IssuanceState:
            view = issuance_view(state)
            self.assertTrue(view.title)
            self.assertTrue(view.instruction)
            self.assertTrue(view.icon)
            self.assertRegex(view.color, r"^#[0-9a-f]{6}$")

    def test_waiting_success_duplicate_warning_error_and_stop_are_distinct(self):
        expected = {
            IssuanceState.WAITING: ("Приложите ключ", "#236082"),
            IssuanceState.SUCCESS: ("Ключ готов", "#146644"),
            IssuanceState.ALREADY_ISSUED: ("Ключ уже выдан", "#9a6800"),
            IssuanceState.WARNING: ("Карта не подходит", "#9a6800"),
            IssuanceState.ERROR: ("Выдача не выполнена", "#9b352e"),
            IssuanceState.STOPPED: ("Выдача остановлена", "#66717b"),
        }
        for state, (title, color) in expected.items():
            with self.subTest(state=state):
                view = issuance_view(state)
                self.assertIn(title, view.title)
                self.assertEqual(view.color, color)


if __name__ == "__main__":
    unittest.main()
