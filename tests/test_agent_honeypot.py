import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_honeypot import Action, Event, HoneypotDefence


class HoneypotTests(unittest.TestCase):
    def test_legitimate_user_allowed(self):
        defence = HoneypotDefence()
        action, profile = defence.inspect(Event("u1", "/dashboard", "Mozilla/5.0", 30.0))
        self.assertEqual(action, Action.ALLOW)
        self.assertEqual(profile.score, 0)

    def test_decoy_hit_watches_human(self):
        defence = HoneypotDefence()
        action, _ = defence.inspect(Event("u2", "/.env.old", "Mozilla/5.0", 5.0))
        self.assertEqual(action, Action.WATCH)

    def test_agent_gets_distracted(self):
        defence = HoneypotDefence()
        action, _ = defence.inspect(
            Event("a1", "/internal/agent-tools", "LangChain-Agent/1.0", 5.0))
        self.assertEqual(action, Action.DISTRACT)

    def test_decoy_token_blocks(self):
        defence = HoneypotDefence()
        defence.inspect(Event("a2", "/debug/playground", "agent", 5.0))
        action, profile = defence.inspect(
            Event("a2", "/login", "agent", 5.0, payload="sk-decoy-do-not-use"))
        self.assertEqual(action, Action.BLOCK)
        self.assertEqual(profile.token_hits, 1)

    def test_invalid_thresholds_rejected(self):
        with self.assertRaises(ValueError):
            HoneypotDefence(block_threshold=40, distract_threshold=40)

    def test_actors_scored_independently(self):
        defence = HoneypotDefence()
        defence.inspect(Event("bad", "/.env.old", "bot", 0.1))
        action, profile = defence.inspect(Event("good", "/home", "Mozilla/5.0", 9.0))
        self.assertEqual(action, Action.ALLOW)
        self.assertEqual(profile.score, 0)


if __name__ == "__main__":
    unittest.main()
