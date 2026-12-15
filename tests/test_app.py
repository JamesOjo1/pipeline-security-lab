import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import greet  # noqa: E402


class GreetTests(unittest.TestCase):
    def test_valid_name(self):
        status, payload = greet("James")
        self.assertEqual(status, 200)
        self.assertEqual(payload["message"], "Hello, James!")

    def test_script_injection_rejected(self):
        status, _ = greet("<script>alert(1)</script>")
        self.assertEqual(status, 400)

    def test_missing_name_rejected(self):
        self.assertEqual(greet(None)[0], 400)
        self.assertEqual(greet("   ")[0], 400)

    def test_overlong_name_rejected(self):
        self.assertEqual(greet("a" * 65)[0], 400)


if __name__ == "__main__":
    unittest.main()
