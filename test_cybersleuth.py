import unittest

from cybersleuth import clean_target


class CleanTargetTests(unittest.TestCase):
    def test_valid_inputs(self):
        cases = {
            "HTTPS://Example.com:443/x": "example.com",
            "example.com?a=1": "example.com",
            "2001:db8::1": "2001:db8::1",
            "http://[2001:db8::1]:80/": "2001:db8::1",
        }
        for raw, expected in cases.items():
            self.assertEqual(clean_target(raw), expected, raw)

    def test_invalid_inputs(self):
        for raw in ["", "   ", "http://", "bad host", "..\\x", "[oops"]:
            self.assertIsNone(clean_target(raw), raw)


if __name__ == "__main__":
    unittest.main()