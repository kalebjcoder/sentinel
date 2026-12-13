import unittest

import sentinel


class SentinelTests(unittest.TestCase):
    def test_parse_hostname_defaults_to_https(self):
        self.assertEqual(sentinel.parse_target("example.com"), ("example.com", True))

    def test_parse_http_url(self):
        self.assertEqual(
            sentinel.parse_target("http://example.com/path"),
            ("example.com", False),
        )

    def test_authorization_is_required(self):
        self.assertEqual(sentinel.main(["--target", "example.com"]), 2)

    def test_tech_hints_only_use_public_header_clues(self):
        headers = {"Server": "nginx", "X-Powered-By": "Example", "Other": "ignored"}
        self.assertEqual(
            sentinel.tech_hints(headers),
            ["Server: nginx", "X-Powered-By: Example"],
        )


if __name__ == "__main__":
    unittest.main()
