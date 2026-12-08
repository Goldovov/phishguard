import unittest
from unittest.mock import patch, MagicMock
from analyzer import analyze_url


def mock_net_ok():
    fake_resp = MagicMock()
    fake_resp.history = []
    fake_resp.url = "https://www.wikipedia.org/"
    fake_resp.headers = {
        "Strict-Transport-Security": "max-age=1",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }
    return patch("analyzer.requests.get", return_value=fake_resp)


class TestPhishGuardAnalyzer(unittest.TestCase):
    def test_empty_url(self):
        res = analyze_url("")
        self.assertEqual(res["risk_level"], "Высокий")
        self.assertEqual(res["risk_score"], 100)
        any_fail = any(c["status"] == "Опасно" for c in res["checks"])
        self.assertTrue(any_fail)

    def test_ip_address_url(self):
        with mock_net_ok(), patch("analyzer._resolve_is_private", return_value=True):
            res = analyze_url("http://192.168.1.100/login")
        self.assertGreater(res["risk_score"], 0)
        ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
        self.assertIsNotNone(ip_check)
        self.assertEqual(ip_check["status"], "Опасно")

    def test_at_symbol_url(self):
        with mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
            with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
                res = analyze_url("https://legitimate-bank.com@phishing-site.ru/auth")
        at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
        self.assertIsNotNone(at_check)
        self.assertEqual(at_check["status"], "Опасно")

    def test_safe_url_structure(self):
        with mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
            with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
                res = analyze_url("https://www.wikipedia.org")
        self.assertEqual(res["parsed"]["scheme"], "https")
        self.assertEqual(res["parsed"]["hostname"], "www.wikipedia.org")
        ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
        self.assertEqual(ip_check["status"], "ОК")
        at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
        self.assertEqual(at_check["status"], "ОК")

    def test_long_url_and_stopwords(self):
        long_url = "https://example.com/login/verify/bank/free/update/secure/account/signin/confirm/password/very/long/path/that/exceeds/seventy/five/characters/limit/to/trigger/heuristics"
        with mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
            with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
                res = analyze_url(long_url)
        length_check = next((c for c in res["checks"] if c["name"] == "Длина URL"), None)
        self.assertIn(length_check["status"], ["Внимание", "Опасно"])
        stop_check = next((c for c in res["checks"] if c["name"] == "Ключевые слова риска"), None)
        self.assertEqual(stop_check["status"], "Внимание")

if __name__ == "__main__":
    unittest.main()
