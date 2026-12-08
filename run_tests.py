import unittest
from analyzer import analyze_url

class TestPhishGuardAnalyzer(unittest.TestCase):
    def test_empty_url(self):
        res = analyze_url("")
        self.assertEqual(res["risk_level"], "Высокий")
        self.assertEqual(res["risk_score"], 100)
        any_fail = any(c["status"] == "FAIL" for c in res["checks"])
        self.assertTrue(any_fail)

    def test_ip_address_url(self):
        res = analyze_url("http://192.168.1.100/login")
        self.assertGreater(res["risk_score"], 0)
        ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
        self.assertIsNotNone(ip_check)
        self.assertEqual(ip_check["status"], "FAIL")

    def test_at_symbol_url(self):
        res = analyze_url("https://legitimate-bank.com@phishing-site.ru/auth")
        at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
        self.assertIsNotNone(at_check)
        self.assertEqual(at_check["status"], "FAIL")

    def test_safe_url_structure(self):
        res = analyze_url("https://www.wikipedia.org")
        self.assertEqual(res["parsed"]["scheme"], "https")
        self.assertEqual(res["parsed"]["hostname"], "www.wikipedia.org")
        ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
        self.assertEqual(ip_check["status"], "PASS")
        at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
        self.assertEqual(at_check["status"], "PASS")

    def test_long_url_and_stopwords(self):
        long_url = "https://example.com/login/verify/bank/free/update/secure/account/signin/confirm/password/very/long/path/that/exceeds/seventy/five/characters/limit/to/trigger/heuristics"
        res = analyze_url(long_url)
        length_check = next((c for c in res["checks"] if c["name"] == "Длина URL"), None)
        self.assertIn(length_check["status"], ["WARN", "FAIL"])
        stop_check = next((c for c in res["checks"] if c["name"] == "Ключевые слова риска"), None)
        self.assertEqual(stop_check["status"], "WARN")

if __name__ == "__main__":
    unittest.main()
