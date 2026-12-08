import pytest
from unittest.mock import patch, MagicMock
from analyzer import analyze_url


def _mock_net_ok():
    """Мокаем сеть: никаких реальных запросов, все заголовки на месте."""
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


def test_empty_url():
    res = analyze_url("")
    assert res["risk_level"] == "Высокий"
    assert res["risk_score"] == 100
    any_fail = any(c["status"] == "Опасно" for c in res["checks"])
    assert any_fail


def test_ip_address_url():
    with _mock_net_ok(), patch("analyzer._resolve_is_private", return_value=True):
        res = analyze_url("http://192.168.1.100/login")
    # Should detect IP usage and stop word 'login'
    assert res["risk_score"] > 0
    ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
    assert ip_check is not None
    assert ip_check["status"] == "Опасно"


def test_at_symbol_url():
    with _mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
        # Мокаем TLS чтобы не ходить в сеть
        with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
            res = analyze_url("https://legitimate-bank.com@phishing-site.ru/auth")
    at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
    assert at_check is not None
    assert at_check["status"] == "Опасно"


def test_safe_url_structure():
    with _mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
        with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
            res = analyze_url("https://www.wikipedia.org")
    assert res["parsed"]["scheme"] == "https"
    assert res["parsed"]["hostname"] == "www.wikipedia.org"
    ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
    assert ip_check["status"] == "ОК"
    at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
    assert at_check["status"] == "ОК"


def test_long_url_and_stopwords():
    long_url = "https://example.com/login/verify/bank/free/update/secure/account/signin/confirm/password/very/long/path/that/exceeds/seventy/five/characters/limit/to/trigger/heuristics"
    with _mock_net_ok(), patch("analyzer._resolve_is_private", return_value=False):
        with patch("analyzer.socket.create_connection"), patch("analyzer.ssl.create_default_context"):
            res = analyze_url(long_url)
    length_check = next((c for c in res["checks"] if c["name"] == "Длина URL"), None)
    assert length_check["status"] in ["Внимание", "Опасно"]
    stop_check = next((c for c in res["checks"] if c["name"] == "Ключевые слова риска"), None)
    assert stop_check["status"] == "Внимание"
