import pytest
from analyzer import analyze_url

def test_empty_url():
    res = analyze_url("")
    assert res["risk_level"] == "Высокий"
    assert res["risk_score"] == 100
    any_fail = any(c["status"] == "FAIL" for c in res["checks"])
    assert any_fail

def test_ip_address_url():
    res = analyze_url("http://192.168.1.100/login")
    # Should detect IP usage and stop word 'login'
    assert res["risk_score"] > 0
    ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
    assert ip_check is not None
    assert ip_check["status"] == "FAIL"

def test_at_symbol_url():
    res = analyze_url("https://legitimate-bank.com@phishing-site.ru/auth")
    at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
    assert at_check is not None
    assert at_check["status"] == "FAIL"

def test_safe_url_structure():
    res = analyze_url("https://www.wikipedia.org")
    assert res["parsed"]["scheme"] == "https"
    assert res["parsed"]["hostname"] == "www.wikipedia.org"
    ip_check = next((c for c in res["checks"] if c["name"] == "Использование IP-адреса"), None)
    assert ip_check["status"] == "PASS"
    at_check = next((c for c in res["checks"] if c["name"] == "Символ '@' в URL"), None)
    assert at_check["status"] == "PASS"

def test_long_url_and_stopwords():
    long_url = "https://example.com/login/verify/bank/free/update/secure/account/signin/confirm/password/very/long/path/that/exceeds/seventy/five/characters/limit/to/trigger/heuristics"
    res = analyze_url(long_url)
    length_check = next((c for c in res["checks"] if c["name"] == "Длина URL"), None)
    assert length_check["status"] in ["WARN", "FAIL"]
    stop_check = next((c for c in res["checks"] if c["name"] == "Ключевые слова риска"), None)
    assert stop_check["status"] == "WARN"
