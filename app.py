from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from analyzer import analyze_url
from urllib.parse import urlparse
import requests as http_client
import os
import time

app = FastAPI(title="PhishGuard Security Dashboard - FastAPI Edition")

class URLRequest(BaseModel):
    url: str

# ── Внешняя база репутации: OpenPhish (бесплатный фид активных фишинговых URL) ──
PHISH_FEED_URL = "https://openphish.com/feed.txt"
_feed_cache = {"urls": None, "hosts": None, "fetched_at": 0.0}
FEED_TTL = 30 * 60  # секунд

def _load_phish_feed():
    """Загружает и кэширует фид фишинговых URL OpenPhish (короткий таймаут)."""
    now = time.time()
    if _feed_cache["urls"] is not None and now - _feed_cache["fetched_at"] < FEED_TTL:
        return True
    try:
        resp = http_client.get(PHISH_FEED_URL, timeout=4,
                               headers={"User-Agent": "PhishGuard Analyzer"})
        if resp.status_code != 200:
            return False
        urls, hosts = set(), set()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line:
                continue
            urls.add(line.lower())
            host = urlparse(line).hostname
            if host:
                hosts.add(host.lower())
        _feed_cache["urls"] = urls
        _feed_cache["hosts"] = hosts
        _feed_cache["fetched_at"] = now
        return True
    except Exception:
        return False

def check_reputation(url: str) -> dict:
    """
    Проверяет URL по внешней базе репутации OpenPhish (открытый фид
    активных фишинговых ссылок). При любой ошибке возвращает
    нейтральный результат — анализ не прерывается.
    """
    base = {"source": "OpenPhish", "available": False, "listed": None}
    ok = _load_phish_feed()
    if not ok:
        return base
    base["available"] = True

    target = url.lower().rstrip("/")
    host = urlparse(url).hostname or ""
    # Точное совпадение URL или совпадение домена с записью фида
    if target in _feed_cache["urls"] or (host and host.lower() in _feed_cache["hosts"]):
        base["listed"] = True
    else:
        base["listed"] = False
    return base

def normalize_url(url: str) -> str:
    target = (url or "").strip()
    if target and not target.startswith(("http://", "https://")):
        target = "http://" + target
    return target

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/api/analyze")
def analyze(req: URLRequest):
    raw = (req.url or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Введите URL для анализа")
    try:
        # Анализ и загрузка фида идут параллельно: общее время ≈ max, а не сумма.
        # Первый запрос всё равно может занять ~5 c (фид + сеть сайта), дальше — кэш.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_report = pool.submit(analyze_url, req.url)
            fut_feed = pool.submit(_load_phish_feed)
            report = fut_report.result(timeout=25)
            feed_ok = fut_feed.result(timeout=10)
        if feed_ok:
            report["reputation"] = check_reputation(normalize_url(req.url))
        else:
            report["reputation"] = {"source": "OpenPhish", "available": False, "listed": None}
        return report
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/", response_class=HTMLResponse)
def read_root():
    html_path = os.path.join(os.path.dirname(__file__), "index.html")
    if os.path.exists(html_path):
        with open(html_path, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>index.html not found</h1>"
