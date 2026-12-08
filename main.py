from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from analyzer import analyze_url
import os

app = FastAPI(title="PhishGuard Security Dashboard - Ultra 2026 Edition")

class URLRequest(BaseModel):
    url: str

@app.post("/api/analyze")
def analyze(req: URLRequest):
    try:
        report = analyze_url(req.url)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/", response_class=HTMLResponse)
def read_root():
    html_path = os.path.join(os.path.dirname(__file__), "index.html")
    if os.path.exists(html_path):
        with open(html_path, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>Index.html not found</h1>"
