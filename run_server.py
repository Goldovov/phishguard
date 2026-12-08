import uvicorn

if __name__ == "__main__":
    print("🚀 Запуск веб-сервера PhishGuard на FastAPI + Tailwind CSS...")
    print("🌐 Откройте в браузере: http://127.0.0.1:8000")
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
