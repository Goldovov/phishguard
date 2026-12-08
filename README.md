# PhishGuard — Анализ безопасности ссылок

Индивидуальный проект, 1 курс. Веб-сервис для проверки URL на признаки фишинга:
эвристики, SSL/TLS, редиректы, security-заголовки + внешняя база репутации OpenPhish.

## Запуск

```bash
pip install -r requirements.txt
python run_server.py
# открыть http://127.0.0.1:8000
```

Проверка здоровья: `GET /health`

## Как это работает

```
Браузер (index.html) → POST /api/analyze {url} → analyzer.py → JSON-отчёт → отрисовка
```

1. **Нормализация** — если нет `http://`, подставляем `http://`.
2. **Парсинг** `urllib.parse.urlparse` → `scheme/netloc/path/query/fragment/hostname`.
3. **Эвристики (без сети):**
   - прямой IP через `ipaddress` (+35);
   - символ `@` во всём URL — маскировка домена (+30);
   - длина > 75 символов (+15);
   - стоп-слова `login/verify/bank/...` (+20).
4. **SSL/TLS** — для `https`: коннект `socket → ssl`, проверка `notAfter` (UTC) и издателя.
5. **Сеть** `requests.get` — цепочка `response.history`, отсутствие `HSTS/CSP/X-Frame-Options` (+10–15).
6. **Репутация** `app.py` — фид `https://openphish.com/feed.txt`, кэш 30 мин, точное совпадение URL или хоста.
7. **Скоринг** — сумма баллов, cap 100: `>=50 Высокий, >=20 Средний, иначе Низкий`.

## SSRF-защита

Перед любым внешним запросом (`socket`, `requests`) проверяем `_resolve_is_private()`:
только IP-литерал (`private/loopback/link-local/...`) — без DNS, чтобы не блокировать поток.
Приватный адрес — запрос пропускаем, в отчёт пишем `Внимание`. Домены проверяются
с короткими таймаутами (TLS ~3 c, HTTP ~4 c), обе проверки идут параллельно, общий колпак ~6,5 c.
Поэтому сценарий `http://192.168.1.50` оценивается только по эвристикам.

## API

`POST /api/analyze` → `{ url: "https://..." }`
← `{ url, parsed, checks[], risk_score, risk_level, recommendations, reputation }`

Пустой URL → `400`. Тесты сети замоканы (см. `test_analyzer.py`).

## Структура

- `index.html` — интерфейс: вкладки Анализ / Сравнение (до 4 URL) / История (`localStorage`), donut SVG, экспорт HTML/PDF (печать).
- `app.py` — FastAPI: `/`, `/health`, `/api/analyze` + OpenPhish.
- `analyzer.py` — все проверки и скоринг.
- `test_analyzer.py` / `run_tests.py` — pytest + unittest, без реального интернета.

## Ограничения (честно для защиты)

- Стоп-слова — наивный `in`, бывают ложные срабатывания (`service` в нормальном URL).
- Не ловим опечатки, punycode, гомоглифы.
- Баллы и пороги — экспертные, не ML.
- Репутация зависит от доступности OpenPhish; при недоступности — только эвристики.
