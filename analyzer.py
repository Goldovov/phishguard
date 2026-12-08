import urllib.parse
import ipaddress
import socket
import ssl
import requests
from datetime import datetime, timezone
from typing import Dict, Any, List

STOP_WORDS = [
    "login", "verify", "bank", "free", "update", "secure", 
    "account", "signin", "confirm", "password", "support", 
    "wallet", "ebayisapi", "webscr", "service", "security"
]

def _resolve_is_private(hostname: str) -> bool:
    """Быстрая проверка SSRF по IP-литералу (без DNS — не блокирует поток).

    Домены считаем внешними и проверяем с короткими таймаутами ниже.
    Этого достаточно для учебного проекта; DNS-rebinding вне скоупа.
    """
    if not hostname:
        return False
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        return False

TLS_TIMEOUT = 3.0
HTTP_TIMEOUT = (3.0, 4.0)


def _check_tls(hostname: str):
    """TLS-проверка с коротким таймаутом. Возвращает (checks, score, recos)."""
    checks, recos, score = [], [], 0
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=TLS_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get('notAfter')
                if not_after:
                    expire_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    if expire_date < datetime.now(timezone.utc):
                        checks.append({
                            "category": "SSL/TLS",
                            "name": "Валидность TLS-сертификата",
                            "status": "Опасно",
                            "message": f"TLS-сертификат просрочен ({not_after}).",
                            "impact": 30
                        })
                        score += 30
                        recos.append("Срок действия сертификата истек, велик риск фишинга или компрометации.")
                    else:
                        checks.append({
                            "category": "SSL/TLS",
                            "name": "Валидность TLS-сертификата",
                            "status": "ОК",
                            "message": f"TLS-сертификат действителен до {not_after}.",
                            "impact": 0
                        })
                issuer = dict(x[0] for x in cert.get('issuer', []))
                common_name = issuer.get('commonName', 'Unknown')
                checks.append({
                    "category": "SSL/TLS",
                    "name": "Издатель сертификата",
                    "status": "Инфо",
                    "message": f"Центр сертификации: {common_name}",
                    "impact": 0
                })
    except socket.gaierror:
        checks.append({
            "category": "SSL/TLS",
            "name": "Проверка TLS-сертификата",
            "status": "Внимание",
            "message": "Не удалось разрешить доменное имя (DNS lookup failed или сайт недоступен).",
            "impact": 10
        })
        score += 10
    except ssl.SSLError as se:
        checks.append({
            "category": "SSL/TLS",
            "name": "Валидность TLS-сертификата",
            "status": "Опасно",
            "message": f"Ошибка SSL-сертификата: {str(se)}",
            "impact": 25
        })
        score += 25
        recos.append("Проблемы с TLS-сертификатом: соединение не является доверенным.")
    except (socket.timeout, TimeoutError):
        checks.append({
            "category": "SSL/TLS",
            "name": "Проверка TLS-сертификата",
            "status": "Внимание",
            "message": f"TLS-рукопожатие не уложилось в {TLS_TIMEOUT} c — сервер молчит.",
            "impact": 5
        })
    except Exception as ex:
        checks.append({
            "category": "SSL/TLS",
            "name": "Проверка TLS-сертификата",
            "status": "Внимание",
            "message": f"Не удалось проверить сертификат: {str(ex)}",
            "impact": 5
        })
    return checks, score, recos


def _fetch_http(target_url: str):
    """HTTP-проверка (редиректы + заголовки) с коротким таймаутом."""
    checks, recos, score = [], [], 0
    try:
        headers_to_check = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "X-Frame-Options",
            "X-Content-Type-Options": "X-Content-Type-Options"
        }
        response = requests.get(target_url, timeout=HTTP_TIMEOUT, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 PhishGuard Analyzer"})
        if len(response.history) > 0:
            redirect_chain = " -> ".join([r.url for r in response.history] + [response.url])
            checks.append({
                "category": "Сеть",
                "name": "Цепочка перенаправлений",
                "status": "Внимание",
                "message": f"Обнаружены редиректы ({len(response.history)} перенаправлений): {redirect_chain}",
                "impact": 15
            })
            score += 15
            recos.append("Многократные редиректы часто скрывают конечный фишинговый адрес.")
        else:
            checks.append({
                "category": "Сеть",
                "name": "Цепочка перенаправлений",
                "status": "ОК",
                "message": "Редиректы отсутствуют.",
                "impact": 0
            })
        missing_headers = [h for h in headers_to_check if h not in response.headers]
        if len(missing_headers) > 2:
            checks.append({
                "category": "Заголовки",
                "name": "Заголовки безопасности HTTP",
                "status": "Внимание",
                "message": f"Отсутствуют важные заголовки безопасности: {', '.join(missing_headers)}",
                "impact": 10
            })
            score += 10
        else:
            checks.append({
                "category": "Заголовки",
                "name": "Заголовки безопасности HTTP",
                "status": "ОК",
                "message": "Большинство ключевых заголовков безопасности присутствуют.",
                "impact": 0
            })
    except requests.exceptions.Timeout:
        checks.append({
            "category": "Сеть",
            "name": "Доступность ресурса",
            "status": "Внимание",
            "message": "Превышено время ожидания ответа от сервера (Timeout).",
            "impact": 5
        })
    except requests.exceptions.ConnectionError:
        checks.append({
            "category": "Сеть",
            "name": "Доступность ресурса",
            "status": "Внимание",
            "message": "Не удалось установить соединение с сервером (сайт выключен или домен не существует).",
            "impact": 10
        })
        score += 10
    except Exception as rex:
        checks.append({
            "category": "Сеть",
            "name": "Сетевой запрос",
            "status": "Внимание",
            "message": f"Не удалось выполнить HTTP-запрос: {str(rex)}",
            "impact": 5
        })
    return checks, score, recos

def analyze_url(url: str) -> Dict[str, Any]:
    """
    Analyzes a URL for potential phishing indicators, SSL validity, 
    security headers, and heuristics.
    """
    results = {
        "url": url,
        "parsed": {},
        "checks": [],
        "risk_score": 0,  # 0-100 (higher = more risky)
        "risk_level": "Низкий",
        "recommendations": []
    }

    if not url or not isinstance(url, str):
        results["checks"].append({
            "category": "Формат",
            "name": "Проверка URL",
            "status": "Опасно",
            "message": "Пустой или некорректный URL.",
            "impact": 50
        })
        results["risk_score"] = 100
        results["risk_level"] = "Высокий"
        results["recommendations"].append("Введите корректный URL для анализа.")
        return results

    # Normalize URL if scheme is missing
    target_url = url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    # 1. urllib.parse check
    try:
        parsed = urllib.parse.urlparse(target_url)
        results["parsed"] = {
            "scheme": parsed.scheme,
            "netloc": parsed.netloc,
            "path": parsed.path,
            "params": parsed.params,
            "query": parsed.query,
            "fragment": parsed.fragment,
            "hostname": parsed.hostname
        }
        results["checks"].append({
            "category": "Формат",
            "name": "Разбор URL",
            "status": "ОК",
            "message": f"Успешно разобран домен: {parsed.hostname or 'отсутствует'}",
            "impact": 0
        })
    except Exception as e:
        results["checks"].append({
            "category": "Формат",
            "name": "Разбор URL",
            "status": "Опасно",
            "message": f"Ошибка разбора URL: {str(e)}",
            "impact": 40
        })
        results["risk_score"] = 90
        results["risk_level"] = "Высокий"
        results["recommendations"].append("Проверить правильность синтаксиса URL.")
        return results

    hostname = parsed.hostname or ""
    netloc = parsed.netloc or ""

    # 2. ipaddress check
    ip_check_passed = True
    try:
        # Check if netloc or hostname is a direct IP address
        # Remove port if present
        clean_host = hostname.strip("[]")
        ipaddress.ip_address(clean_host)
        results["checks"].append({
            "category": "IP-адрес",
            "name": "Использование IP-адреса",
            "status": "Опасно",
            "message": f"Вместо доменного имени используется прямой IP-адрес ({clean_host}), что типично для фишинга.",
            "impact": 35
        })
        results["risk_score"] += 35
        results["recommendations"].append("Избегайте перехода по ссылкам, использующим IP-адреса вместо официальных доменов.")
        ip_check_passed = False
    except ValueError:
        results["checks"].append({
            "category": "IP-адрес",
            "name": "Использование IP-адреса",
            "status": "ОК",
            "message": "Используется доменное имя, а не прямой IP-адрес.",
            "impact": 0
        })

    # 3. Heuristics check
    # 3.1 @ symbol check (смотрим весь URL: hostname уже без userinfo)
    if "@" in target_url:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Символ '@' в URL",
            "status": "Опасно",
            "message": "Обнаружен символ '@' в ссылке. Злоумышленники используют его для маскировки реального домена (Basic Auth Bypass).",
            "impact": 30
        })
        results["risk_score"] += 30
        results["recommendations"].append("Будьте предельно осторожны: символ '@' в ссылке часто скрывает истинный сервер назначения.")
    else:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Символ '@' в URL",
            "status": "ОК",
            "message": "Символ '@' в адресе не обнаружен.",
            "impact": 0
        })

    # 3.2 Length check (> 75 chars)
    url_length = len(target_url)
    if url_length > 75:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Длина URL",
            "status": "Внимание",
            "message": f"URL имеет подозрительную длину ({url_length} символов > 75). Длинные ссылки часто используются для сокрытия вредоносных путей.",
            "impact": 15
        })
        results["risk_score"] += 15
        results["recommendations"].append("Проверьте реальный путь ссылки, длинные URL могут маскировать редиректы.")
    else:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Длина URL",
            "status": "ОК",
            "message": f"Длина URL в пределах нормы ({url_length} символов).",
            "impact": 0
        })

    # 3.3 Stop words check
    full_url_lower = target_url.lower()
    found_stop_words = [word for word in STOP_WORDS if word in full_url_lower]
    if found_stop_words:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Ключевые слова риска",
            "status": "Внимание",
            "message": f"Найдены потенциально фишинговые стоп-слова: {', '.join(set(found_stop_words))}.",
            "impact": 20
        })
        results["risk_score"] += 20
        results["recommendations"].append("Стоп-слова (login, bank, verify и др.) часто применяются в поддельных формах авторизации.")
    else:
        results["checks"].append({
            "category": "Эвристики",
            "name": "Ключевые слова риска",
            "status": "ОК",
            "message": "Подозрительных стоп-слова в URL не обнаружено.",
            "impact": 0
        })

    # 4. SSL & Socket check
    is_https = parsed.scheme.lower() == "https"
    if not is_https:
        results["checks"].append({
            "category": "SSL/TLS",
            "name": "Протокол HTTPS",
            "status": "Опасно",
            "message": "Сайт использует незащищенный протокол HTTP. Передаваемые данные могут быть перехвачены.",
            "impact": 25
        })
        results["risk_score"] += 25
        results["recommendations"].append("Никогда не вводите конфиденциальные данные на сайтах без HTTPS.")
    else:
        results["checks"].append({
            "category": "SSL/TLS",
            "name": "Протокол HTTPS",
            "status": "ОК",
            "message": "Используется безопасный протокол HTTPS.",
            "impact": 0
        })

    # 4-5. Сетевые проверки (TLS + HTTP) — параллельно, чтобы не висело.
    # Для несуществующих доменов каждая упирается в свой короткий таймаут,
    # общее время ≈ max, а не сумма.
    is_private = _resolve_is_private(hostname)
    tls_future, http_future = None, None
    try:
        from concurrent.futures import ThreadPoolExecutor
        pool = ThreadPoolExecutor(max_workers=2)
        if is_https and hostname and not is_private:
            tls_future = pool.submit(_check_tls, hostname)
        if not is_private:
            tls_http_url = target_url
            http_future = pool.submit(_fetch_http, tls_http_url)
    except Exception:
        pool = None

    if is_private:
        results["checks"].append({
            "category": "Сеть",
            "name": "Доступность ресурса",
            "status": "Внимание",
            "message": "Приватный/локальный адрес — внешний HTTP-запрос пропущен из соображений безопасности (SSRF-защита). Оценка по эвристикам.",
            "impact": 0
        })
        if is_https and hostname:
            results["checks"].append({
                "category": "SSL/TLS",
                "name": "Проверка TLS-сертификата",
                "status": "Внимание",
                "message": "Приватный/локальный адрес — TLS-проверка пропущена (SSRF-защита).",
                "impact": 0
            })

    import time as _time
    _net_start = _time.monotonic()

    if tls_future is not None:
        try:
            tls_checks, tls_score, tls_recos = tls_future.result(timeout=5)
            results["checks"].extend(tls_checks)
            results["risk_score"] += tls_score
            results["recommendations"].extend(tls_recos)
        except TimeoutError:
            results["checks"].append({
                "category": "SSL/TLS",
                "name": "Проверка TLS-сертификата",
                "status": "Внимание",
                "message": "Сервер не ответил за 5 c — TLS-проверка пропущена, оценка по остальным признакам.",
                "impact": 5
            })
        except Exception as ex:
            results["checks"].append({
                "category": "SSL/TLS",
                "name": "Проверка TLS-сертификата",
                "status": "Внимание",
                "message": f"Не удалось проверить сертификат: {str(ex)}",
                "impact": 5
            })
    elif is_https and hostname and not is_private and pool is None:
        tls_checks, tls_score, tls_recos = _check_tls(hostname)
        results["checks"].extend(tls_checks)
        results["risk_score"] += tls_score
        results["recommendations"].extend(tls_recos)

    if http_future is not None:
        try:
            _remain = max(1.0, 6.5 - (_time.monotonic() - _net_start))
            http_checks, http_score, http_recos = http_future.result(timeout=_remain)
            results["checks"].extend(http_checks)
            results["risk_score"] += http_score
            results["recommendations"].extend(http_recos)
        except TimeoutError:
            results["checks"].append({
                "category": "Сеть",
                "name": "Доступность ресурса",
                "status": "Внимание",
                "message": "Сервер не ответил за ~6 c (мёртвый домен или фильтр) — HTTP-проверка пропущена, оценка по эвристикам.",
                "impact": 10
            })
            results["risk_score"] += 10
        except Exception as rex:
            results["checks"].append({
                "category": "Сеть",
                "name": "Сетевой запрос",
                "status": "Внимание",
                "message": f"Не удалось выполнить HTTP-запрос: {str(rex)}",
                "impact": 5
            })
    elif not is_private and pool is None:
        http_checks, http_score, http_recos = _fetch_http(target_url)
        results["checks"].extend(http_checks)
        results["risk_score"] += http_score
        results["recommendations"].extend(http_recos)

    try:
        pool.shutdown(wait=False)
    except Exception:
        pass

    # Cap risk score at 100
    results["risk_score"] = min(results["risk_score"], 100)

    # Determine risk level
    if results["risk_score"] >= 50:
        results["risk_level"] = "Высокий"
    elif results["risk_score"] >= 20:
        results["risk_level"] = "Средний"
    else:
        results["risk_level"] = "Низкий"

    if not results["recommendations"]:
        if results["risk_level"] == "Низкий":
            results["recommendations"].append("Ссылка выглядит безопасной, но всегда сохраняйте бдительность.")

    return results
