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
        "risk_level": "Low",
        "recommendations": []
    }

    if not url or not isinstance(url, str):
        results["checks"].append({
            "category": "Format",
            "name": "URL Validity",
            "status": "FAIL",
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
            "category": "Format",
            "name": "Парсинг URL (urllib)",
            "status": "PASS",
            "message": f"Успешно разобран домен: {parsed.hostname or 'отсутствует'}",
            "impact": 0
        })
    except Exception as e:
        results["checks"].append({
            "category": "Format",
            "name": "Парсинг URL (urllib)",
            "status": "FAIL",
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
            "category": "IP Check",
            "name": "Использование IP-адреса",
            "status": "FAIL",
            "message": f"Вместо доменного имени используется прямой IP-адрес ({clean_host}), что типично для фишинга.",
            "impact": 35
        })
        results["risk_score"] += 35
        results["recommendations"].append("Избегайте перехода по ссылкам, использующим IP-адреса вместо официальных доменов.")
        ip_check_passed = False
    except ValueError:
        results["checks"].append({
            "category": "IP Check",
            "name": "Использование IP-адреса",
            "status": "PASS",
            "message": "Используется доменное имя, а не прямой IP-адрес.",
            "impact": 0
        })

    # 3. Heuristics check
    # 3.1 @ symbol check
    if "@" in netloc or "@" in target_url:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Символ '@' в URL",
            "status": "FAIL",
            "message": "Обнаружен символ '@' в ссылке. Злоумышленники используют его для маскировки реального домена (Basic Auth Bypass).",
            "impact": 30
        })
        results["risk_score"] += 30
        results["recommendations"].append("Будьте предельно осторожны: символ '@' в ссылке часто скрывает истинный сервер назначения.")
    else:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Символ '@' в URL",
            "status": "PASS",
            "message": "Символ '@' в адресе не обнаружен.",
            "impact": 0
        })

    # 3.2 Length check (> 75 chars)
    url_length = len(target_url)
    if url_length > 75:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Длина URL",
            "status": "WARN",
            "message": f"URL имеет подозрительную длину ({url_length} символов > 75). Длинные ссылки часто используются для сокрытия вредоносных путей.",
            "impact": 15
        })
        results["risk_score"] += 15
        results["recommendations"].append("Проверьте реальный путь ссылки, длинные URL могут маскировать редиректы.")
    else:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Длина URL",
            "status": "PASS",
            "message": f"Длина URL в пределах нормы ({url_length} символов).",
            "impact": 0
        })

    # 3.3 Stop words check
    full_url_lower = target_url.lower()
    found_stop_words = [word for word in STOP_WORDS if word in full_url_lower]
    if found_stop_words:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Ключевые слова риска",
            "status": "WARN",
            "message": f"Найдены потенциально фишинговые стоп-слова: {', '.join(set(found_stop_words))}.",
            "impact": 20
        })
        results["risk_score"] += 20
        results["recommendations"].append("Стоп-слова (login, bank, verify и др.) часто применяются в поддельных формах авторизации.")
    else:
        results["checks"].append({
            "category": "Heuristics",
            "name": "Ключевые слова риска",
            "status": "PASS",
            "message": "Подозрительных стоп-слова в URL не обнаружено.",
            "impact": 0
        })

    # 4. SSL & Socket check
    is_https = parsed.scheme.lower() == "https"
    if not is_https:
        results["checks"].append({
            "category": "SSL/TLS",
            "name": "Протокол HTTPS",
            "status": "FAIL",
            "message": "Сайт использует незащищенный протокол HTTP. Передаваемые данные могут быть перехвачены.",
            "impact": 25
        })
        results["risk_score"] += 25
        results["recommendations"].append("Никогда не вводите конфиденциальные данные на сайтах без HTTPS.")
    else:
        results["checks"].append({
            "category": "SSL/TLS",
            "name": "Протокол HTTPS",
            "status": "PASS",
            "message": "Используется безопасный протокол HTTPS.",
            "impact": 0
        })

        # Check TLS Certificate via socket & ssl
        if hostname:
            try:
                context = ssl.create_default_context()
                with socket.create_connection((hostname, 443), timeout=4) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        
                        # Verify expiration date
                        not_after = cert.get('notAfter')
                        if not_after:
                            expire_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            if expire_date < datetime.now(timezone.utc).replace(tzinfo=None):
                                results["checks"].append({
                                    "category": "SSL/TLS",
                                    "name": "Валидность TLS-сертификата",
                                    "status": "FAIL",
                                    "message": f"TLS-сертификат просрочен ({not_after}).",
                                    "impact": 30
                                })
                                results["risk_score"] += 30
                                results["recommendations"].append("Срок действия сертификата истек, велик риск фишинга или компрометации.")
                            else:
                                results["checks"].append({
                                    "category": "SSL/TLS",
                                    "name": "Валидность TLS-сертификата",
                                    "status": "PASS",
                                    "message": f"TLS-сертификат действителен до {not_after}.",
                                    "impact": 0
                                })
                        
                        # Issuer info
                        issuer = dict(x[0] for x in cert.get('issuer', []))
                        common_name = issuer.get('commonName', 'Unknown')
                        results["checks"].append({
                            "category": "SSL/TLS",
                            "name": "Издатель сертификата",
                            "status": "INFO",
                            "message": f"Центр сертификации: {common_name}",
                            "impact": 0
                        })
            except socket.gaierror:
                results["checks"].append({
                    "category": "SSL/TLS",
                    "name": "Проверка TLS-сертификата",
                    "status": "WARN",
                    "message": "Не удалось разрешить доменное имя (DNS lookup failed или сайт недоступен).",
                    "impact": 10
                })
                results["risk_score"] += 10
            except ssl.SSLError as se:
                results["checks"].append({
                    "category": "SSL/TLS",
                    "name": "Валидность TLS-сертификата",
                    "status": "FAIL",
                    "message": f"Ошибка SSL-сертификата: {str(se)}",
                    "impact": 25
                })
                results["risk_score"] += 25
                results["recommendations"].append("Проблемы с TLS-сертификатом: соединение не является доверенным.")
            except Exception as ex:
                results["checks"].append({
                    "category": "SSL/TLS",
                    "name": "Проверка TLS-сертификата",
                    "status": "WARN",
                    "message": f"Не удалось проверить сертификат: {str(ex)}",
                    "impact": 5
                })

    # 5. Requests: Redirects & Security Headers
    try:
        headers_to_check = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "X-Frame-Options",
            "X-Content-Type-Options": "X-Content-Type-Options"
        }
        
        response = requests.get(target_url, timeout=5, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0 PhishGuard Analyzer"})
        
        # Check redirects
        if len(response.history) > 0:
            redirect_chain = " -> ".join([r.url for r in response.history] + [response.url])
            results["checks"].append({
                "category": "Network",
                "name": "Цепочка редиректов",
                "status": "WARN",
                "message": f"Обнаружены редиректоры ({len(response.history)} перенаправлений): {redirect_chain}",
                "impact": 15
            })
            results["risk_score"] += 15
            results["recommendations"].append("Многократные редиректоры часто скрывают конечный фишинговый адрес.")
        else:
            results["checks"].append({
                "category": "Network",
                "name": "Цепочка редиректов",
                "status": "PASS",
                "message": "Редиректы отсутствуют.",
                "impact": 0
            })

        # Check Security Headers
        missing_headers = []
        for header_name in headers_to_check.keys():
            if header_name not in response.headers:
                missing_headers.append(header_name)

        if len(missing_headers) > 2:
            results["checks"].append({
                "category": "Security Headers",
                "name": "Заголовки безопасности HTTP",
                "status": "WARN",
                "message": f"Отсутствуют важные заголовки безопасности: {', '.join(missing_headers)}",
                "impact": 10
            })
            results["risk_score"] += 10
        else:
            results["checks"].append({
                "category": "Security Headers",
                "name": "Заголовки безопасности HTTP",
                "status": "PASS",
                "message": "Большинство ключевых заголовков безопасности присутствуют.",
                "impact": 0
            })

    except requests.exceptions.Timeout:
        results["checks"].append({
            "category": "Network",
            "name": "Доступность ресурса",
            "status": "WARN",
            "message": "Превышено время ожидания ответа от сервера (Timeout).",
            "impact": 5
        })
    except requests.exceptions.ConnectionError:
        results["checks"].append({
            "category": "Network",
            "name": "Доступность ресурса",
            "status": "WARN",
            "message": "Не удалось установить соединение с сервером (сайт выключен или заблокирован).",
            "impact": 10
        })
        results["risk_score"] += 10
    except Exception as rex:
        results["checks"].append({
            "category": "Network",
            "name": "Сетевой запрос",
            "status": "WARN",
            "message": f"Не удалось выполнить HTTP-запрос: {str(rex)}",
            "impact": 5
        })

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
