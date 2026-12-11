"""Регресійні тести для вразливостей варіанта 11 (В1, В2, В3, В6, В10)."""

import requests

BASE = "http://127.0.0.1:8080"


def _session(login: str, password: str) -> requests.Session:
    s = requests.Session()
    s.post(f"{BASE}/login", data={"login": login, "password": password}, timeout=5)
    return s


def test_v1_sqli_login_blocked():
    """В1 (CWE-89): SQL-ін'єкція у /login не повинна надавати доступ."""
    s = requests.Session()
    resp = s.post(
        f"{BASE}/login",
        data={"login": "admin' --", "password": "wrong-password"},
        allow_redirects=True,
        timeout=5,
    )
    assert "/documents" not in resp.url
    assert "Невірний логін або пароль" in resp.text


def test_v2_stored_xss_comment_escaped():
    """В2 (CWE-79): збережений коментар у /document/<id> має бути HTML-екранованим."""
    s = _session("kovalenko", "koval-2026")
    payload = "<script>alert('stored-xss')</script>"
    s.post(f"{BASE}/comment/2", data={"text": payload}, timeout=5)

    resp = s.get(f"{BASE}/document/2", timeout=5)
    assert resp.status_code == 200
    assert payload not in resp.text
    assert "&lt;script&gt;" in resp.text


def test_v3_reflected_xss_search_escaped():
    """В3 (CWE-79): параметр q у /search має бути HTML-екранованим."""
    payload = "<script>alert('reflected-xss')</script>"
    resp = requests.get(f"{BASE}/search", params={"q": payload}, timeout=5)
    assert resp.status_code == 200
    assert payload not in resp.text
    assert "&lt;script&gt;" in resp.text


def test_v6_ssrf_fetch_blocked():
    """В6 (CWE-918): /fetch не повинен звертатися до внутрішньої служби internal."""
    resp = requests.get(
        f"{BASE}/fetch",
        params={"url": "http://internal:5001/secret"},
        timeout=5,
    )
    assert resp.status_code in (400, 403)
    assert "SSRF-FLAG" not in resp.text


def test_v10_admin_users_requires_admin():
    """В10 (CWE-862): /admin/users має бути закритим для анонімів і звичайних користувачів."""
    anon_resp = requests.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert anon_resp.status_code in (302, 401, 403)
    assert "admin@stand.local" not in anon_resp.text

    user_session = _session("kovalenko", "koval-2026")
    user_resp = user_session.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert user_resp.status_code == 403