import base64
import hashlib
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from keystoneauth_oidc_browser import browser, exceptions


@pytest.fixture
def server():
    srv = browser.bind_callback_server("127.0.0.1", 0, "", "s1")
    yield srv
    srv.close()


def _get(server, *queries):
    """Send the requests one after another, as a browser would."""
    base = "http://127.0.0.1:%d/" % server.server_address[1]

    def run():
        for query in queries:
            try:
                urllib.request.urlopen(base + query, timeout=5).read()
            except (OSError, urllib.error.HTTPError):
                pass

    threading.Thread(target=run, daemon=True).start()


def test_pkce_pair():
    verifier, challenge = browser.make_pkce_pair()
    assert 43 <= len(verifier) <= 128
    digest = hashlib.sha256(verifier.encode()).digest()
    assert challenge == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert browser.make_pkce_pair()[0] != verifier


def test_code_is_returned(server):
    _get(server, "?code=abc&state=s1")
    assert browser.wait_for_code(server, 5) == "abc"


def test_unrelated_requests_are_ignored(server):
    _get(server, "favicon.ico", "?code=abc&state=s1")
    assert browser.wait_for_code(server, 5) == "abc"


@pytest.mark.parametrize(
    "stray",
    [
        "?code=evil&state=forged",
        "?code=evil",
        "?error=injected&state=forged",
        "?error=injected",
        "?code=evil&state=%C3%A9",
        "other?code=evil&state=s1",
    ],
)
def test_stray_requests_do_not_end_the_login(server, stray):
    _get(server, stray, "?code=abc&state=s1")
    assert browser.wait_for_code(server, 5) == "abc"


@pytest.mark.parametrize(
    "query, status, title",
    [
        ("?code=abc&state=s1", 200, b"Authentication complete"),
        ("?code=abc&state=forged", 400, b"Authentication failed"),
    ],
)
def test_page_matches_the_state_check(server, query, status, title):
    url = "http://127.0.0.1:%d/%s" % (server.server_address[1], query)
    try:
        response = urllib.request.urlopen(url, timeout=5)
    except urllib.error.HTTPError as e:
        response = e
    code, body = response.code, response.read()

    assert code == status
    assert b"<title>%s</title>" % title in body


def test_idp_error(server):
    _get(server, "?error=access_denied&error_description=nope&state=s1")
    with pytest.raises(exceptions.OidcCallbackError, match="access_denied"):
        browser.wait_for_code(server, 5)


def test_timeout(server):
    with pytest.raises(exceptions.OidcCallbackError, match="Timed out"):
        browser.wait_for_code(server, 0.5)


def test_idle_connection_does_not_delay_the_redirect(server):
    with socket.create_connection(server.server_address):
        _get(server, "?code=abc&state=s1")
        started = time.monotonic()
        assert browser.wait_for_code(server, 5) == "abc"
    assert time.monotonic() - started < 5


def test_redirect_is_served_before_anyone_waits(server):
    """A console browser does not return until the user quits it."""
    url = "http://127.0.0.1:%d/?code=abc&state=s1" % server.server_address[1]
    urllib.request.urlopen(url, timeout=5).read()
    assert browser.wait_for_code(server, 5) == "abc"


def test_url_is_only_printed(monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(
        browser.webbrowser, "open", lambda url, **kw: opened.append(url)
    )
    browser.open_browser("https://idp.example.com/auth", launch=False)
    assert opened == []
    assert "https://idp.example.com/auth" in capsys.readouterr().err


def test_port_in_use():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        with pytest.raises(exceptions.OidcCallbackError, match="in use"):
            browser.bind_callback_server("127.0.0.1", s.getsockname()[1], "/", "s1")


def test_url_is_printed(monkeypatch, capsys):
    opened = []
    monkeypatch.setattr(
        browser.webbrowser, "open", lambda url, **kw: opened.append(url)
    )
    browser.open_browser("https://idp.example.com/auth?x=1")
    assert opened == ["https://idp.example.com/auth?x=1"]
    assert "https://idp.example.com/auth?x=1" in capsys.readouterr().err
