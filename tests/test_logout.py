import os
import time

import pytest

from keystoneauth_oidc_browser import logout
from keystoneauth_oidc_browser.token_cache import FileTokenCache


@pytest.fixture
def cache_dir(tmp_path):
    path = str(tmp_path / "cache")
    cache = FileTokenCache(path)
    cache.set("a", "state", time.time() + 3600)
    cache.set("b", "state", time.time() + 3600)
    for name in (".tmp-left.json", "report.json"):
        with open(os.path.join(path, name), "w") as f:
            f.write("x")
    return path


def test_removes_only_token_files(cache_dir, capsys):
    assert logout.main(["--cache-dir", cache_dir]) == 0
    assert os.listdir(cache_dir) == ["report.json"]
    assert "Removed 3 " in capsys.readouterr().out


def test_dir_from_environment(cache_dir, monkeypatch):
    monkeypatch.setenv("OS_TOKEN_CACHE_DIR", cache_dir)
    assert logout.main([]) == 0
    assert os.listdir(cache_dir) == ["report.json"]


def test_loose_dir_is_cleared_too(cache_dir):
    os.chmod(cache_dir, 0o755)
    assert logout.main(["--cache-dir", cache_dir]) == 0
    assert os.listdir(cache_dir) == ["report.json"]


def test_missing_dir_is_not_created(tmp_path, capsys):
    path = str(tmp_path / "nothing")
    assert logout.main(["--cache-dir", path]) == 0
    assert not os.path.exists(path)
    assert "Removed 0 " in capsys.readouterr().out


def test_failure_is_reported(cache_dir, monkeypatch, capsys):
    def refuse(path):
        raise PermissionError("denied")

    monkeypatch.setattr(os, "unlink", refuse)
    assert logout.main(["--cache-dir", cache_dir]) == 1
    assert "tokens may remain" in capsys.readouterr().err
