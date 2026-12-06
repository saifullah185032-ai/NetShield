import os

from app.security import host_header_allowed, load_or_create_token, tokens_match


def test_token_is_random_persisted_and_stable(tmp_path, monkeypatch):
    monkeypatch.delenv("NETSHIELD_ENGINE_TOKEN", raising=False)
    monkeypatch.setenv("NETSHIELD_TOKEN_FILE", str(tmp_path / "t" / "engine.token"))
    first = load_or_create_token()
    assert len(first) >= 32 and first != "REPLACE_WITH_GENERATED_LOCAL_TOKEN"
    assert load_or_create_token() == first          # second reader sees the same secret


def test_env_override(monkeypatch):
    monkeypatch.setenv("NETSHIELD_ENGINE_TOKEN", "from-env")
    assert load_or_create_token() == "from-env"


def test_token_comparison():
    assert tokens_match("abc", "abc")
    assert not tokens_match("abd", "abc") and not tokens_match(None, "abc") and not tokens_match("", "abc")


def test_host_header_allowlist():
    for ok in ["127.0.0.1:8765", "localhost:8765", "LOCALHOST", "[::1]:8765"]:
        assert host_header_allowed(ok), ok
    for bad in ["evil.example.com", "127.0.0.1.evil.com:8765", "192.168.1.5:8765", "", None]:
        assert not host_header_allowed(bad), bad
