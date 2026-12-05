import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
import requests
import analyzer, gemini
from app import app, hits


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    hits.clear()


def check(**body):
    return app.test_client().post("/api/analyze", json=body)


@pytest.mark.parametrize("text", [
    "I am from CBI. An arrest warrant is issued.", "Please share the OTP with me.",
    "A new number is registered from your Aadhaar and FIR filed against you. Send your Aadhaar photo.",
    "Your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.xyz/login",
    "You are under digital arrest."])
def test_scams_are_high(text):
    assert check(kind="sms", text=text).json["level"] == "high"


@pytest.mark.parametrize("url", ["http://192.168.1.5/login", "https://hdfcbank.com.verify-user.top/a",
    "https://sbi.co.in@evil.example.com/", "https://example.com/app.apk", "https://xn--pytm-5ve.com"])
def test_bad_links(url):
    assert check(kind="url", text=url).json["score"] >= 35


@pytest.mark.parametrize("url", ["https://example.com", "https://www.onlinesbi.sbi", "google.com"])
def test_clean_link_is_never_called_safe(url):
    r = check(kind="url", text=url).json
    assert r["level"] == "low" and "does not mean it is safe" in r["reasons"][0]
    assert "cannot prove" in r["recommendations"][0]


def test_warning_not_treated_as_request():
    assert check(kind="sms", text="Never share your OTP with anyone.").json["score"] == 0


def test_validation():
    assert check(kind="x", text="a").status_code == 400
    assert check(kind="sms", text=" ").status_code == 400
    assert check(kind="sms", text=5).status_code == 400
    assert check(kind="sms", text="a" * 8001).status_code == 400
    for bad in ["http://[", "http://a.com:99999", "::::"]:
        assert check(kind="url", text=bad).status_code == 200


def test_fallback_without_key():
    r = check(kind="sms", text="hello", use_ai=True).json
    assert not r["ai_used"] and "unavailable" in r["note"]


def test_fallback_on_network_error(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    def boom(*a, **k): raise requests.Timeout()
    monkeypatch.setattr(gemini.requests, "post", boom)
    r = check(kind="sms", text="You are under digital arrest", use_ai=True)
    assert r.status_code == 200 and r.json["level"] == "high" and not r.json["ai_used"]


class Fake:
    def __init__(self, text): self.text = text
    def raise_for_status(self): pass
    def json(self): return {"candidates": [{"content": {"parts": [{"text": self.text}]}}]}


def test_ai_cannot_lower_or_reassure_and_gets_redacted_text(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    sent = {}
    def post(url, **kw):
        sent.update(kw, url=url)
        return Fake('{"score": 1, "reasons": ["This is safe.", "Call 9999999999 now"], "recommendations": []}')
    monkeypatch.setattr(gemini.requests, "post", post)
    r = check(kind="sms", text="Share your OTP 482913. Aadhaar 1234 5678 9012", use_ai=True).json
    assert r["ai_used"] and r["score"] >= 85 and r["ai_reasons"] == []
    body = str(sent["json"])
    assert "482913" not in body and "5678" not in body and "k" == sent["headers"]["x-goog-api-key"]
    assert "key=" not in sent["url"]


@pytest.mark.parametrize("reply", ["not json", "[]", '{"score": "high"}', '{"score": 500}'])
def test_bad_ai_reply_falls_back(monkeypatch, reply):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(gemini.requests, "post", lambda *a, **k: Fake(reply))
    assert check(kind="sms", text="hello", use_ai=True).json["ai_used"] is False


def test_rate_limit_and_headers():
    c = app.test_client()
    assert "default-src 'self'" in c.get("/").headers["Content-Security-Policy"]
    codes = [check(kind="sms", text="hi").status_code for _ in range(31)]
    assert codes[-1] == 429
