import os
import time
from collections import defaultdict, deque

from flask import Flask, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

import analyzer
import gemini

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)  # Cloud Run adds one proxy hop
MAX_TEXT = 8000
RATE = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "30"))
hits = defaultdict(deque)  # per instance only


def limited(ip):
    now = time.monotonic()
    if len(hits) > 5000:
        hits.clear()
    q = hits[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= RATE:
        return True
    q.append(now)
    return False


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "microphone=(self), camera=(), geolocation=()"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/healthz")
@app.get("/health")
def health():
    return jsonify(ok=True, ai_configured=gemini.configured())


@app.post("/api/analyze")
def api_analyze():
    if limited(request.remote_addr):
        return jsonify(error="Too many checks. Please wait one minute."), 429
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send the request as JSON."), 400
    kind, text = data.get("kind"), data.get("text")
    sender, subject = data.get("sender") or "", data.get("subject") or ""
    if kind not in analyzer.KINDS:
        return jsonify(error="Choose what you want to check."), 400
    if not all(isinstance(v, str) for v in (text, sender, subject)) or not text.strip():
        return jsonify(error="Paste the message or link first."), 400
    if len(text) > MAX_TEXT or len(sender) > 200 or len(subject) > 300:
        return jsonify(error=f"That is too long. Use up to {MAX_TEXT} characters."), 400

    result = analyzer.analyze(kind, text, sender, subject)
    score, reasons = result["score"], result["reasons"]
    ai = None
    use_ai = data.get("use_ai") is True
    if use_ai:
        item = f"Sender: {sender}\nSubject: {subject}\n{text}" if kind == "email" else text
        ai = gemini.opinion(kind, analyzer.redact(item))
    if ai:
        score = max(score, ai["score"])  # AI may raise a warning, never lower it
    level, label = analyzer.level_for(score)
    tips = analyzer.advice(level, kind, {s["id"] for s in result["signs"]})
    note = ("Checked with Gemini AI and built-in rules." if ai else
            "AI was unavailable, so only built-in rules were used." if use_ai else
            "Checked with built-in rules only.")
    if not reasons and not (ai and ai["reasons"]):
        reasons = ["No known warning signs were detected. This does not mean it is safe."]
    return jsonify(
        score=score, level=level, label=label, note=note, ai_used=bool(ai),
        reasons=reasons, ai_reasons=ai["reasons"] if ai else [],
        recommendations=tips + (ai["recommendations"] if ai and level != "low" else []),
        quotes=[s["quote"] for s in result["signs"]],
        urls=result["urls"],
        preview=analyzer.redact(text)[:90],
    )


@app.errorhandler(413)
def too_big(_):
    return jsonify(error="That is too long."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8080")))
