"""Built-in fraud rules. They work with no network and are the fallback when AI is unavailable."""
import ipaddress
import re
from urllib.parse import urlsplit

KINDS = ("sms", "whatsapp", "email", "call", "url")
I = re.IGNORECASE

# id: (points, explanation, pattern, ignore_when_negated)
SIGNS = {
    "authority": (15, "Claims to be police, CBI, customs, a court or another agency.",
        r"\b(cbi|police|inspector|crime branch|cyber ?cell|enforcement directorate|narcotics|customs|trai|supreme court|high court|magistrate|rbi|reserve bank)\b", False),
    "accusation": (20, "Accuses you of a crime, or says your Aadhaar, SIM or parcel is misused.",
        r"money[- ]laundering|\bdrugs\b|human trafficking|parcel\b.{0,40}(seized|illegal)|(sim|number)\b.{0,40}(registered|issued|activated)\b.{0,30}aadhaa?r|aadhaa?r.{0,40}(misused|new (sim|number))|\bFIR\b.{0,30}against|case (is |has been )?(registered|filed) against", False),
    "threat": (25, "Threatens arrest, jail or legal action to frighten you.",
        r"\barrest(ed)?\b|\bwarrant\b|\bjail\b|non[- ]bailable|legal action|giraftar", False),
    "digital_arrest": (85, "Mentions 'digital arrest' or makes you stay on a video call. Agencies do not arrest people on video calls.",
        r"digital(ly)? (house )?arrest|(stay|remain) (on|in) (the |this )?(video )?(call|camera)|keep (your |the )?(camera|video) on", False),
    "secrecy": (35, "Asks you to keep it secret or not to hang up. This stops you getting help.",
        r"(do not|don'?t|never) (tell|inform|talk to) (any ?one|your (family|son|daughter|wife|husband|parents|friends))|(do not|don'?t) (disconnect|cut the call|hang up)|confidential (case|investigation)", False),
    "money": (40, "Asks you to send, deposit or pay money.",
        r"\b(transfer|send|deposit|pay)\b.{0,60}(money|amount|funds|rupees|\brs\b|₹|lakh|savings|\bfine\b|\bfee\b|charges?|account)|(verification|safe|rbi|supervision) account|security deposit|paise (bhej|transfer)", True),
    "secret_code": (85, "Asks for an OTP, PIN, password or CVV, or to share your screen or install a remote-control app.",
        r"\b(share|tell|give|send|read out|enter|reply with|forward|batao)\b.{0,40}\b(otp|pin|cvv|password|card number)\b|any ?desk|team ?viewer|quick ?support|share your screen|screen ?sharing", True),
    "id_documents": (35, "Asks for your Aadhaar, PAN, passport or ID photo.",
        r"\b(send|share|show|upload|whats ?app|bhejo)\b.{0,40}\b(aadhaa?r|pan card|passport|id (proof|card))\b", True),
    "account_scare": (30, "Says your account, card, SIM, KYC or electricity will be blocked or cut.",
        r"\b(account|card|sim|kyc|electricity|power|number|wallet)\b.{0,40}\b(blocked|suspended|deactivated|disconnected|expire[sd]?|frozen)\b|update (your )?(kyc|pan)", False),
    "reward": (35, "Offers a prize, lottery, refund or reward you did not expect.",
        r"\b(you (have )?won|winner|lottery|jackpot|lucky draw|claim (your )?(prize|reward|refund|cashback)|kbc)\b", False),
    "job": (35, "Offers easy money for a job, tasks or investment.",
        r"(part[- ]time|work from home).{0,60}(earn|daily|₹|\brs\b)|earn\b.{0,30}(per day|daily)|guaranteed (returns?|profit)|double your money|registration fee", False),
    "new_number": (30, "Claims to be family on a new number or in sudden trouble.",
        r"(hi|hello) (mum|mom|dad|papa).{0,60}new number|your (son|daughter|child|grandson)\b.{0,60}(arrest|custody|accident|police)", False),
    "click_install": (25, "Pushes you to click a link or install a file.",
        r"\b(click|tap|open)\b.{0,25}\b(link|here|below)\b|\b(install|download)\b.{0,25}\b(app|apk|file)\b|\.apk\b", True),
    "urgency": (10, "Rushes you so you do not stop and check.",
        r"immediately|urgent|right now|within \d+ ?(minutes?|hours?|hrs?)|today only|last chance|final warning|expires today", False),
}
CRITICAL = {"digital_arrest", "secret_code"}
NEGATION = re.compile(r"\b(never|do not|don'?t|will not|won'?t|no need to)\b[^.!?,]{0,30}$", I)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "rebrand.ly"}
RISKY_TLDS = {"xyz", "top", "icu", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "rest", "cam", "monster", "zip", "mov", "work", "support"}
BRANDS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"), "hdfc": ("hdfcbank.com", "hdfc.bank.in"),
    "icici": ("icicibank.com", "icici.bank.in"), "axisbank": ("axisbank.com", "axis.bank.in"),
    "paytm": ("paytm.com",), "phonepe": ("phonepe.com",), "indiapost": ("indiapost.gov.in",),
    "uidai": ("uidai.gov.in",), "aadhaar": ("uidai.gov.in",), "incometax": ("incometax.gov.in",),
    "cbi": ("cbi.gov.in",), "amazon": ("amazon.in", "amazon.com"), "flipkart": ("flipkart.com",),
}
URL_RE = re.compile(r"(?<![@\w.-])(?:https?://[^\s<>\"']+|(?:www\.)?(?:[\w-]+\.)+(?:com|in|net|org|info|co|xyz|top|ly|gd|icu|click|online|site|live|shop|apk|sbi|tk|buzz|support)\b(?:/[^\s<>\"']*)?)", I)


def find_urls(text):
    return list(dict.fromkeys(u.rstrip(".,;:!?)]}") for u in URL_RE.findall(text)))[:5]


def _under(host, domain):
    return host == domain or host.endswith("." + domain)


def analyze_url(raw):
    """Inspect the address text only. The link is never opened."""
    raw = raw.strip()
    has_scheme = "://" in raw
    try:
        parts = urlsplit(raw if has_scheme else "http://" + raw)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        host = ""
    if not host or " " in raw or ("." not in host and ":" not in host and not host.isdigit()):
        return {"url": raw, "valid": False, "score": 40, "findings": ["This is not a normal web address. Do not open it."]}
    found = []
    add = lambda pts, why: found.append((pts, why))
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        add(50, "Uses an unusual link type instead of a normal web address.")
    elif has_scheme and scheme == "http":
        add(20, "Does not use HTTPS, so the connection is not encrypted.")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*", host))
    if is_ip:
        add(50, "Uses a number address instead of a website name.")
    if "@" in parts.netloc:
        add(50, "Contains '@', which can hide the real destination.")
    if not host.isascii() or "xn--" in host:
        add(50, "Uses special characters that can imitate another website's name.")
    if any(_under(host, s) for s in SHORTENERS):
        add(35, "Is a shortened link, so the real destination is hidden.")
    labels = host.split(".")
    if not is_ip and labels[-1] in RISKY_TLDS:
        add(25, f"Ends in .{labels[-1]}, an ending to treat with extra care.")
    tokens = re.split(r"[.-]", host)
    for brand, official in BRANDS.items():
        hit = brand in tokens or (len(brand) >= 5 and brand in host)
        if hit and not any(_under(host, d) for d in official) and not host.endswith((".gov.in", ".bank.in")):
            add(55, f"Uses the name '{brand}' but is not on the official domain we know ({official[0]}).")
            break
    if len(labels) > 4:
        add(20, "Has an unusually long chain of sub-domains.")
    if host.count("-") >= 2:
        add(15, "Has several hyphens in the website name.")
    if re.search(r"log-?in|verify|kyc|secure|update|reward|refund|claim|otp|unblock", host + parts.path, I):
        add(20, "Contains words often used to trick people, such as login, verify, KYC or refund.")
    if parts.path.lower().endswith((".apk", ".exe", ".scr", ".msi")):
        add(70, "Downloads an app or program file, which could take over your device.")
    if port not in (None, 80, 443):
        add(15, "Uses an unusual port number.")
    if len(raw) > 120:
        add(10, "Is very long, which can hide the important part.")
    return {"url": raw, "valid": True, "score": min(100, sum(p for p, _ in found)), "findings": [w for _, w in found]}


def find_signs(text):
    out = []
    for key, (points, why, pattern, negatable) in SIGNS.items():
        for m in re.finditer(pattern, text, I):
            # "Never share your OTP" is a warning, not a request
            if negatable and NEGATION.search(text[max(0, m.start() - 45):m.start()]):
                continue
            out.append({"id": key, "points": points, "why": why, "quote": text[max(0, m.start() - 20):m.end() + 20].strip()})
            break
    return out


def analyze(kind, text, sender="", subject=""):
    text = text.strip()
    if kind == "url":
        signs, urls = [], [analyze_url(text)]
    else:
        signs = find_signs(f"{subject}\n{text}")
        urls = [analyze_url(u) for u in find_urls(text)]
    ids = {s["id"] for s in signs}
    score = min(100, sum(s["points"] for s in signs))
    if ids & CRITICAL:
        score = max(score, 85)
    if ids & {"authority", "accusation"} and ids & {"threat", "money", "secrecy", "id_documents", "secret_code"}:
        score = max(score, 80)
    reasons = [s["why"] for s in signs]
    if urls:
        worst = max(u["score"] for u in urls)
        score = min(100, max(score, worst) + (15 if score >= 25 and worst >= 25 else 0))
        reasons += [f"Link {u['url'][:80]}: {f}" for u in urls for f in u["findings"]]
    if kind == "email" and sender:
        domain = sender.rsplit("@", 1)[-1].strip(" >").lower()
        claimed = [b for b in BRANDS if re.search(rf"\b{b}\b", f"{subject} {text} {sender}", I)]
        if claimed and not any(_under(domain, d) for b in claimed for d in BRANDS[b]) and not domain.endswith((".gov.in", ".bank.in")):
            score = min(100, score + 40)
            reasons.append(f"The email mentions '{claimed[0]}' but the sender's domain ({domain[:60]}) is not one we know for it.")
    return {"score": score, "signs": signs, "urls": urls, "reasons": reasons}


def level_for(score):
    if score >= 70:
        return "high", "High risk: likely a scam"
    if score >= 35:
        return "medium", "Medium risk: be careful"
    return "low", "No strong warning signs found"


def advice(level, kind, ids):
    if level == "high":
        tips = ["Stop. Do not reply, pay, click or share anything.",
                "Tell a family member or friend now.",
                "Report it at cybercrime.gov.in or call 1930. If money has gone, call 1930 and your bank at once."]
    elif level == "medium":
        tips = ["Do not click links or share personal details yet.",
                "Check with the organisation using a number you find yourself, not one in this message.",
                "Ask someone you trust to look at it."]
    else:
        tips = ["This check cannot prove that anything is safe. Scams can avoid these signs.",
                "Never share an OTP, PIN or password.",
                "If you are unsure, check with the organisation using a number you find yourself."]
    if ids & {"authority", "digital_arrest", "threat"}:
        tips.append("Police and CBI do not arrest anyone over a video call. You may hang up.")
    if kind == "url":
        tips.append("Type the official website address yourself instead of opening this link.")
    return tips


def redact(text):
    """Mask personal numbers and secrets before text is sent to AI or kept in history."""
    text = re.sub(r"(https?://[^\s?#]+)[?#]\S*", r"\1?[removed]", text)
    text = re.sub(r"\b[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", r"[email]@\1", text)
    text = re.sub(r"\b[A-Z]{5}\d{4}[A-Z]\b", "[PAN]", text, flags=I)
    text = re.sub(r"(?<!\d)(?:\d[ -]?){9,18}\d(?!\d)", "[number]", text)
    text = re.sub(r"\b(otp|pin|cvv|password|code)\b(\W{0,3}(?:is\W{0,3})?)(?!is\b)([^\s.,]*\d[^\s.,]*)", r"\1\2[hidden]", text, flags=I)
    return re.sub(r"(?<!\d)\d{4,8}(?=\D{0,20}\b(otp|code)\b)", "[hidden]", text, flags=I)
