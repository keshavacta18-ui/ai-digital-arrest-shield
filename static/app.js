"use strict";
const $ = id => document.getElementById(id);
const NAMES = {sms: "SMS", whatsapp: "WhatsApp", email: "Email", url: "Link", call: "Call"};
const LABELS = {sms: "Paste the SMS here", whatsapp: "Paste the WhatsApp message here", email: "Paste the email text here", url: "Paste the link here (it will not be opened)", call: "What the caller said"};
const EXAMPLES = {
  sms: "Your SBI account will be blocked today. Update your KYC immediately: http://sbi-kyc-update.xyz/login",
  whatsapp: "Hi mum, this is my new number. I need help, please send money to this account right now.",
  email: "You have won a lottery. Click the link below to claim your prize and pay the processing fee.",
  url: "http://192.168.4.20/paytm/verify.apk",
  call: "A new number is registered from your Aadhaar and an FIR is filed against you. Send your Aadhaar photo on WhatsApp."
};
const KEY = "fraudshield.history";
let kind = "sms", last = null, memory = [], rec = null, request = 0;

function load() { try { const h = JSON.parse(localStorage.getItem(KEY)); return Array.isArray(h) ? h : memory; } catch { return memory; } }
function save(h) { memory = h; try { localStorage.setItem(KEY, JSON.stringify(h)); } catch { /* history stays in this tab */ } }
function el(tag, text) { const e = document.createElement(tag); e.textContent = text; return e; }
function list(id, items) { $(id).replaceChildren(...items.map(t => el("li", t))); }

function show(r) {
  last = r;
  $("result").hidden = false; $("result").dataset.level = r.level;
  $("score").textContent = r.score; $("meter").value = r.score; $("meter").setAttribute("aria-label", "Risk score " + r.score);
  $("label").textContent = r.label; $("note").textContent = r.note;
  list("reasons", r.reasons); list("aiReasons", r.ai_reasons); $("aiBlock").hidden = !r.ai_reasons.length;
  list("tips", r.recommendations); $("copied").textContent = "";
}
function drawHistory() {
  const h = load();
  $("sTotal").textContent = h.length;
  $("sHigh").textContent = h.filter(x => x.result.level === "high").length;
  $("sMed").textContent = h.filter(x => x.result.level === "medium").length;
  $("history").replaceChildren(...(h.length ? h.map(x => {
    const li = document.createElement("li"), b = el("button", "Open");
    b.type = "button"; b.className = "ghost";
    b.onclick = () => { show(x.result); $("result").scrollIntoView(); };
    li.append(el("strong", `${x.result.score}/100 · ${NAMES[x.kind]} · ${x.result.label}`), el("small", `${x.time} · ${x.result.preview}`), b);
    return li;
  }) : [el("li", "No checks yet. Your results will appear here.")]));
}
function reset() { request++; stopMic(); $("text").value = $("sender").value = $("subject").value = ""; $("error").textContent = ""; $("micStatus").textContent = ""; $("result").hidden = true; last = null; }

document.querySelectorAll("[data-kind]").forEach(b => b.onclick = () => {
  reset(); kind = b.dataset.kind;
  document.querySelectorAll("[data-kind]").forEach(x => x.setAttribute("aria-pressed", x === b));
  $("emailFields").hidden = kind !== "email"; $("callTools").hidden = kind !== "call";
  $("textLabel").textContent = LABELS[kind];
});
$("example").onclick = () => { $("text").value = EXAMPLES[kind]; if (kind === "email") { $("sender").value = "kbc.prize@gmail.com"; $("subject").value = "Winner notice"; } };
$("clear").onclick = reset;
$("wipe").onclick = () => { save([]); drawHistory(); };

$("form").onsubmit = async e => {
  e.preventDefault(); stopMic();
  $("error").textContent = "";
  if (!$("text").value.trim()) { $("error").textContent = "Paste the message or link first."; return; }
  const mine = ++request, sentKind = kind;
  $("go").disabled = true; $("go").textContent = "Checking...";
  try {
    const res = await fetch("/api/analyze", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({kind: sentKind, text: $("text").value, sender: $("sender").value, subject: $("subject").value, use_ai: $("useAi").checked})});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    if (mine !== request) return;
    show(data);
    const {quotes, urls, ...kept} = data;  // do not keep quotes or full links
    kept.reasons = data.reasons.map(r => r.replace(/^Link .*?: /, "Link: "));
    save([{kind: sentKind, time: new Date().toLocaleString("en-IN"), result: kept}, ...load()].slice(0, 30));
    drawHistory(); $("result").scrollIntoView({behavior: "smooth"});
  } catch (err) {
    if (mine === request) { $("result").hidden = true; $("error").textContent = (err instanceof TypeError || err instanceof SyntaxError || !err.message ? "Could not check this. Try again." : err.message) + " Until it is checked, do not pay, click or share codes."; }
  } finally { $("go").disabled = false; $("go").textContent = "Check now"; }
};

$("report").onclick = async () => {
  if (!last) return;
  const text = ["Complaint draft (not yet filed)", "Drafted: " + new Date().toLocaleString("en-IN"), "Sender or caller number: (fill in)", "Date and time received: (fill in)",
    "Warning signs: " + [...last.reasons, ...last.ai_reasons].join(" "), "Money lost or documents shared: (fill in)"].join("\n");
  try { await navigator.clipboard.writeText(text); $("copied").textContent = "Copied."; }
  catch { $("copied").textContent = "Could not copy. " + text; }
};

const Speech = window.SpeechRecognition || window.webkitSpeechRecognition;
function stopMic() { if (rec) rec.finish(false); }
if (!Speech) { $("mic").hidden = true; $("micStatus").textContent = "Listening is not supported in this browser. Type what the caller said."; }
$("mic").onclick = () => {
  if (rec) { rec.finish(true); return; }
  reset();
  const r = new Speech(), parts = [];
  r.lang = "en-IN"; r.continuous = true; r.interimResults = false;
  const timer = setTimeout(() => r.finish(true), 40000);
  r.finish = check => {
    if (rec !== r) return;
    rec = null; clearTimeout(timer); r.abort(); $("mic").textContent = "Listen to the call";
    $("micStatus").textContent = $("text").value ? "Listening stopped." : "Nothing was heard.";
    if (check && $("text").value) $("form").requestSubmit();
  };
  r.onresult = e => {
    if (rec !== r) return;
    for (let i = e.resultIndex; i < e.results.length; i++) if (e.results[i].isFinal) parts.push(e.results[i][0].transcript.trim().replace(/[.?!]*$/, "."));
    $("text").value = (parts.join(" ").match(/[^.?!]+[.?!]*/g) || []).slice(0, 5).join("").trim();
    if (($("text").value.match(/[.?!]+/g) || []).length >= 5) r.finish(true);
  };
  r.onerror = () => { r.finish(false); $("micStatus").textContent = "Could not listen. Check microphone permission or type instead."; };
  r.onend = () => r.finish(true);
  rec = r;
  try { r.start(); $("mic").textContent = "Stop and check"; $("micStatus").textContent = "Listening..."; }
  catch { r.finish(false); }
};
drawHistory();
