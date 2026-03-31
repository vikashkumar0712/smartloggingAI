import os
import time
import json
import hashlib
import threading
import requests
import anthropic
from datetime import datetime
from flask import Flask, request, jsonify
from dotenv import load_dotenv

load_dotenv()

# =============================================================================
#  CONFIG
# =============================================================================
ES_HOST         = os.getenv("ES_HOST", "http://localhost:9200")
POLL_INTERVAL   = int(os.getenv("POLL_INTERVAL", "30"))
WINDOW_MINUTES  = int(os.getenv("WINDOW_MINUTES", "2"))
ERROR_THRESHOLD = int(os.getenv("ERROR_THRESHOLD", "3"))

COOLDOWN = {
    "LOW":      int(os.getenv("COOLDOWN_LOW", "600")),
    "MEDIUM":   int(os.getenv("COOLDOWN_MEDIUM", "300")),
    "HIGH":     int(os.getenv("COOLDOWN_HIGH", "120")),
    "CRITICAL": 0,
}

ANTHROPIC_KEY = os.getenv("ANTHROPIC_API_KEY", "")
client = anthropic.Anthropic(api_key=ANTHROPIC_KEY) if ANTHROPIC_KEY else None

# Brevo Email API
BREVO_API_KEY  = os.getenv("BREVO_API_KEY", "")
EMAIL_FROM     = os.getenv("EMAIL_FROM", "")
EMAIL_FROM_NAME = os.getenv("EMAIL_FROM_NAME", "ELK AI Monitor")
EMAIL_TO       = os.getenv("EMAIL_TO", "")

JIRA_URL           = os.getenv("JIRA_URL", "")
JIRA_EMAIL         = os.getenv("JIRA_EMAIL", "")
JIRA_API_TOKEN     = os.getenv("JIRA_API_TOKEN", "")
JIRA_PROJECT       = os.getenv("JIRA_PROJECT", "OPS")
JIRA_CHECK_MINUTES = int(os.getenv("JIRA_CHECK_MINUTES", "30"))

ACK_SERVER_URL  = os.getenv("ACK_SERVER_URL", "http://localhost:8001")
ACK_SERVER_PORT = int(os.getenv("ACK_SERVER_PORT", "8001"))

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# =============================================================================
#  IN-MEMORY STORES
# =============================================================================
alert_cache   = {}  # { fingerprint: { "last_alerted": ts, "severity": str } }
active_alerts = {}  # { fingerprint: { "severity", "fired_at", "anomalies" } }
incidents     = {}  # { fingerprint: { "jira_key", "severity", "acked", ... } }

# =============================================================================
#  FLASK APP (ACK server — port 8001)
# =============================================================================
app = Flask(__name__)


@app.route("/")
def index():
    return jsonify({
        "service": "ELK AI Monitor",
        "status": "running",
        "active_incidents": len(incidents),
        "active_alerts": len(active_alerts),
    })


@app.route("/health")
def health():
    return jsonify({"status": "healthy", "timestamp": datetime.utcnow().isoformat()})


@app.route("/acknowledge", methods=["GET", "POST"])
def acknowledge():
    fp = request.args.get("fp") or (request.json or {}).get("fp", "")
    severity = request.args.get("severity", "UNKNOWN")

    if not fp or fp not in incidents:
        return """
        <html><body style="font-family:sans-serif;text-align:center;padding:40px">
          <h2 style="color:#d63031">Incident not found or already resolved</h2>
          <p>This alert may have already been closed.</p>
        </body></html>
        """, 404

    incident = incidents[fp]
    jira_key = incident.get("jira_key")

    incidents[fp]["acked"] = True
    incidents[fp]["acked_at"] = time.time()
    incidents[fp]["error_count_at_ack"] = incident.get("stats", {}).get("error_count", 0)

    if jira_key and jira_key != "N/A":
        transition_jira_ticket(jira_key, "In Progress")
        add_jira_comment(
            jira_key,
            f"Alert acknowledged at {datetime.now().strftime('%H:%M:%S')}. "
            f"Developer is working on the fix.",
        )

    # Only schedule Jira check if a real ticket exists
    has_jira = jira_key and jira_key != "N/A"
    if has_jira:
        schedule_jira_check(fp)

    print(f"    [ACK] {jira_key or 'no-jira'} acknowledged"
          + (f" — checking back in {JIRA_CHECK_MINUTES}m" if has_jira else ""))

    jira_section = (
        f'<p style="margin-top:20px">'
        f'Jira ticket '
        f'<a href="{JIRA_URL}/browse/{jira_key}" style="color:#0984e3;font-weight:bold">{jira_key}</a>'
        f' moved to <b>IN PROGRESS</b>'
        f'</p>'
        f'<p style="color:#636e72">'
        f'We will check back in <b>{JIRA_CHECK_MINUTES} minutes</b>.<br>'
        f'If the ticket is still open, you will receive a reminder.'
        f'</p>'
        if has_jira
        else '<p style="margin-top:20px;color:#636e72">No Jira ticket was created for this alert.</p>'
    )

    return f"""
    <html><body style="font-family:sans-serif;text-align:center;padding:40px;max-width:500px;margin:auto">
      <div style="background:#00b894;color:white;padding:20px;border-radius:8px">
        <h2>Acknowledged!</h2>
        <p>You are now marked as working on this issue.</p>
      </div>
      {jira_section}
      <p style="color:#636e72">
        Alert notifications silenced.
      </p>
    </body></html>
    """


@app.route("/status")
def status_endpoint():
    return jsonify({
        "active_incidents": {
            fp: {
                "jira_key": v.get("jira_key"),
                "severity": v.get("severity"),
                "acked": v.get("acked"),
                "created_at": datetime.fromtimestamp(v["created_at"]).strftime("%H:%M:%S")
                if v.get("created_at") else None,
                "acked_at": datetime.fromtimestamp(v["acked_at"]).strftime("%H:%M:%S")
                if v.get("acked_at") else None,
            }
            for fp, v in incidents.items()
        },
        "alert_cache_size": len(alert_cache),
        "active_alerts": len(active_alerts),
    })


# =============================================================================
#  LAYER 1: SEVERITY-AWARE DEDUPLICATION
# =============================================================================
def get_fingerprint(anomalies: list) -> str:
    key = "|".join(sorted(anomalies))
    return hashlib.md5(key.encode()).hexdigest()


def is_duplicate(anomalies: list, severity: str) -> bool:
    fp = get_fingerprint(anomalies)

    # CRITICAL always fires
    if severity == "CRITICAL":
        print("    [LAYER 1] CRITICAL — cooldown bypassed, always fires")
        alert_cache[fp] = {"last_alerted": time.time(), "severity": severity}
        return False

    cached = alert_cache.get(fp)
    cooldown = COOLDOWN.get(severity, 300)

    if cached:
        elapsed = time.time() - cached["last_alerted"]
        prev_severity = cached.get("severity", "LOW")

        # Severity escalated — always re-fire
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(prev_severity, 0):
            print(f"    [LAYER 1] Severity escalated {prev_severity} -> {severity} — firing despite cooldown")
            alert_cache[fp] = {"last_alerted": time.time(), "severity": severity}
            return False

        if elapsed < cooldown:
            remaining = int(cooldown - elapsed)
            print(f"    [LAYER 1] Duplicate [{severity}] — cooldown {remaining}s remaining, skipping")
            return True

    alert_cache[fp] = {"last_alerted": time.time(), "severity": severity}
    return False


# =============================================================================
#  LAYER 2: SEVERITY CALCULATION + GATE
# =============================================================================
def get_severity(stats: dict) -> str:
    errors = stats.get("error_count", 0)
    avg_rt = stats.get("avg_response_ms", 0)
    if errors >= 10 or avg_rt >= 4000:
        return "CRITICAL"
    elif errors >= 5 or avg_rt >= 2500:
        return "HIGH"
    elif errors >= ERROR_THRESHOLD or avg_rt >= 1500:
        return "MEDIUM"
    return "LOW"


def needs_claude(severity: str) -> bool:
    if severity == "LOW":
        print("    [LAYER 2] LOW severity — using template, skipping Claude")
        return False
    print(f"    [LAYER 2] {severity} severity — Claude call authorized")
    return True


def template_alert(anomalies: list, stats: dict, severity: str) -> dict:
    return {
        "severity": severity,
        "root_cause": "Minor fluctuation in error rate — within acceptable limits.",
        "impact": "Low. No user-facing impact expected.",
        "fix": [
            "Monitor for the next 5 minutes.",
            "Check logs if errors persist beyond threshold.",
        ],
        "tip": "Raise ERROR_THRESHOLD env var if this is expected traffic.",
    }


# =============================================================================
#  LAYER 3: PROMPT COMPRESSION
# =============================================================================
def compress_logs(errors: list) -> str:
    lines = []
    for log in errors[:10]:
        line = (
            f"[{log.get('level', '?')}] "
            f"{log.get('endpoint', '?')} "
            f"method={log.get('method', '?')} "
            f"status={log.get('status', '?')} "
            f"rt={log.get('response_time_ms', 'N/A')}ms"
        )
        lines.append(line)
    return "\n".join(lines)


def build_prompt(anomalies: list, compressed_logs: str, stats: dict, severity: str) -> str:
    return f"""You are a DevOps assistant analyzing application logs.

SEVERITY: {severity}
STATS (last {WINDOW_MINUTES}m):
- Total logs: {stats['total']}
- Errors: {stats['error_count']}
- Avg response time: {stats['avg_response_ms']}ms
- By level: {stats['by_level']}
- Top endpoints: {stats['top_endpoints']}

ANOMALIES:
{chr(10).join(f'- {a}' for a in anomalies)}

SAMPLE ERROR LOGS:
{compressed_logs}

Respond in JSON only, no markdown:
{{
  "severity": "{severity}",
  "root_cause": "one sentence",
  "impact": "one sentence",
  "fix": ["step 1", "step 2", "step 3"],
  "tip": "one monitoring tip"
}}"""


# =============================================================================
#  LAYER 4+5: MODEL SELECTION + CLAUDE CALL
# =============================================================================
def analyse_with_claude(anomalies: list, errors: list, stats: dict, severity: str) -> dict:
    if not client:
        return {
            "severity": severity,
            "root_cause": "No ANTHROPIC_API_KEY set",
            "impact": "N/A",
            "fix": [],
            "tip": "",
        }

    # Layer 5 — MEDIUM=Haiku (cheap), HIGH/CRITICAL=Sonnet (smart)
    model = (
        "claude-haiku-4-5-20251001"
        if severity == "MEDIUM"
        else "claude-sonnet-4-6"
    )

    compressed = compress_logs(errors)
    prompt = build_prompt(anomalies, compressed, stats, severity)
    word_count = len(prompt.split())

    print(f"    [LAYER 3] Compressed to ~{word_count} words ({len(errors)} errors -> 10 samples)")
    print(f"    [LAYER 5] Model: {model}")

    try:
        response = client.messages.create(
            model=model,
            max_tokens=500 if severity == "CRITICAL" else 400,
            messages=[{"role": "user", "content": prompt}],
        )
        raw = response.content[0].text.strip()
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        result = json.loads(raw.strip())

        # Never let Claude downgrade severity
        if SEVERITY_RANK.get(result.get("severity", "LOW"), 0) < SEVERITY_RANK.get(severity, 0):
            print(f"    [WARN] Claude returned lower severity — keeping original: {severity}")
            result["severity"] = severity
        return result
    except Exception as e:
        print(f"    [ERROR] Claude call failed: {e}")
        return {
            "severity": severity,
            "root_cause": f"Claude analysis failed: {e}",
            "impact": "Unknown",
            "fix": ["Check monitor logs"],
            "tip": "",
        }


# =============================================================================
#  ELASTICSEARCH POLLING
# =============================================================================
def query_es() -> tuple:
    window = f"now-{WINDOW_MINUTES}m"
    query = {
        "size": 50,
        "query": {"range": {"@timestamp": {"gte": window, "lte": "now"}}},
        "sort": [{"@timestamp": "desc"}],
        "aggs": {
            "by_level": {"terms": {"field": "level.keyword", "size": 5}},
            "avg_rt": {"avg": {"field": "response_time_ms"}},
            "by_endpoint": {"terms": {"field": "endpoint.keyword", "size": 5}},
        },
    }
    try:
        r = requests.post(
            f"{ES_HOST}/logs-*/_search",
            json=query,
            timeout=10,
            headers={"Content-Type": "application/json"},
        )
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print(f"    [ERROR] ES query failed: {e}")
        return {}, []

    hits = data.get("hits", {}).get("hits", [])
    aggs = data.get("aggregations", {})
    total = data.get("hits", {}).get("total", {}).get("value", 0)
    by_level = {b["key"]: b["doc_count"] for b in aggs.get("by_level", {}).get("buckets", [])}
    avg_rt = int(aggs.get("avg_rt", {}).get("value") or 0)
    top_ep = {b["key"]: b["doc_count"] for b in aggs.get("by_endpoint", {}).get("buckets", [])}

    stats = {
        "total": total,
        "error_count": by_level.get("ERROR", 0),
        "avg_response_ms": avg_rt,
        "by_level": by_level,
        "top_endpoints": top_ep,
    }
    errors = [h["_source"] for h in hits if h["_source"].get("level") == "ERROR"]
    return stats, errors


def detect_anomalies(stats: dict, errors: list) -> list:
    anomalies = []
    if stats.get("error_count", 0) >= ERROR_THRESHOLD:
        anomalies.append(f"{stats['error_count']} ERROR logs in last {WINDOW_MINUTES} minutes")
    if stats.get("avg_response_ms", 0) >= 2000:
        anomalies.append(f"High avg response time: {stats['avg_response_ms']}ms")
    endpoint_errors = {}
    for e in errors:
        ep = e.get("endpoint", "unknown")
        endpoint_errors[ep] = endpoint_errors.get(ep, 0) + 1
    for ep, count in endpoint_errors.items():
        if count >= 3:
            anomalies.append(f"Endpoint '{ep}' failed {count} times")
    return anomalies


# =============================================================================
#  JIRA INTEGRATION
# =============================================================================
def jira_auth():
    return (JIRA_EMAIL, JIRA_API_TOKEN)


def jira_headers():
    return {"Content-Type": "application/json", "Accept": "application/json"}


def create_jira_ticket(anomalies: list, analysis: dict, stats: dict, severity: str) -> dict:
    if not all([JIRA_URL, JIRA_EMAIL, JIRA_API_TOKEN]):
        print("    [JIRA] Skipped — not configured")
        return {}

    priority_map = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    fix_steps = "\n".join(f"# {i+1}. {s}" for i, s in enumerate(analysis.get("fix", [])))

    description = (
        f"h2. Alert Summary\n"
        f"*Severity:* {severity}\n"
        f"*Detected at:* {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"*Total logs:* {stats.get('total', 0)}\n"
        f"*Error count:* {stats.get('error_count', 0)}\n"
        f"*Avg response time:* {stats.get('avg_response_ms', 0)}ms\n\n"
        f"h2. Anomalies Detected\n"
        f"{chr(10).join(f'* {a}' for a in anomalies)}\n\n"
        f"h2. AI Root Cause\n{analysis.get('root_cause', 'N/A')}\n\n"
        f"h2. Impact\n{analysis.get('impact', 'N/A')}\n\n"
        f"h2. Suggested Fix\n{fix_steps}\n\n"
        f"h2. Tip\n{analysis.get('tip', '')}\n\n"
        f"_This ticket was auto-created by ELK AI Monitor_"
    )

    payload = {
        "fields": {
            "project": {"key": JIRA_PROJECT},
            "summary": f"[{severity}] ELK Alert — {anomalies[0] if anomalies else 'anomaly detected'}",
            "description": description,
            "issuetype": {"name": "Bug"},
            "priority": {"name": priority_map.get(severity, "High")},
            "labels": ["elk-monitor", "auto-created", severity.lower()],
        }
    }

    try:
        r = requests.post(
            f"{JIRA_URL}/rest/api/2/issue",
            json=payload,
            auth=jira_auth(),
            headers=jira_headers(),
            timeout=10,
        )
        r.raise_for_status()
        data = r.json()
        key = data.get("key")
        url = f"{JIRA_URL}/browse/{key}"
        print(f"    [JIRA] Ticket created: {key} — {url}")
        return {"key": key, "id": data.get("id"), "url": url}
    except Exception as e:
        print(f"    [JIRA ERROR] Failed to create ticket: {e}")
        return {}


def get_jira_status(jira_key: str) -> str:
    try:
        r = requests.get(
            f"{JIRA_URL}/rest/api/2/issue/{jira_key}?fields=status",
            auth=jira_auth(),
            headers=jira_headers(),
            timeout=10,
        )
        r.raise_for_status()
        status_name = r.json()["fields"]["status"]["name"]
        print(f"    [JIRA] {jira_key} status = '{status_name}'")
        return status_name
    except Exception as e:
        print(f"    [JIRA ERROR] Could not fetch status: {e}")
        return "UNKNOWN"


def transition_jira_ticket(jira_key: str, target_status: str):
    try:
        r = requests.get(
            f"{JIRA_URL}/rest/api/2/issue/{jira_key}/transitions",
            auth=jira_auth(),
            headers=jira_headers(),
            timeout=10,
        )
        r.raise_for_status()
        transitions = r.json().get("transitions", [])
        match = next(
            (t for t in transitions if target_status.lower() in t["name"].lower()),
            None,
        )
        if not match:
            print(f"    [JIRA WARN] No transition matching '{target_status}'")
            print(f"    Available: {[t['name'] for t in transitions]}")
            return
        requests.post(
            f"{JIRA_URL}/rest/api/2/issue/{jira_key}/transitions",
            json={"transition": {"id": match["id"]}},
            auth=jira_auth(),
            headers=jira_headers(),
            timeout=10,
        )
        print(f"    [JIRA] {jira_key} -> '{match['name']}'")
    except Exception as e:
        print(f"    [JIRA ERROR] Transition failed: {e}")


def add_jira_comment(jira_key: str, comment: str):
    try:
        requests.post(
            f"{JIRA_URL}/rest/api/2/issue/{jira_key}/comment",
            json={"body": comment},
            auth=jira_auth(),
            headers=jira_headers(),
            timeout=10,
        )
        print(f"    [JIRA] Comment added to {jira_key}")
    except Exception as e:
        print(f"    [JIRA ERROR] Comment failed: {e}")


def schedule_jira_check(fp: str):
    def check():
        wait_seconds = JIRA_CHECK_MINUTES * 60
        jira_key = incidents.get(fp, {}).get("jira_key", "?")
        print(f"    [JIRA CHECK] Scheduled in {JIRA_CHECK_MINUTES}m for {jira_key}")
        time.sleep(wait_seconds)

        if fp not in incidents:
            print(f"    [JIRA CHECK] Incident already resolved — skipping")
            return

        incident = incidents[fp]
        jira_key = incident.get("jira_key")
        jira_status = get_jira_status(jira_key)
        done_statuses = ["done", "closed", "resolved", "complete"]

        if any(s in jira_status.lower() for s in done_statuses):
            print(f"    [JIRA CHECK] {jira_key} is {jira_status} — no reminder needed")
            incidents.pop(fp, None)
        else:
            print(f"    [JIRA CHECK] {jira_key} still '{jira_status}' — sending reminder")
            add_jira_comment(
                jira_key,
                f"Automated reminder: ticket still open after {JIRA_CHECK_MINUTES} minutes. "
                f"Current status: {jira_status}. Please update or close.",
            )
            send_reminder_email(incident)
            schedule_jira_check(fp)  # re-schedule next check

    t = threading.Thread(target=check, daemon=True)
    t.start()


# =============================================================================
#  NOTIFICATIONS — EMAIL (Brevo HTTP API)
# =============================================================================
def _send_email(subject: str, html: str):
    if not all([BREVO_API_KEY, EMAIL_FROM, EMAIL_TO]):
        return
    payload = {
        "sender": {"name": EMAIL_FROM_NAME, "email": EMAIL_FROM},
        "to": [{"email": EMAIL_TO}],
        "subject": subject,
        "htmlContent": html,
    }
    try:
        r = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            json=payload,
            headers={
                "api-key": BREVO_API_KEY,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            timeout=10,
        )
        if r.status_code in (200, 201):
            print(f"    [EMAIL] Sent to {EMAIL_TO} (messageId: {r.json().get('messageId', '?')})")
        else:
            print(f"    [EMAIL ERROR] Brevo API {r.status_code}: {r.text}")
    except Exception as e:
        print(f"    [EMAIL ERROR] {e}")


def send_incident_email(anomalies: list, analysis: dict, stats: dict,
                        severity: str, jira: dict, fp: str):
    jira_key = jira.get("key", "N/A")
    jira_url = jira.get("url", "#")
    has_jira = jira_key and jira_key != "N/A"
    ack_url = (
        f"{ACK_SERVER_URL}/acknowledge"
        f"?fp={fp}&severity={severity}&errors={stats.get('error_count', 0)}"
    )
    fix_html = "".join(f"<li>{s}</li>" for s in analysis.get("fix", []))
    anom_html = "".join(f"<li style='color:#d63031'>{a}</li>" for a in anomalies)

    severity_colors = {
        "CRITICAL": "#d63031", "HIGH": "#e17055",
        "MEDIUM": "#fdcb6e", "LOW": "#00b894",
    }
    color = severity_colors.get(severity, "#636e72")

    jira_section = (
        f'<div style="background:#f5f6fa;padding:12px;border-radius:8px;margin-bottom:16px">'
        f'<b>Jira Ticket:</b> '
        f'<a href="{jira_url}" style="color:#0984e3;font-size:16px;font-weight:bold">{jira_key}</a>'
        f'</div>'
        if has_jira
        else ''
    )

    html = f"""
    <html><body style="font-family:sans-serif;max-width:640px;margin:auto;padding:20px">
      <div style="background:{color};color:white;padding:16px;border-radius:8px;margin-bottom:20px">
        <h2 style="margin:0">[{severity}] ELK AI Monitor Alert</h2>
        <p style="margin:4px 0 0">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
      </div>
      {jira_section}
      <table style="width:100%;border-collapse:collapse;margin-bottom:16px">
        <tr style="background:#dfe6e9;text-align:center">
          <td style="padding:10px"><b>Total Logs</b><br>{stats.get('total', 0)}</td>
          <td style="padding:10px"><b>Errors</b><br>
            <span style="color:#d63031;font-size:20px;font-weight:bold">
              {stats.get('error_count', 0)}</span></td>
          <td style="padding:10px"><b>Avg Response</b><br>{stats.get('avg_response_ms', 0)}ms</td>
        </tr>
      </table>
      <h3>Anomalies</h3><ul>{anom_html}</ul>
      <h3>AI Root Cause</h3><p>{analysis.get('root_cause', 'N/A')}</p>
      <h3>Impact</h3><p>{analysis.get('impact', 'N/A')}</p>
      <h3>Suggested Fix</h3><ol>{fix_html}</ol>
      <div style="margin:24px 0;text-align:center">
        <a href="{ack_url}"
           style="background:#0984e3;color:white;padding:14px 32px;
                  border-radius:6px;text-decoration:none;font-size:16px;
                  font-weight:bold;display:inline-block">
          Acknowledge — I am working on it
        </a>
      </div>
      <p style="color:#636e72;font-size:12px;text-align:center">
        Acknowledging silences alerts for {JIRA_CHECK_MINUTES} minutes.
      </p>
    </body></html>"""

    _send_email(
        f"[{severity}] ELK Alert — {jira_key} — {anomalies[0] if anomalies else ''}",
        html,
    )


def send_reminder_email(incident: dict):
    jira_key = incident.get("jira_key", "N/A")
    jira_url = f"{JIRA_URL}/browse/{jira_key}"
    severity = incident.get("severity", "?")
    elapsed = int((time.time() - incident.get("acked_at", time.time())) / 60)
    anomalies = incident.get("anomalies", [])
    anom_html = "".join(f"<li>{a}</li>" for a in anomalies)

    html = f"""
    <html><body style="font-family:sans-serif;max-width:640px;margin:auto;padding:20px">
      <div style="background:#e17055;color:white;padding:16px;border-radius:8px;margin-bottom:20px">
        <h2 style="margin:0">Reminder — [{severity}] Still In Progress</h2>
        <p style="margin:4px 0 0">
          Ticket {jira_key} acknowledged {elapsed} minutes ago — still not resolved
        </p>
      </div>
      <div style="background:#f5f6fa;padding:12px;border-radius:8px;margin-bottom:16px">
        <b>Jira Ticket:</b>
        <a href="{jira_url}" style="color:#0984e3;font-weight:bold">{jira_key}</a>
      </div>
      <h3>Originally reported anomalies</h3><ul>{anom_html}</ul>
      <p><b>Time elapsed:</b> {elapsed} minutes</p>
      <p style="color:#636e72">
        If the issue is resolved, please close
        <a href="{jira_url}">{jira_key}</a> in Jira.
      </p>
    </body></html>"""

    _send_email(
        f"[REMINDER] {jira_key} — [{severity}] still in progress after {elapsed}m",
        html,
    )


def send_resolve_email(alert: dict, stats: dict):
    severity = alert.get("severity", "?")
    duration = int((time.time() - alert.get("fired_at", time.time())) / 60)
    anomalies = alert.get("anomalies", [])
    anom_html = "".join(f"<li>{a}</li>" for a in anomalies)

    html = f"""
    <html><body style="font-family:sans-serif;max-width:640px;margin:auto;padding:20px">
      <div style="background:#00b894;color:white;padding:16px;border-radius:8px;margin-bottom:20px">
        <h2 style="margin:0">[RESOLVED] ELK Monitor — Issue Cleared</h2>
        <p style="margin:4px 0 0">Active for {duration} minutes</p>
      </div>
      <h3>Was alerting on:</h3>
      <ul style="color:#00b894">{anom_html}</ul>
      <p>Current errors: <b>{stats['error_count']}</b> |
         Avg response: <b>{stats['avg_response_ms']}ms</b></p>
      <p style="color:#636e72">No action needed — system is healthy.</p>
    </body></html>"""

    _send_email(
        f"[RESOLVED] ELK Monitor — {severity} alert cleared after {duration}m",
        html,
    )


# =============================================================================
#  AUTO-RESOLVE DETECTION
# =============================================================================
def check_resolved(stats: dict):
    if not active_alerts:
        return
    errors_now = stats.get("error_count", 0)
    avg_rt_now = stats.get("avg_response_ms", 0)
    resolved_fps = []

    for fp, alert in active_alerts.items():
        if errors_now < ERROR_THRESHOLD and avg_rt_now < 2000:
            resolved_fps.append(fp)
            duration = int((time.time() - alert.get("fired_at", time.time())) / 60)
            print(f"\n    [RESOLVED] Issue cleared after {duration}m — sending resolve notification")
            send_resolve_email(alert, stats)

    for fp in resolved_fps:
        active_alerts.pop(fp, None)
        alert_cache.pop(fp, None)
        incidents.pop(fp, None)


# =============================================================================
#  INCIDENT HANDLER (Jira + email with ACK button)
# =============================================================================
def handle_incident(anomalies: list, analysis: dict, stats: dict,
                    severity: str, fp: str):
    if severity == "LOW":
        print("    [INCIDENT] LOW severity — skipping Jira ticket")
        return

    # If incident already exists for this fingerprint
    if fp in incidents:
        prev_severity = incidents[fp].get("severity", "LOW")
        prev_errors = incidents[fp].get("error_count_at_ack", 0) or incidents[fp].get("stats", {}).get("error_count", 0)
        current_errors = stats.get("error_count", 0)

        escalated = SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(prev_severity, 0)
        doubled = prev_errors > 0 and current_errors >= prev_errors * 2

        if escalated:
            print(f"    [INCIDENT] Escalated {prev_severity} -> {severity} — re-firing")
        elif doubled:
            print(f"    [INCIDENT] Errors doubled ({prev_errors} -> {current_errors}) — re-firing")
        elif incidents[fp].get("acked"):
            print("    [INCIDENT] Already acknowledged — suppressing")
            return
        else:
            print("    [INCIDENT] Already tracked, pending ACK — suppressing")
            return

    jira = create_jira_ticket(anomalies, analysis, stats, severity)
    if not jira:
        jira = {"key": "N/A", "url": "#"}

    incidents[fp] = {
        "jira_key": jira.get("key"),
        "jira_url": jira.get("url"),
        "severity": severity,
        "anomalies": anomalies,
        "stats": stats,
        "error_count_at_ack": 0,
        "created_at": time.time(),
        "acked": False,
        "acked_at": None,
    }

    send_incident_email(anomalies, analysis, stats, severity, jira, fp)
    print(f"    [INCIDENT] Tracked — {jira.get('key')} | waiting for ACK")


# =============================================================================
#  MAIN MONITOR LOOP (background thread)
# =============================================================================
def monitor_loop():
    print("=" * 60)
    print("  ELK AI Monitor — Full Stack")
    print("  (5 token layers + Jira + ACK + auto-resolve)")
    print("=" * 60)
    print(f"  Poll interval    : {POLL_INTERVAL}s")
    print(f"  Window           : {WINDOW_MINUTES}m")
    print(f"  Error threshold  : {ERROR_THRESHOLD}")
    print(f"  Cooldowns        : LOW={COOLDOWN['LOW']}s  MED={COOLDOWN['MEDIUM']}s  "
          f"HIGH={COOLDOWN['HIGH']}s  CRIT=never")
    print(f"  Jira check       : {JIRA_CHECK_MINUTES}m")
    print(f"  Email (Brevo)    : {'ON -> ' + EMAIL_TO if EMAIL_TO else 'OFF'}")
    print(f"  Jira             : {'ON -> ' + JIRA_URL if JIRA_URL else 'OFF'}")
    print(f"  Claude API       : {'ON' if ANTHROPIC_KEY else 'MISSING'}")
    print(f"  ACK server       : {ACK_SERVER_URL}")
    print("=" * 60)

    while True:
        now = datetime.now().strftime("%H:%M:%S")
        print(f"\n[{now}] Polling Elasticsearch...")

        stats, errors = query_es()
        if not stats:
            print("    No data — retrying next cycle")
            time.sleep(POLL_INTERVAL)
            continue

        print(f"    total={stats['total']}  errors={stats['error_count']}  "
              f"avg_rt={stats['avg_response_ms']}ms")

        # Auto-resolve check
        check_resolved(stats)

        anomalies = detect_anomalies(stats, errors)

        if not anomalies:
            print("    No anomalies detected")
            time.sleep(POLL_INTERVAL)
            continue

        print(f"    {len(anomalies)} anomaly(s): {anomalies}")

        # Severity FIRST — then dedup uses it
        severity = get_severity(stats)
        fp = get_fingerprint(anomalies)
        print(f"    Severity: {severity}")

        # Layer 1 — severity-aware dedup
        if is_duplicate(anomalies, severity):
            time.sleep(POLL_INTERVAL)
            continue

        # Layer 2 — LOW uses template, MEDIUM+ hits Claude
        if not needs_claude(severity):
            analysis = template_alert(anomalies, stats, severity)
        else:
            analysis = analyse_with_claude(anomalies, errors, stats, severity)

        # Terminal output
        print(f"\n{'=' * 60}")
        print(f"  ALERT [{analysis.get('severity')}] — {now}")
        print(f"{'=' * 60}")
        print(f"  Root cause : {analysis.get('root_cause')}")
        print(f"  Impact     : {analysis.get('impact')}")
        print(f"  Fix:")
        for step in analysis.get("fix", []):
            print(f"    -> {step}")
        print(f"  Tip        : {analysis.get('tip')}")
        print(f"{'=' * 60}\n")

        # Track active alert
        active_alerts[fp] = {
            "severity": severity,
            "fired_at": time.time(),
            "anomalies": anomalies,
        }

        # Create Jira ticket + send email with ACK button
        handle_incident(anomalies, analysis, stats, severity, fp)

        time.sleep(POLL_INTERVAL)


# =============================================================================
#  ENTRYPOINT
# =============================================================================
def start():
    monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
    monitor_thread.start()

    print(f"\n  ACK server starting on port {ACK_SERVER_PORT}...")
    app.run(host="0.0.0.0", port=ACK_SERVER_PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    start()
