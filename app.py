import socket
import json
import random
import time
import threading
from datetime import datetime
from flask import Flask, jsonify

app = Flask(__name__)

LOGSTASH_HOST = 'localhost'
LOGSTASH_PORT = 5000

users = ['user_001', 'user_002', 'admin', 'guest', 'user_003']
endpoints = ['/api/login', '/api/data', '/health', '/api/users', '/api/products']
response_codes = [200, 201, 400, 401, 403, 500, 502, 503]
ips = ['192.168.1.1', '10.0.0.5', '172.16.0.1', '203.0.113.45']
methods = ['GET', 'POST', 'PUT', 'DELETE']

def send_to_logstash(log_entry):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((LOGSTASH_HOST, LOGSTASH_PORT))
        sock.send((json.dumps(log_entry) + '\n').encode('utf-8'))
        sock.close()
    except Exception as e:
        print(f"[ERROR] Logstash send failed: {e}")

def build_log():
    status = random.choice(response_codes)
    log = {
        "timestamp": datetime.utcnow().isoformat(),
        "endpoint": random.choice(endpoints),
        "method": random.choice(methods),
        "status": status,
        "client_ip": random.choice(ips),
    }
    if status in [200, 201]:
        log["level"] = "INFO"
        log["message"] = "API request successful"
        log["user_id"] = random.choice(users)
        log["response_time_ms"] = random.randint(10, 5000)
    elif 400 <= status < 500:
        log["level"] = "WARNING"
        log["message"] = "Client error occurred"
        log["user_id"] = random.choice(users)
        log["error_message"] = f"HTTP {status} Client Error"
    else:
        log["level"] = "ERROR"
        log["message"] = "Server error occurred"
        log["error_code"] = f"ERR_{status}"
        log["error_message"] = "Internal Server Error"
    return log

def continuous_log_generator():
    print("[LOG GENERATOR] Started background log generation...")
    while True:
        log = build_log()
        send_to_logstash(log)
        print(f"[LOG] {log['level']} | {log['status']} | {log['endpoint']} | {log.get('user_id','system')}")
        time.sleep(2)

@app.route('/')
def index():
    return jsonify({
        "status": "running",
        "service": "ELK Log Generator",
        "message": "Logs are being sent to Logstash continuously"
    })

@app.route('/health')
def health():
    return jsonify({"status": "healthy", "timestamp": datetime.utcnow().isoformat()})

@app.route('/send-logs/<int:count>')
def send_bulk_logs(count):
    sent = 0
    for _ in range(min(count, 500)):
        log = build_log()
        send_to_logstash(log)
        sent += 1
    return jsonify({"sent": sent, "message": f"Successfully sent {sent} logs to Logstash"})

@app.route('/stats')
def stats():
    return jsonify({
        "logstash_host": LOGSTASH_HOST,
        "logstash_port": LOGSTASH_PORT,
        "endpoints": endpoints,
        "users": users,
        "log_interval_seconds": 2
    })

thread = threading.Thread(target=continuous_log_generator, daemon=True)
thread.start()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000, debug=False)
