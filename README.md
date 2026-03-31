# ELK Logging Project with AI-Powered Alerting

A complete centralized logging solution using the **ELK Stack** (Elasticsearch, Logstash, Kibana) with a **Python Flask** log generator app and an **AI-powered monitoring system** that detects anomalies, creates Jira tickets, and sends email alerts via Brevo.

---

## Architecture Overview

```
Flask App (app.py)
    |
    | TCP (JSON logs every 2s)
    v
Logstash (port 5000)
    |
    | Enriches + transforms
    v
Elasticsearch (port 9200)
    |
    +---> Kibana Dashboard (port 5601)
    |
    +---> AI Monitor (monitor.py)
              |
              +---> Claude AI Analysis
              +---> Jira Ticket Creation
              +---> Email Alerts (Brevo)
              +---> ACK Server (port 8001)
```

---

## Prerequisites

- **Docker** & **Docker Compose** (v2+)
- **Python 3.9+**
- **~2 GB RAM** available for ELK containers

### Optional (for AI alerting)

- Anthropic API key (Claude)
- Brevo (Sendinblue) API key for email alerts
- Jira Cloud account for ticket creation

---

## Project Structure

```
elk-logging-project/
|-- app.py                    # Flask log generator app
|-- Dockerfile                # Docker image for the log generator
|-- docker-compose.yml        # ELK stack + app orchestration
|-- logstash.conf             # Logstash pipeline configuration
|-- requirements.txt          # Python deps for app.py
|-- import_dashboard.sh       # Script to import Kibana dashboard
|-- dashboard.ndjson          # Pre-built Kibana dashboard export
|-- aialert/
|   |-- monitor.py            # AI-powered monitoring & alerting
|   |-- requirements.txt      # Python deps for monitor.py
```

---

## Quick Start

### Step 1: Start the ELK Stack

```bash
# Clone the project
cd elk-logging-project

# Start all services (Elasticsearch, Logstash, Kibana, App)
docker-compose up -d
```

Wait ~30-60 seconds for Elasticsearch to become healthy. Check status:

```bash
# Verify Elasticsearch is running
curl http://localhost:9200

# Verify Logstash is accepting connections
curl -v telnet://localhost:5000

# Check all containers are up
docker-compose ps
```

### Step 2: Verify Logs Are Flowing

The Flask app starts automatically and sends logs every 2 seconds. Verify:

```bash
# Check app logs
docker-compose logs -f app

# Check Logstash is receiving and forwarding
docker-compose logs -f logstash

# Query Elasticsearch directly
curl "http://localhost:9200/logs-*/_count"
```

### Step 3: Import Kibana Dashboard

```bash
chmod +x import_dashboard.sh
./import_dashboard.sh
```

Open Kibana at **http://localhost:5601/app/dashboards** and set the time range to **Last 15 minutes**.

### Step 4: (Optional) Run the AI Monitor

```bash
cd aialert

# Install dependencies
pip install -r requirements.txt

# Create a .env file
cat > .env << 'EOF'
# Required
ES_HOST=http://localhost:9200

# Claude AI (required for MEDIUM+ severity analysis)
ANTHROPIC_API_KEY=sk-ant-xxxxx

# Email alerts via Brevo (optional)
BREVO_API_KEY=xkeysib-xxxxx
EMAIL_FROM=alerts@yourdomain.com
EMAIL_FROM_NAME=ELK AI Monitor
EMAIL_TO=team@yourdomain.com

# Jira integration (optional)
JIRA_URL=https://yourcompany.atlassian.net
JIRA_EMAIL=you@company.com
JIRA_API_TOKEN=xxxxx
JIRA_PROJECT=OPS

# Tuning (optional)
POLL_INTERVAL=30
WINDOW_MINUTES=2
ERROR_THRESHOLD=3
JIRA_CHECK_MINUTES=30
ACK_SERVER_PORT=8001
ACK_SERVER_URL=http://localhost:8001
EOF

# Run the monitor
python monitor.py
```

The monitor starts:
- A **background polling loop** that queries Elasticsearch every 30s
- An **ACK web server** on port 8001 for acknowledging alerts

---

## Running the App Standalone (Without Docker)

If you want to run the Flask app outside Docker:

```bash
# Install dependencies
pip install flask python-json-logger gunicorn

# Set Logstash host (default: localhost:5000)
export LOGSTASH_HOST=localhost
export LOGSTASH_PORT=5000

# Run with Python
python app.py

# Or with Gunicorn (production)
gunicorn app:app --workers 2 --bind 0.0.0.0:8000
```

### App Endpoints

| Endpoint             | Description                              |
|----------------------|------------------------------------------|
| `GET /`              | Service status                           |
| `GET /health`        | Health check                             |
| `GET /send-logs/100` | Send N bulk logs to Logstash (max 500)   |
| `GET /stats`         | View current app configuration           |

### Monitor Endpoints (port 8001)

| Endpoint                    | Description                        |
|-----------------------------|------------------------------------|
| `GET /`                     | Monitor service status             |
| `GET /health`               | Health check                       |
| `GET /status`               | Active incidents and alert details |
| `GET/POST /acknowledge?fp=` | Acknowledge an incident            |

---

## Environment Variables

### App (app.py)

| Variable        | Default     | Description              |
|-----------------|-------------|--------------------------|
| `LOGSTASH_HOST` | `localhost` | Logstash hostname        |
| `LOGSTASH_PORT` | `5000`      | Logstash TCP port        |

### Monitor (monitor.py)

| Variable            | Default                  | Description                         |
|---------------------|--------------------------|-------------------------------------|
| `ES_HOST`           | `http://localhost:9200`  | Elasticsearch URL                   |
| `POLL_INTERVAL`     | `30`                     | Seconds between ES polls            |
| `WINDOW_MINUTES`    | `2`                      | Time window for log analysis        |
| `ERROR_THRESHOLD`   | `3`                      | Min errors to trigger anomaly       |
| `ANTHROPIC_API_KEY` | (empty)                  | Claude API key                      |
| `BREVO_API_KEY`     | (empty)                  | Brevo email API key                 |
| `EMAIL_FROM`        | (empty)                  | Sender email address                |
| `EMAIL_TO`          | (empty)                  | Recipient email address             |
| `JIRA_URL`          | (empty)                  | Jira Cloud base URL                 |
| `JIRA_EMAIL`        | (empty)                  | Jira account email                  |
| `JIRA_API_TOKEN`    | (empty)                  | Jira API token                      |
| `JIRA_PROJECT`      | `OPS`                    | Jira project key                    |
| `JIRA_CHECK_MINUTES`| `30`                     | Minutes before Jira follow-up check |
| `ACK_SERVER_PORT`   | `8001`                   | ACK server port                     |
| `ACK_SERVER_URL`    | `http://localhost:8001`  | ACK server public URL               |

---

## Stopping the Stack

```bash
# Stop all containers
docker-compose down

# Stop and remove volumes (clears all data)
docker-compose down -v
```

---

## Troubleshooting

| Issue                            | Fix                                                       |
|----------------------------------|-----------------------------------------------------------|
| Elasticsearch won't start        | Increase Docker memory to 4GB+ or lower `ES_JAVA_OPTS`   |
| Logstash not receiving logs      | Check port 5000 is free: `lsof -i :5000`                 |
| No data in Kibana                | Set time range to "Last 15 minutes", check app is running |
| Monitor can't reach ES           | Verify `ES_HOST` and that ES is accessible                |
| Email not sending                | Check `BREVO_API_KEY`, `EMAIL_FROM`, `EMAIL_TO` are set   |
| Jira tickets not creating        | Verify `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`        |
