# 🛡️ SentinelAI — Log Analysis & Security Monitoring Dashboard

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-pytest-blue?logo=pytest)](tests/)

> **Real-time log analysis and security monitoring** — detect unauthorized access, track token usage, and visualize threats with a premium dark-mode dashboard.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔐 **Unauthorized Access Detection** | Automatically flags non-admin users accessing restricted resources with severity classification (CRITICAL / HIGH / MEDIUM) |
| 📊 **Token Usage Monitoring** | Aggregates per-user token consumption with threshold alerts at 80% (WARNING) and 100% (CRITICAL) |
| 📁 **Multi-Format Log Support** | Ingest logs in JSON, plain text, and CSV formats seamlessly |
| ⚡ **Real-Time WebSocket Streaming** | Live log streaming and dashboard updates via WebSocket connections |
| 👑 **Admin Management** | Dynamic admin promotion/demotion with case-insensitive username matching |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| **Backend** | [FastAPI](https://fastapi.tiangolo.com) (Python 3.11+) |
| **Frontend** | Vanilla JavaScript · Semantic HTML5 · CSS3 |
| **Charts** | [Chart.js](https://www.chartjs.org/) |
| **Deployment** | [Render](https://render.com) |

---

## 🚀 Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/your-username/sentinelai.git
cd sentinelai
```

### 2. Create your environment file

```bash
cp .env.example .env
# Edit .env with your preferred settings
```

### 3. Install dependencies

```bash
pip install -r backend/requirements.txt
```

### 4. Run the server

```bash
uvicorn backend.app:app --host 0.0.0.0 --port 8000 --reload
```

### 5. Open the dashboard

Navigate to **[http://localhost:8000](http://localhost:8000)** in your browser.

---

## 📡 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serve the dashboard UI |
| `POST` | `/api/upload` | Upload log files (JSON / text / CSV) |
| `POST` | `/api/analyze` | Run full analysis on uploaded logs |
| `GET` | `/api/alerts` | Retrieve current security alerts |
| `GET` | `/api/token-usage` | Get token usage statistics |
| `GET` | `/api/access-summary` | Get access violation summary |
| `WS` | `/ws/logs` | WebSocket endpoint for real-time log streaming |
| `POST` | `/api/admin/add` | Add a new admin user |
| `POST` | `/api/admin/remove` | Remove an admin user |

---

## 📄 Log Format Documentation

SentinelAI supports three log formats:

### JSON Format

```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "username": "john_dev",
  "resource": "server-prod-01",
  "tokens_used": 1500,
  "ip_address": "192.168.1.100",
  "action": "access"
}
```

### Text Format

```
2024-01-15 10:30:00 | john_dev | server-prod-01 | 1500 tokens | 192.168.1.100
```

### CSV Format

```csv
timestamp,username,resource,tokens_used,ip_address
2024-01-15T10:30:00Z,john_dev,server-prod-01,1500,192.168.1.100
```

---

## 👑 Default Admins

The following users are configured as default administrators and are **never** flagged for unauthorized access:

| Username | Role |
|---|---|
| **PARAG** | Default Admin |
| **ALIZA** | Default Admin |

> **Note:** Admin matching is **case-insensitive** — `parag`, `PARAG`, and `Parag` are all recognized.

Additional admins can be added dynamically via the `/api/admin/add` endpoint.

---

## 🖼️ Screenshots

> _Screenshots will be added here after the initial deployment._

| Dashboard | Alerts Panel | Token Usage |
|---|---|---|
| ![Dashboard](screenshots/dashboard.png) | ![Alerts](screenshots/alerts.png) | ![Tokens](screenshots/tokens.png) |

---

## ☁️ Deployment (Render)

SentinelAI is pre-configured for one-click deployment on [Render](https://render.com):

1. Fork this repository
2. Connect your Render account to GitHub
3. Create a new **Web Service** and select this repo
4. Render will auto-detect the `render.yaml` configuration
5. Click **Deploy** — your dashboard will be live in minutes

### Environment Variables (set in Render dashboard)

| Variable | Default | Description |
|---|---|---|
| `TOKEN_THRESHOLD` | `50000` | Max tokens per user per day |
| `RESTRICTED_RESOURCES` | `server-prod-01,...` | Comma-separated restricted resources |
| `DEFAULT_ADMINS` | `parag,aliza` | Comma-separated admin usernames |
| `PYTHON_VERSION` | `3.11.0` | Python runtime version |

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  Built with ❤️ for <strong>HackPrix 2026</strong>
</p>
