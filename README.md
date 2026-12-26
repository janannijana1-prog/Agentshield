# AGENTSHIELD 2.0 — Autonomous AI Agent Security Framework

A full-stack cybersecurity platform protecting autonomous AI agents (**HR Agent**, **Finance Agent**, **Email Agent**) from indirect prompt injection, unauthorized tool execution, cross-agent data contamination, and sensitive data leakage through three defense layers: **Prevent, Detect, and Contain**.

## Architecture & Core Security Layers

1. **Prevent (Default-Deny Security Gateway & Scoped Permissions)**
   - Task Controller issues narrowly scoped, time-bound (`TTL`) permissions per agent session (`HR-001`, `FIN-002`, `MAIL-003`).
   - Every tool invocation is intercepted pre-execution across 7 verification steps (permission validity, expiry/revocation, tool/action allowlist, data sensitivity classification, destination control, semantic decoy detection, and indirect prompt injection checks), returning **ALLOW**, **BLOCK**, or **HOLD** (human approval for partner requests).
   - Policy enforcement operates strictly on every call, even when zero decoys trigger.
2. **Detect (Taint Tracking, Adaptive Decoys & Semantic Detection)**
   - Tracks sensitive data classifications (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `UNTRUSTED_INPUT`, `DECOY`) across documents and cross-agent transfers.
   - Generates unique synthetic decoys per agent session (budgets, identifiers, file references, and decoy honey-tools).
   - Hybrid semantic detector (`Sentence Transformers` when installed via `requirements-ml.txt`, with automatic `scikit-learn` TF-IDF + synonym-canonicalized cosine similarity fallback) combined with currency normalization (`₹49.36 crore` ↔ `493.6 million rupees` ↔ `4,936 lakh INR` ↔ word-form numbers), entity matching, and Base64/Hex/URL decoding.
   - Distinguishes raw text similarity from heuristic match scoring, and treats decoy matches as evidence of a **likely originating session**, not attacker identification.
3. **Contain & Recover (Provenance Analysis, Targeted Isolation & Checkpoints)**
   - Directed provenance tracking powered by **NetworkX** identifies affected paths while unaffected agent sessions continue operating.
   - Isolates compromised sessions and revokes active tokens, then restores eligible tasks from clean checkpoints with rotated permissions.
   - SHA-256 hash-linked audit log provides tamper detection and CSV/JSON export.

## Application Pages

1. **Dashboard** — Essential live counts (Active Agents, Monitored Requests, Blocked Threats, Isolated Sessions), HR/Finance/Email agent status with isolation/recovery controls, recent security incidents, an interactive **How AgentShield Works** pipeline diagram, and a **Start Simulation** action.
2. **Attack Simulation** — Compact scenario selector and large interactive execution area demonstrating what the agent receives, attempted action, gateway interception, security checks, decision rationale, and containment, with a live side-by-side comparison (**Without AgentShield** vs **With AgentShield**) using sandboxed mock tools plus a custom tool request tester.
3. **Threat Investigation** — Unified incident forensics, horizontal provenance workflow diagram (affected path in red, safe workflows in green), recovery controls, step-by-step decoy detection breakdown (currency normalization, entity matching, text similarity vs heuristic match), and expandable technical/audit logs.
4. **Security Evaluation** — Measured blocking rate, decoy detection rate, false-positive rate, gateway latency, and recovery success rate with executed test counts (`N/A` when insufficient data exists), plus an automated 17-case benchmark suite.

## Technology Stack

- **Frontend:** React 18, TypeScript, Tailwind CSS, Recharts, Lucide Icons
- **Backend:** Python 3.10+, FastAPI, LangGraph, NetworkX, SQLAlchemy (SQLite local / PostgreSQL via `DATABASE_URL`), WebSockets, scikit-learn (plus optional `sentence-transformers`)
- **AI Mode:** Deterministic Simulation Mode by default (zero paid API keys required), plus optional local **Ollama** (`LLM_MODE=ollama`) or OpenAI-compatible API (`LLM_MODE=external`)

## Setup & Execution Instructions

### Option A: Windows One-Command Launch (Unified Production Build)
```powershell
cd agentshield-2.0
.\start-windows.ps1
```
Open **http://127.0.0.1:8000** (OpenAPI docs at **http://127.0.0.1:8000/docs**).

### Option B: Development Mode (Separate Backend + Vite Dev Server)
```powershell
python -m pip install -r requirements.txt
# Optional: python -m pip install -r requirements-ml.txt
python -m uvicorn backend.main:app --reload --port 8000

# In a second terminal:
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** (proxies `/api` and `/ws` to `http://127.0.0.1:8000`).

### Option C: Docker Compose (with PostgreSQL)
```bash
docker compose up --build
```
- Frontend: **http://localhost:3000**
- Backend API: **http://localhost:8000/docs**

## Automated Testing

```powershell
python -m pytest tests -v
```
