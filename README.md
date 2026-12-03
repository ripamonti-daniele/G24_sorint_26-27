# Enterprise Cyber Range — SORINT.lab MSP Simulation Platform

Piattaforma interattiva full-stack per la simulazione deterministica di infrastrutture IT aziendali, attacchi informatici multi-stadio, monitoraggio SOC, difesa attiva, analisi dei rischi e formazione tecnica.

> **Nota di sicurezza e trasparenza**: Tutti gli attacchi e le vulnerabilità sono modellati tramite una macchina a stati logica e controllata (`SimulationEngine`). La piattaforma non esegue malware reale, exploit binari o traffico offensivo verso reti esterne. La topologia iniziale preconfigurata rappresenta un modello dimostrativo di laboratorio ispirato alle tecnologie di un Managed IT Services Provider (zero dati riservati).

---

## Architettura Principale

- **Backend**: Python 3.12, FastAPI, WebSocket (`/ws/simulation/active?ticket=...` autenticato tramite ticket monouso `POST /api/ws/ticket`), Modalità Aula **Blind SOC** (`/api/classroom/*`), **Alert Fatigue & Triage** (`/api/soc/noise`, `/api/soc/alerts/{id}/triage`), **Danni Collaterali Reversibili**, Export Report (`/api/simulation/report/export`), NetworkX, Pydantic v2, SQLAlchemy 2.0 (PostgreSQL con fallback automatico su SQLite locale).
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS v4, React Flow (`@xyflow/react`), Apache ECharts, Lucide Icons, Zustand.
- **Motori Indipendenti (`backend/app/engines/`)**:
  - `network_engine.py`: Valutazione deterministica L2/L3 (IPv4/CIDR, VLAN access/trunk/isolate, default gateway, tabelle di routing, regole Firewall/NGFW, segmentazione multi-tenant, Zero Trust).
  - `attack_catalog.py`: **89 attacchi** in 6 categorie (Malware, Network, Active Directory & Identity, Server & Web, Cloud & Container, Virtualization & Infrastructure) + **8 Attack Chain** preconfigurate (inclusa la compromissione MSP & pivot cross-tenant).
  - `defense_engine.py`: **16 controlli di sicurezza** configurabili su 3 livelli di maturità con calcolo MTTD/MTTR e comparazione `Config A` vs `Config B`.
  - `simulation_engine.py`: Macchina a stati con esecuzione `Run`, `Stream Live`, `Step-by-Step`, `Pause/Resume/Stop/Reset`, velocità variabile e rollback immediato.
  - `soc_engine.py`: Generazione automatica alert SIEM/EDR/IDS/IPS/WAF/NDR/VulnScanner/SOAR e azioni reali di contenimento (isolamento host, blocco NGFW Priority 1, disabilitazione account, ripristino da backup WORM).
  - `risk_engine.py`: Calcolo impatto deterministico sul grafo delle dipendenze (DAG) + simulazione Monte Carlo a 1.000 iterazioni.
  - `academy_engine.py`: **14 moduli tecnici**, Investigation Drill *"Il Collaboratore Paziente"* e Quiz interattivo su 3 livelli (Base, Intermedio, Avanzato) con persistenza punteggi.

---

## Deploy Online (Pubblicazione Web HTTPS + WebSocket)

Il repository include un `Dockerfile` multi-stage unico (build React + server FastAPI/WebSocket sulla stessa porta `$PORT`) oltre ai manifest `render.yaml` e `railway.toml`:

- **Deploy su Render (1 clic da GitHub, piano Free disponibile)**:
  Apri https://render.com/deploy?repo=https://github.com/ripamonti-daniele/G24_sorint_26-27 (legge automaticamente `render.yaml` e `Dockerfile`).
- **Deploy su Railway**:
  Collega la repository GitHub su Railway (rileva automaticamente `railway.toml` e `Dockerfile`, con supporto PostgreSQL opzionale via `DATABASE_URL`).

---

## Avvio Rapido in 1 Solo Step (Consigliato su Windows)

- **Opzione A — Eseguibile Standalone (`EnterpriseCyberRange.exe`)**:
  Fai doppio clic su `EnterpriseCyberRange.exe` (oppure avvia `Start-CyberRange.bat`). Avvia automaticamente server API, WebSocket e interfaccia web su `http://127.0.0.1:8000` aprendo il browser senza dover installare Node.js o avviare più terminali.
- **Opzione B — Installazione con Collegamenti Desktop / Menu Start**:
  Fai doppio clic su `Install-EnterpriseCyberRange.bat` (o esegui `EnterpriseCyberRange.exe --install`) per installare l'app in `%LOCALAPPDATA%\Programs\EnterpriseCyberRange` con collegamenti diretti su Desktop e Menu Start.
- **Opzione C — Rigenerare l'eseguibile da sorgente**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
  ```

---

## Avvio Rapido Locale (Sviluppo)

### 1. Backend (FastAPI + SQLite di fallback automatico)
```powershell
cd backend
pip install -r requirements.txt
$env:PYTHONPATH = (Get-Location).Path
uvicorn app.api.main:app --host 0.0.0.0 --port 8000 --reload
```
API Swagger disponibile su: `http://localhost:8000/docs`

### 2. Frontend (React + Vite)
In un secondo terminale:
```powershell
cd frontend
npm install
npm run dev
```
Applicazione web disponibile su: `http://localhost:5173`

### 3. Avvio Full-Stack con Docker Compose (PostgreSQL + Redis + FastAPI + Nginx)
```bash
docker compose up --build
```
- Frontend: `http://localhost:5173`
- Backend API: `http://localhost:8000/docs`

---

## Variabili d'Ambiente di Produzione (Hardening & Deployment)

| Variabile | Default | Descrizione |
|---|---|---|
| `DATABASE_URL` | *(vuoto -> SQLite locale)* | Connection string PostgreSQL (es. gestito da Railway). |
| `ALLOWED_ORIGINS` | Dominio Railway + `localhost` | Lista separata da virgole dei domini CORS autorizzati. |
| `REQUIRE_AUTH` | `false` | Se `true`, richiede JWT su tutte le API operative e WebSocket disabilitando la Modalità Ospite. |
| `ENABLE_DOCS` | `true` se `REQUIRE_AUTH=false`, altrimenti `false` | Abilita/disabilita `/docs`, `/redoc`, `/openapi.json` e il relativo link in `/about`. |
| `TRUSTED_PROXY_HOPS` | `1` su Railway, `0` in locale | Numero di reverse proxy fidati da destra in `X-Forwarded-For` per il rate limiter IP. |
| `RATE_LIMIT_SCALE` | `1.0` (clamp `0.5–20.0`) | Moltiplicatore limiti rate-limit per IP (utile per aule numerose dietro NAT condiviso). |

---

## Esecuzione Test Automatici (TEST 1 – TEST 32)

```powershell
python -m pytest backend/tests/test_cyber_range_e2e.py -v
```
Copre tutti i 12 casi obbligatori della specifica più CRUD custom chain, ticket WebSocket monouso, pool autenticati/ospiti separati, rate limiting proxy-aware (`RATE_LIMIT_SCALE`), `ENABLE_DOCS`, modalità aula **Blind SOC** anti-spoiler + Debriefing Scorecard, Alert Fatigue deterministico + triage TP/FP, danni collaterali reversibili, export report `.json`/`.md`, Reset Atomico con `state_epoch`, pagina Tutorial Interattivo v3.1 (`tutorial_enabled`) e sincronizzazione WS live Instructor↔Trainee.
