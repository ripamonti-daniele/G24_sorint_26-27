# Architettura Software — Enterprise Cyber Range

## Struttura delle Directory

```text
Progetto/
├── backend/
│   ├── app/
│   │   ├── api/main.py                  # REST API + POST /api/ws/ticket + WS /ws/simulation/{id}?ticket=...
│   │   ├── db/storage.py                # Persistenza PostgreSQL (SQLAlchemy 2.0) / SQLite
│   │   ├── engines/
│   │   │   ├── academy_engine.py        # 14 Moduli, Drill Supply Chain, Quiz Engine
│   │   │   ├── attack_catalog.py        # 89 Attacchi + 8 Attack Chain multi-stadio
│   │   │   ├── defense_engine.py        # 16 Difese configurabili + livelli L1-L3
│   │   │   ├── network_engine.py        # Motore L2/L3 deterministico su NetworkX
│   │   │   ├── risk_engine.py           # DAG RTO/Costi + Monte Carlo 1.000 run
│   │   │   ├── simulation_engine.py     # Macchina a stati + Config A vs B comparator
│   │   │   └── soc_engine.py            # Alert SIEM/EDR/NDR, Incident & SOAR actions
│   │   ├── models/
│   │   │   ├── device_catalog.py        # 55 template dispositivi enterprise
│   │   │   └── schemas.py               # Modelli Pydantic v2
│   │   ├── topologies/sorint_msp.py     # Topologia preconfigurata MSP (13 zone, 10 VLAN, 36 dispositivi + Internet)
│   │   └── engines/classroom_engine.py  # Blind SOC ClassroomManager, anti-spoiler, scorecard & report export
│   ├── tests/test_cyber_range_e2e.py    # Suite E2E certificata (TEST 1 – TEST 32)
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/client.ts                # Client REST tipizzato + WebSocket
│   │   ├── components/                  # EChart, DeviceIcon, SidebarLayout
│   │   ├── features/
│   │   │   ├── dashboard/               # Sezione A: Dashboard KPI live
│   │   │   ├── network-lab/             # Sezione B: React Flow Editor + Inspector
│   │   │   ├── simulator/               # Sezione C: 89 Attacchi + Chain Builder
│   │   │   ├── soc/                     # Sezione D: SOC Console + 16 Difese + A/B
│   │   │   ├── academy/                 # Sezione E: 14 Moduli + Drill + Quiz
│   │   │   ├── risk/                    # Sezione F: Risk & Monte Carlo Analytics
│   │   │   └── tutorial/                # Sezione G (v3.1): Tutorial Interattivo, 4 Missioni & Guida Blind SOC
│   │   ├── store/useCyberStore.ts       # Store Zustand sincronizzato via WS
│   │   └── types/cyber.ts               # Tipi TypeScript allineati agli schemi Pydantic
│   ├── Dockerfile
│   └── nginx.conf
├── docs/ARCHITECTURE.md
├── docker-compose.yml
└── README.md
```

## Flusso Deterministico del Simulation Engine

1. **Pre-requisiti (`_check_prerequisites`)**: verifica isolamento SOC di sorgente/destinazione, presenza Active Directory (`requires_ad`), compatibilità nodo e raggiungibilità reale tramite `NetworkEngine`.
2. **Raggiungibilità L2/L3 (`NetworkEngine.check_reachability`)**: valida appartenenza IP/subnet, presenza gateway, VLAN access/trunk, isolamento VLAN (`VlanConfig.isolated`), attraversamento Router/Switch L3, regole Firewall/NGFW ordinate per priorità, policy di segmentazione multi-tenant e Zero Trust.
3. **Valutazione Difese (`DefenseEngine.evaluate_attack_against_target`)**: incrocia i sensori attivi (SIEM/EDR/IDS/IPS/WAF/NDR/VulnScanner) e valuta il blocco deterministico in base alle difese abilitate, al livello di maturità e alle protezioni sul dispositivo target.
4. **Impatto & Propagazione (`_apply_attack_impact` & `_propagate`)**: aggiorna stato dispositivo (`compromised`, `encrypted`, `down`, `degraded`), disponibilità, latenza, CPU, credenziali compromesse e propaga lungo i soli percorsi effettivamente raggiungibili (rispettando `immutable_backup`, `hosted_on`, `depends_on` e difese sui vicini).
5. **Telemetria & Rischio**: emette eventi in tempo reale via WebSocket (canale autenticato tramite ticket monouso opaco TTL 20s emesso da `POST /api/ws/ticket`, senza JWT in query string) verso `SocEngine` e ricalcola il `RiskAnalysisReport` tramite `RiskEngine`.

## Sicurezza, Isolamento Sessioni e Variabili d'Ambiente

- **Pool separati**: `AppRuntime` separa `auth_sessions` (`user:<id>`, max 200) e `guest_sessions` (`sess:<X-Session-Id>`, max 80) impedendo l'eviction DoS degli utenti autenticati; la creazione di nuove sessioni ospite è limitata per IP (10/min).
- **Rate Limiting Proxy-Aware**: `SlidingWindowRateLimiter` con memoria limitata (`max_keys=2000`) ed estrazione IP tramite `TRUSTED_PROXY_HOPS` su endpoint auth, ticket WS, simulazione e analisi Monte Carlo.

| Variabile | Default | Descrizione |
|---|---|---|
| `DATABASE_URL` | *(SQLite fallback)* | Stringa di connessione PostgreSQL di produzione. |
| `ALLOWED_ORIGINS` | Railway URL + `localhost` | Origini consentite dal middleware CORS. |
| `REQUIRE_AUTH` | `false` | Se `true`, impone autenticazione Bearer su tutte le API operative e WS. |
| `ENABLE_DOCS` | `!REQUIRE_AUTH` | Espone o nasconde `/docs`, `/redoc` e `/openapi.json`. |
| `TRUSTED_PROXY_HOPS` | `1` su Railway / `0` locale | Numero di hop reverse proxy affidabili da destra in `X-Forwarded-For`. |
| `RATE_LIMIT_SCALE` | `1.0` (`0.5`–`20.0`) | Moltiplicatore dei limiti rate limiting IP per laboratori d'aula dietro NAT singolo (esposto in `/api/health`). |

## Modalità Aula v3.0 (Blind SOC, Alert Fatigue & Danni Collaterali)

- **Blind SOC (`ClassroomManager`)**: stanze condivise identificate da codice `SRN-XXXX` e segreto `instructor_key`; l'Instructor orchestra attacchi, rumore e reset mentre i Trainee operano in sola telemetria difensiva (`403` server-side sulle rotte offensive/topologia/noise e sanitizzazione anti-spoiler di `SocAlert`, `SimulationState` e payload WebSocket).
- **Alert Fatigue**: 4 livelli di rumore (`off`, `low`, `medium`, `high`) con 14 template realistici MSP e `noise_seed` opzionale deterministico; i Trainee eseguono triage (`open`, `investigating`, `dismissed_fp`, `escalated_tp`) con `evidence_hints` strutturati.
- **Danni Collaterali & Rollback**: `isolate`, `block-ngfw` e `disable-account` propagano downtime sui workload dipendenti (`CollateralEvent`, `collateral_downtime_cost_eur`, `tenant_sla_status`) quando colpiscono nodi/servizi sani o condivisi; le azioni `unisolate`, `unblock-ngfw` e `enable-account` ripristinano stato e SLA.
- **Debriefing & Export**: `POST /api/classroom/reveal` calcola la pagella `0–100` (`ClassroomScorecard`) e sblocca `GET /api/simulation/report/export?format=json|md`.
