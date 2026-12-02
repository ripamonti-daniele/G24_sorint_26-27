"""
Persistence Layer (PostgreSQL via SQLAlchemy 2.0 when configured, with built-in SQLite fallback).
Persists Users, Sessions, Workspace Sync State, Topologies, Simulation Runs,
Custom Attack Chains, and Cybersecurity Academy Quiz Progress.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from app.models.schemas import AttackChain, Topology


def _default_sqlite_path() -> str:
    env_path = os.getenv("SQLITE_PATH")
    if env_path:
        return env_path
    if getattr(sys, "frozen", False):
        base = os.getenv("LOCALAPPDATA") or str(Path.home())
        data_dir = Path(base) / "EnterpriseCyberRange"
        data_dir.mkdir(parents=True, exist_ok=True)
        return str(data_dir / "cyber_range.db")
    return os.path.join(os.path.dirname(__file__), "cyber_range.db")


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    iterations = 200_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        alg, iters_s, salt_hex, hash_hex = encoded.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iters_s),
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


class CyberRangeRepository:
    def __init__(self, db_path: Optional[str] = None):
        raw_url = os.getenv("DATABASE_URL", "").strip()
        if raw_url.startswith("postgres://"):
            raw_url = "postgresql://" + raw_url[len("postgres://"):]
        if raw_url.startswith("postgresql://"):
            try:
                import psycopg  # noqa: F401
            except ImportError:
                raw_url = "postgresql+psycopg2://" + raw_url[len("postgresql://"):]
        self.database_url = raw_url
        self.db_path = db_path or _default_sqlite_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._use_postgres = self.database_url.startswith("postgresql")
        self._pg_engine = None
        if self._use_postgres:
            import time
            from sqlalchemy import create_engine, text
            for attempt in range(5):
                try:
                    self._pg_engine = create_engine(self.database_url, pool_pre_ping=True)
                    self._init_postgres(text)
                    break
                except Exception as exc:
                    if attempt == 4:
                        print(f"[DB] PostgreSQL unavailable ({exc}); falling back to SQLite at {self.db_path}")
                        self._use_postgres = False
                    else:
                        time.sleep(2.0)
        if not self._use_postgres:
            self._init_sqlite()

    def _init_postgres(self, text_fn) -> None:
        with self._pg_engine.begin() as conn:
            conn.execute(text_fn("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT DEFAULT '',
                    role TEXT DEFAULT 'SOC Analyst',
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS user_workspace_state (
                    user_id TEXT PRIMARY KEY,
                    active_tab TEXT DEFAULT 'dashboard',
                    active_topology_id TEXT,
                    active_topology_json JSONB,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS topologies (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    name TEXT NOT NULL,
                    description TEXT,
                    is_preset BOOLEAN DEFAULT FALSE,
                    payload JSONB NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    topology_id TEXT,
                    scenario_name TEXT,
                    compromised_devices INTEGER,
                    unavailable_services INTEGER,
                    estimated_cost_eur DOUBLE PRECISION,
                    payload JSONB NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS quiz_progress (
                    id SERIAL PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    level TEXT NOT NULL,
                    score_pct DOUBLE PRECISION NOT NULL,
                    correct_count INTEGER NOT NULL,
                    total_questions INTEGER NOT NULL,
                    passed BOOLEAN NOT NULL,
                    details JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS custom_chains (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    name TEXT NOT NULL,
                    payload JSONB NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                ALTER TABLE topologies ADD COLUMN IF NOT EXISTS owner_id TEXT DEFAULT 'public';
                ALTER TABLE simulation_runs ADD COLUMN IF NOT EXISTS owner_id TEXT DEFAULT 'public';
                ALTER TABLE custom_chains ADD COLUMN IF NOT EXISTS owner_id TEXT DEFAULT 'public';
            """))

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_sqlite_column(self, conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _init_sqlite(self) -> None:
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT DEFAULT '',
                    role TEXT DEFAULT 'SOC Analyst',
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS user_workspace_state (
                    user_id TEXT PRIMARY KEY,
                    active_tab TEXT DEFAULT 'dashboard',
                    active_topology_id TEXT,
                    active_topology_json TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS topologies (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    name TEXT NOT NULL,
                    description TEXT,
                    is_preset INTEGER DEFAULT 0,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    topology_id TEXT,
                    scenario_name TEXT,
                    compromised_devices INTEGER,
                    unavailable_services INTEGER,
                    estimated_cost_eur REAL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quiz_progress (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    level TEXT NOT NULL,
                    score_pct REAL NOT NULL,
                    correct_count INTEGER NOT NULL,
                    total_questions INTEGER NOT NULL,
                    passed INTEGER NOT NULL,
                    details TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS custom_chains (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT DEFAULT 'public',
                    name TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)
            self._ensure_sqlite_column(conn, "topologies", "owner_id", "TEXT DEFAULT 'public'")
            self._ensure_sqlite_column(conn, "simulation_runs", "owner_id", "TEXT DEFAULT 'public'")
            self._ensure_sqlite_column(conn, "custom_chains", "owner_id", "TEXT DEFAULT 'public'")

    # --- USERS & AUTHENTICATION ---
    def create_user(
        self,
        username: str,
        email: str,
        password: str,
        full_name: str = "",
        role: str = "SOC Analyst",
    ) -> Dict[str, Any]:
        clean_user = username.strip().lower()
        clean_email = email.strip().lower()
        if len(clean_user) < 3:
            raise ValueError("Lo username deve contenere almeno 3 caratteri")
        if "@" not in clean_email or "." not in clean_email:
            raise ValueError("Inserisci un indirizzo email valido")
        if len(password) < 6:
            raise ValueError("La password deve contenere almeno 6 caratteri")

        user_id = f"usr-{uuid.uuid4().hex[:10]}"
        pw_hash = _hash_password(password)
        now = datetime.now(timezone.utc).isoformat()

        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                dup = conn.execute(
                    text("SELECT id FROM users WHERE LOWER(username) = :u OR LOWER(email) = :e"),
                    {"u": clean_user, "e": clean_email},
                ).fetchone()
                if dup:
                    raise ValueError("Username o email già registrati")
                conn.execute(
                    text("""
                        INSERT INTO users (id, username, email, full_name, role, password_hash)
                        VALUES (:id, :u, :e, :fn, :role, :ph)
                    """),
                    {"id": user_id, "u": clean_user, "e": clean_email, "fn": full_name.strip(), "role": role, "ph": pw_hash},
                )
        else:
            with self._conn() as conn:
                dup = conn.execute(
                    "SELECT id FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
                    (clean_user, clean_email),
                ).fetchone()
                if dup:
                    raise ValueError("Username o email già registrati")
                conn.execute(
                    """
                    INSERT INTO users (id, username, email, full_name, role, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, clean_user, clean_email, full_name.strip(), role, pw_hash, now),
                )

        return {
            "id": user_id,
            "username": clean_user,
            "email": clean_email,
            "full_name": full_name.strip() or clean_user,
            "role": role,
            "created_at": now,
        }

    def authenticate_user(self, identifier: str, password: str) -> Optional[Dict[str, Any]]:
        ident = identifier.strip().lower()
        if not ident or not password:
            return None
        row_data: Optional[Dict[str, Any]] = None

        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                r = conn.execute(
                    text("""
                        SELECT id, username, email, full_name, role, password_hash, created_at
                        FROM users WHERE LOWER(username) = :ident OR LOWER(email) = :ident
                    """),
                    {"ident": ident},
                ).fetchone()
                if r:
                    row_data = {
                        "id": r[0], "username": r[1], "email": r[2],
                        "full_name": r[3] or r[1], "role": r[4],
                        "password_hash": r[5], "created_at": str(r[6]),
                    }
        else:
            with self._conn() as conn:
                r = conn.execute(
                    """
                    SELECT id, username, email, full_name, role, password_hash, created_at
                    FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?
                    """,
                    (ident, ident),
                ).fetchone()
                if r:
                    row_data = dict(r)
                    row_data["full_name"] = row_data["full_name"] or row_data["username"]

        if not row_data or not _verify_password(password, row_data["password_hash"]):
            return None

        row_data.pop("password_hash", None)
        return row_data

    def create_session(self, user_id: str, days_valid: int = 30) -> str:
        token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(days=days_valid)).isoformat()
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("INSERT INTO sessions (token, user_id, expires_at) VALUES (:tok, :uid, :exp)"),
                    {"tok": token, "uid": user_id, "exp": expires},
                )
        else:
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                    (token, user_id, expires, now.isoformat()),
                )
        return token

    def get_user_by_token(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        row_data: Optional[Dict[str, Any]] = None
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                r = conn.execute(
                    text("""
                        SELECT u.id, u.username, u.email, u.full_name, u.role, u.created_at, s.expires_at
                        FROM sessions s JOIN users u ON u.id = s.user_id
                        WHERE s.token = :tok
                    """),
                    {"tok": token},
                ).fetchone()
                if r:
                    row_data = {
                        "id": r[0], "username": r[1], "email": r[2],
                        "full_name": r[3] or r[1], "role": r[4],
                        "created_at": str(r[5]), "expires_at": r[6],
                    }
        else:
            with self._conn() as conn:
                r = conn.execute(
                    """
                    SELECT u.id, u.username, u.email, u.full_name, u.role, u.created_at, s.expires_at
                    FROM sessions s JOIN users u ON u.id = s.user_id
                    WHERE s.token = ?
                    """,
                    (token,),
                ).fetchone()
                if r:
                    row_data = dict(r)
                    row_data["full_name"] = row_data["full_name"] or row_data["username"]

        if not row_data:
            return None
        try:
            exp = datetime.fromisoformat(row_data["expires_at"])
            if exp < datetime.now(timezone.utc):
                self.delete_session(token)
                return None
        except Exception:
            pass
        row_data.pop("expires_at", None)
        return row_data

    def delete_session(self, token: str) -> None:
        if not token:
            return
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(text("DELETE FROM sessions WHERE token = :tok"), {"tok": token})
        else:
            with self._conn() as conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    # --- USER WORKSPACE CLOUD SYNC ---
    def save_user_workspace(self, user_id: str, active_tab: str, topology: Topology) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        topo_json = topology.model_dump_json()
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO user_workspace_state (user_id, active_tab, active_topology_id, active_topology_json, updated_at)
                        VALUES (:uid, :tab, :tid, CAST(:tjson AS JSONB), CURRENT_TIMESTAMP)
                        ON CONFLICT (user_id) DO UPDATE SET
                            active_tab = :tab,
                            active_topology_id = :tid,
                            active_topology_json = CAST(:tjson AS JSONB),
                            updated_at = CURRENT_TIMESTAMP
                    """),
                    {"uid": user_id, "tab": active_tab, "tid": topology.id, "tjson": topo_json},
                )
        else:
            with self._conn() as conn:
                conn.execute(
                    """
                    INSERT INTO user_workspace_state (user_id, active_tab, active_topology_id, active_topology_json, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(user_id) DO UPDATE SET
                        active_tab = excluded.active_tab,
                        active_topology_id = excluded.active_topology_id,
                        active_topology_json = excluded.active_topology_json,
                        updated_at = excluded.updated_at
                    """,
                    (user_id, active_tab, topology.id, topo_json, now),
                )
        return {"ok": True, "updated_at": now, "active_tab": active_tab, "active_topology_id": topology.id}

    def load_user_workspace(self, user_id: str) -> Optional[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                r = conn.execute(
                    text("""
                        SELECT active_tab, active_topology_id, active_topology_json, updated_at
                        FROM user_workspace_state WHERE user_id = :uid
                    """),
                    {"uid": user_id},
                ).fetchone()
                if not r:
                    return None
                topo_obj = r[2] if isinstance(r[2], dict) else json.loads(r[2])
                return {
                    "active_tab": r[0] or "dashboard",
                    "active_topology_id": r[1],
                    "topology": Topology.model_validate(topo_obj),
                    "updated_at": str(r[3]),
                }

        with self._conn() as conn:
            r = conn.execute(
                "SELECT active_tab, active_topology_id, active_topology_json, updated_at FROM user_workspace_state WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if not r or not r["active_topology_json"]:
                return None
            return {
                "active_tab": r["active_tab"] or "dashboard",
                "active_topology_id": r["active_topology_id"],
                "topology": Topology.model_validate_json(r["active_topology_json"]),
                "updated_at": r["updated_at"],
            }

    # --- TOPOLOGIES ---
    def save_topology(self, topology: Topology, owner_id: Optional[str] = None) -> Topology:
        topology.updated_at = datetime.now(timezone.utc).isoformat()
        payload = topology.model_dump_json()
        eff_owner = "public" if topology.is_preset else (owner_id or "public")
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO topologies (id, owner_id, name, description, is_preset, payload, updated_at)
                        VALUES (:id, :oid, :name, :desc, :preset, CAST(:payload AS JSONB), CURRENT_TIMESTAMP)
                        ON CONFLICT (id) DO UPDATE SET name=:name, description=:desc, owner_id=:oid, payload=CAST(:payload AS JSONB), updated_at=CURRENT_TIMESTAMP
                    """),
                    {"id": topology.id, "oid": eff_owner, "name": topology.name, "desc": topology.description, "preset": topology.is_preset, "payload": payload},
                )
            return topology

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO topologies (id, owner_id, name, description, is_preset, payload, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, owner_id=excluded.owner_id, payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (topology.id, eff_owner, topology.name, topology.description, 1 if topology.is_preset else 0, payload, topology.updated_at),
            )
        return topology

    def load_topology(self, topology_id: str) -> Optional[Topology]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                row = conn.execute(text("SELECT payload FROM topologies WHERE id = :id"), {"id": topology_id}).fetchone()
                if not row:
                    return None
                data = row[0] if isinstance(row[0], dict) else json.loads(row[0])
                return Topology.model_validate(data)

        with self._conn() as conn:
            row = conn.execute("SELECT payload FROM topologies WHERE id = ?", (topology_id,)).fetchone()
            if not row:
                return None
            return Topology.model_validate_json(row["payload"])

    def list_topologies(self, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                if owner_id:
                    rows = conn.execute(
                        text("SELECT id, name, description, is_preset, updated_at FROM topologies WHERE is_preset = TRUE OR owner_id = :oid OR owner_id = 'public' ORDER BY updated_at DESC"),
                        {"oid": owner_id},
                    ).fetchall()
                else:
                    rows = conn.execute(
                        text("SELECT id, name, description, is_preset, updated_at FROM topologies WHERE is_preset = TRUE OR owner_id = 'public' OR owner_id IS NULL ORDER BY updated_at DESC")
                    ).fetchall()
                return [{"id": r[0], "name": r[1], "description": r[2], "is_preset": bool(r[3]), "updated_at": str(r[4])} for r in rows]

        with self._conn() as conn:
            if owner_id:
                rows = conn.execute(
                    "SELECT id, name, description, is_preset, updated_at FROM topologies WHERE is_preset = 1 OR owner_id = ? OR owner_id = 'public' ORDER BY updated_at DESC",
                    (owner_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, name, description, is_preset, updated_at FROM topologies WHERE is_preset = 1 OR owner_id = 'public' OR owner_id IS NULL ORDER BY updated_at DESC"
                ).fetchall()
            return [{"id": r["id"], "name": r["name"], "description": r["description"], "is_preset": bool(r["is_preset"]), "updated_at": r["updated_at"]} for r in rows]

    def delete_topology(self, topology_id: str, owner_id: Optional[str] = None) -> bool:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                if owner_id:
                    res = conn.execute(text("DELETE FROM topologies WHERE id = :id AND (owner_id = :oid OR owner_id = 'public')"), {"id": topology_id, "oid": owner_id})
                else:
                    res = conn.execute(text("DELETE FROM topologies WHERE id = :id"), {"id": topology_id})
                return res.rowcount > 0
        with self._conn() as conn:
            if owner_id:
                cur = conn.execute("DELETE FROM topologies WHERE id = ? AND (owner_id = ? OR owner_id = 'public')", (topology_id, owner_id))
            else:
                cur = conn.execute("DELETE FROM topologies WHERE id = ?", (topology_id,))
            return cur.rowcount > 0

    # --- SIMULATION RUNS ---
    def save_simulation_run(
        self,
        sim_id: str,
        topology_id: str,
        scenario_name: str,
        risk_report: Dict[str, Any],
        full_state: Dict[str, Any],
        owner_id: Optional[str] = None,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        eff_owner = owner_id or "public"
        payload = json.dumps({"risk_report": risk_report, "events_count": len(full_state.get("events", [])), "alerts_count": len(full_state.get("alerts", []))})
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO simulation_runs (id, owner_id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, payload)
                        VALUES (:id, :oid, :tid, :name, :comp, :unav, :cost, CAST(:payload AS JSONB))
                        ON CONFLICT (id) DO UPDATE SET compromised_devices=:comp, unavailable_services=:unav, estimated_cost_eur=:cost, payload=CAST(:payload AS JSONB)
                    """),
                    {"id": sim_id, "oid": eff_owner, "tid": topology_id, "name": scenario_name, "comp": risk_report.get("compromised_devices", 0), "unav": risk_report.get("unavailable_services", 0), "cost": risk_report.get("estimated_cost_eur", 0.0), "payload": payload},
                )
            return

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO simulation_runs (id, owner_id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET compromised_devices=excluded.compromised_devices, unavailable_services=excluded.unavailable_services, estimated_cost_eur=excluded.estimated_cost_eur, payload=excluded.payload
                """,
                (sim_id, eff_owner, topology_id, scenario_name, risk_report.get("compromised_devices", 0), risk_report.get("unavailable_services", 0), risk_report.get("estimated_cost_eur", 0.0), payload, now),
            )

    def list_simulation_runs(self, limit: int = 20, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                if owner_id:
                    rows = conn.execute(
                        text("SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs WHERE owner_id = :oid ORDER BY created_at DESC LIMIT :lim"),
                        {"oid": owner_id, "lim": limit},
                    ).fetchall()
                else:
                    rows = conn.execute(
                        text("SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs WHERE owner_id = 'public' OR owner_id IS NULL ORDER BY created_at DESC LIMIT :lim"),
                        {"lim": limit},
                    ).fetchall()
                return [{"id": r[0], "topology_id": r[1], "scenario_name": r[2], "compromised_devices": r[3], "unavailable_services": r[4], "estimated_cost_eur": r[5], "created_at": str(r[6])} for r in rows]

        with self._conn() as conn:
            if owner_id:
                rows = conn.execute(
                    "SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
                    (owner_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs WHERE owner_id = 'public' OR owner_id IS NULL ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # --- QUIZ PROGRESS ---
    def save_quiz_result(self, user_id: str, graded: Dict[str, Any]) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        details_json = json.dumps(graded.get("results", []))
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO quiz_progress (user_id, level, score_pct, correct_count, total_questions, passed, details)
                        VALUES (:uid, :lvl, :pct, :corr, :tot, :passed, CAST(:det AS JSONB))
                    """),
                    {"uid": user_id, "lvl": graded["level"], "pct": graded["score_pct"], "corr": graded["correct_count"], "tot": graded["total_questions"], "passed": graded["passed"], "det": details_json},
                )
        else:
            with self._conn() as conn:
                conn.execute(
                    """
                    INSERT INTO quiz_progress (user_id, level, score_pct, correct_count, total_questions, passed, details, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, graded["level"], graded["score_pct"], graded["correct_count"], graded["total_questions"], 1 if graded["passed"] else 0, details_json, now),
                )
        return {"saved": True, "timestamp": now, **graded}

    def get_quiz_progress(self, user_id: str = "analyst-default") -> List[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                rows = conn.execute(text("SELECT id, user_id, level, score_pct, correct_count, total_questions, passed, created_at FROM quiz_progress WHERE user_id = :uid ORDER BY created_at DESC"), {"uid": user_id}).fetchall()
                return [{"id": r[0], "user_id": r[1], "level": r[2], "score_pct": r[3], "correct_count": r[4], "total_questions": r[5], "passed": bool(r[6]), "created_at": str(r[7])} for r in rows]

        with self._conn() as conn:
            rows = conn.execute("SELECT id, user_id, level, score_pct, correct_count, total_questions, passed, created_at FROM quiz_progress WHERE user_id = ? ORDER BY created_at DESC", (user_id,)).fetchall()
            return [{**dict(r), "passed": bool(r["passed"])} for r in rows]

    # --- CUSTOM ATTACK CHAINS ---
    def save_custom_chain(self, chain: AttackChain, owner_id: Optional[str] = None) -> AttackChain:
        now = datetime.now(timezone.utc).isoformat()
        eff_owner = owner_id or "public"
        payload = chain.model_dump_json()
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO custom_chains (id, owner_id, name, payload, updated_at)
                        VALUES (:id, :oid, :name, CAST(:payload AS JSONB), CURRENT_TIMESTAMP)
                        ON CONFLICT (id) DO UPDATE SET name=:name, owner_id=:oid, payload=CAST(:payload AS JSONB), updated_at=CURRENT_TIMESTAMP
                    """),
                    {"id": chain.id, "oid": eff_owner, "name": chain.name, "payload": payload},
                )
            return chain

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO custom_chains (id, owner_id, name, payload, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, owner_id=excluded.owner_id, payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (chain.id, eff_owner, chain.name, payload, now),
            )
        return chain

    def list_custom_chains(self, owner_id: Optional[str] = None) -> List[AttackChain]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                if owner_id:
                    rows = conn.execute(
                        text("SELECT payload FROM custom_chains WHERE owner_id = :oid OR owner_id = 'public' ORDER BY updated_at DESC"),
                        {"oid": owner_id},
                    ).fetchall()
                else:
                    rows = conn.execute(
                        text("SELECT payload FROM custom_chains WHERE owner_id = 'public' OR owner_id IS NULL ORDER BY updated_at DESC")
                    ).fetchall()
                return [AttackChain.model_validate(r[0] if isinstance(r[0], dict) else json.loads(r[0])) for r in rows]

        with self._conn() as conn:
            if owner_id:
                rows = conn.execute(
                    "SELECT payload FROM custom_chains WHERE owner_id = ? OR owner_id = 'public' ORDER BY updated_at DESC",
                    (owner_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload FROM custom_chains WHERE owner_id = 'public' OR owner_id IS NULL ORDER BY updated_at DESC"
                ).fetchall()
            return [AttackChain.model_validate_json(r["payload"]) for r in rows]

    def delete_custom_chain(self, chain_id: str, owner_id: Optional[str] = None) -> bool:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                if owner_id:
                    res = conn.execute(text("DELETE FROM custom_chains WHERE id = :id AND (owner_id = :oid OR owner_id = 'public')"), {"id": chain_id, "oid": owner_id})
                else:
                    res = conn.execute(text("DELETE FROM custom_chains WHERE id = :id"), {"id": chain_id})
                return res.rowcount > 0
        with self._conn() as conn:
            if owner_id:
                cur = conn.execute("DELETE FROM custom_chains WHERE id = ? AND (owner_id = ? OR owner_id = 'public')", (chain_id, owner_id))
            else:
                cur = conn.execute("DELETE FROM custom_chains WHERE id = ?", (chain_id,))
            return cur.rowcount > 0
