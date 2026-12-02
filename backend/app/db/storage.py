"""
Persistence Layer (PostgreSQL via SQLAlchemy 2.0 when configured, with built-in SQLite fallback).
Persists Topologies, Simulation Runs, SOC Incidents, and Cybersecurity Academy Quiz Progress.
"""
from __future__ import annotations
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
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


class CyberRangeRepository:
    def __init__(self, db_path: Optional[str] = None):
        self.database_url = os.getenv("DATABASE_URL", "")
        self.db_path = db_path or _default_sqlite_path()
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._use_postgres = self.database_url.startswith("postgresql")
        self._pg_engine = None
        if self._use_postgres:
            try:
                from sqlalchemy import create_engine, text
                self._pg_engine = create_engine(self.database_url, pool_pre_ping=True)
                self._init_postgres(text)
            except Exception:
                self._use_postgres = False
        if not self._use_postgres:
            self._init_sqlite()

    def _init_postgres(self, text_fn) -> None:
        with self._pg_engine.begin() as conn:
            conn.execute(text_fn("""
                CREATE TABLE IF NOT EXISTS topologies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    is_preset BOOLEAN DEFAULT FALSE,
                    payload JSONB NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    id TEXT PRIMARY KEY,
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
                    name TEXT NOT NULL,
                    payload JSONB NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """))

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_sqlite(self) -> None:
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS topologies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    is_preset INTEGER DEFAULT 0,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS simulation_runs (
                    id TEXT PRIMARY KEY,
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
                    name TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)

    # --- TOPOLOGIES ---
    def save_topology(self, topology: Topology) -> Topology:
        topology.updated_at = datetime.now(timezone.utc).isoformat()
        payload = topology.model_dump_json()
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO topologies (id, name, description, is_preset, payload, updated_at)
                        VALUES (:id, :name, :desc, :preset, CAST(:payload AS JSONB), CURRENT_TIMESTAMP)
                        ON CONFLICT (id) DO UPDATE SET name=:name, description=:desc, payload=CAST(:payload AS JSONB), updated_at=CURRENT_TIMESTAMP
                    """),
                    {"id": topology.id, "name": topology.name, "desc": topology.description, "preset": topology.is_preset, "payload": payload},
                )
            return topology

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO topologies (id, name, description, is_preset, payload, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (topology.id, topology.name, topology.description, 1 if topology.is_preset else 0, payload, topology.updated_at),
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

    def list_topologies(self) -> List[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                rows = conn.execute(text("SELECT id, name, description, is_preset, updated_at FROM topologies ORDER BY updated_at DESC")).fetchall()
                return [{"id": r[0], "name": r[1], "description": r[2], "is_preset": bool(r[3]), "updated_at": str(r[4])} for r in rows]

        with self._conn() as conn:
            rows = conn.execute("SELECT id, name, description, is_preset, updated_at FROM topologies ORDER BY updated_at DESC").fetchall()
            return [{"id": r["id"], "name": r["name"], "description": r["description"], "is_preset": bool(r["is_preset"]), "updated_at": r["updated_at"]} for r in rows]

    def delete_topology(self, topology_id: str) -> bool:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                res = conn.execute(text("DELETE FROM topologies WHERE id = :id"), {"id": topology_id})
                return res.rowcount > 0
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM topologies WHERE id = ?", (topology_id,))
            return cur.rowcount > 0

    # --- SIMULATION RUNS ---
    def save_simulation_run(self, sim_id: str, topology_id: str, scenario_name: str, risk_report: Dict[str, Any], full_state: Dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        payload = json.dumps({"risk_report": risk_report, "events_count": len(full_state.get("events", [])), "alerts_count": len(full_state.get("alerts", []))})
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO simulation_runs (id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, payload)
                        VALUES (:id, :tid, :name, :comp, :unav, :cost, CAST(:payload AS JSONB))
                        ON CONFLICT (id) DO UPDATE SET compromised_devices=:comp, unavailable_services=:unav, estimated_cost_eur=:cost, payload=CAST(:payload AS JSONB)
                    """),
                    {"id": sim_id, "tid": topology_id, "name": scenario_name, "comp": risk_report.get("compromised_devices", 0), "unav": risk_report.get("unavailable_services", 0), "cost": risk_report.get("estimated_cost_eur", 0.0), "payload": payload},
                )
            return

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO simulation_runs (id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET compromised_devices=excluded.compromised_devices, unavailable_services=excluded.unavailable_services, estimated_cost_eur=excluded.estimated_cost_eur, payload=excluded.payload
                """,
                (sim_id, topology_id, scenario_name, risk_report.get("compromised_devices", 0), risk_report.get("unavailable_services", 0), risk_report.get("estimated_cost_eur", 0.0), payload, now),
            )

    def list_simulation_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                rows = conn.execute(text("SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs ORDER BY created_at DESC LIMIT :lim"), {"lim": limit}).fetchall()
                return [{"id": r[0], "topology_id": r[1], "scenario_name": r[2], "compromised_devices": r[3], "unavailable_services": r[4], "estimated_cost_eur": r[5], "created_at": str(r[6])} for r in rows]

        with self._conn() as conn:
            rows = conn.execute("SELECT id, topology_id, scenario_name, compromised_devices, unavailable_services, estimated_cost_eur, created_at FROM simulation_runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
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
    def save_custom_chain(self, chain: AttackChain) -> AttackChain:
        now = datetime.now(timezone.utc).isoformat()
        payload = chain.model_dump_json()
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                conn.execute(
                    text("""
                        INSERT INTO custom_chains (id, name, payload, updated_at)
                        VALUES (:id, :name, CAST(:payload AS JSONB), CURRENT_TIMESTAMP)
                        ON CONFLICT (id) DO UPDATE SET name=:name, payload=CAST(:payload AS JSONB), updated_at=CURRENT_TIMESTAMP
                    """),
                    {"id": chain.id, "name": chain.name, "payload": payload},
                )
            return chain

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO custom_chains (id, name, payload, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (chain.id, chain.name, payload, now),
            )
        return chain

    def list_custom_chains(self) -> List[AttackChain]:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.connect() as conn:
                rows = conn.execute(text("SELECT payload FROM custom_chains ORDER BY updated_at DESC")).fetchall()
                return [AttackChain.model_validate(r[0] if isinstance(r[0], dict) else json.loads(r[0])) for r in rows]

        with self._conn() as conn:
            rows = conn.execute("SELECT payload FROM custom_chains ORDER BY updated_at DESC").fetchall()
            return [AttackChain.model_validate_json(r["payload"]) for r in rows]

    def delete_custom_chain(self, chain_id: str) -> bool:
        if self._use_postgres and self._pg_engine:
            from sqlalchemy import text
            with self._pg_engine.begin() as conn:
                res = conn.execute(text("DELETE FROM custom_chains WHERE id = :id"), {"id": chain_id})
                return res.rowcount > 0
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM custom_chains WHERE id = ?", (chain_id,))
            return cur.rowcount > 0
