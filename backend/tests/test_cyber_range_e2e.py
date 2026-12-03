"""
Enterprise Cyber Range - Comprehensive End-to-End Test Suite (TEST 1 - TEST 32)
"""
from __future__ import annotations
import os
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

# Ensure backend root is importable
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Use isolated temp SQLite database for tests
TEST_DB_FD, TEST_DB_PATH = tempfile.mkstemp(suffix=".db")
os.close(TEST_DB_FD)
os.environ["SQLITE_PATH"] = TEST_DB_PATH
os.environ["DATABASE_URL"] = ""

from app.api import main as api_main
from app.engines.attack_catalog import ATTACK_CATALOG, PREBUILT_ATTACK_CHAINS
from app.engines.defense_engine import default_defenses
from app.engines.network_engine import NetworkEngine
from app.engines.simulation_engine import SimulationEngine
from app.models.device_catalog import DEVICE_CATALOG
from app.models.schemas import (
    Device,
    DeviceCategory,
    DeviceProtections,
    DeviceStatus,
    FirewallRule,
    NetworkLink,
    RouteEntry,
    ServiceEntry,
    Topology,
    VlanConfig,
)
from app.topologies.sorint_msp import build_sorint_msp_topology


@pytest.fixture(autouse=True)
def reset_runtime_per_test():
    api_main.runtime = api_main.AppRuntime()
    yield


def _make_custom_lab_topology() -> Topology:
    return Topology(
        id="custom-lab-01",
        name="Custom Lab Net",
        tenants=["sorint-core"],
        vlans=[
            VlanConfig(vlan_id=20, name="Users", subnet="10.20.0.0/24", gateway="10.20.0.1", zone="LAN"),
            VlanConfig(vlan_id=30, name="Servers", subnet="10.30.0.0/24", gateway="10.30.0.1", zone="DC"),
        ],
        devices=[
            Device(
                id="pc-1", name="Lab PC", device_type="desktop_pc", category=DeviceCategory.ENDPOINT,
                ip="10.20.0.10", subnet="10.20.0.0/24", gateway="10.20.0.1", vlan_id=20,
                services=[ServiceEntry(name="SMB", port=445)],
            ),
            Device(
                id="sw-1", name="Lab Switch L2", device_type="switch_l2", category=DeviceCategory.NETWORK,
                ip="10.20.0.2", subnet="10.20.0.0/24", gateway="10.20.0.1", vlan_id=20,
                allowed_vlans=[20],
            ),
            Device(
                id="rtr-1", name="Lab Router", device_type="router", category=DeviceCategory.NETWORK,
                ip="10.20.0.1", subnet="10.20.0.0/24", vlan_id=10,
                routes=[
                    RouteEntry(destination="10.20.0.0/24", next_hop="sw-1"),
                    RouteEntry(destination="10.30.0.0/24", next_hop="srv-1"),
                ],
            ),
            Device(
                id="srv-1", name="Lab Web Server", device_type="web_server", category=DeviceCategory.SERVER,
                ip="10.30.0.10", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
                services=[ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="SMB", port=445)],
            ),
        ],
        links=[
            NetworkLink(id="L1", source="pc-1", target="sw-1", vlan_ids=[20]),
            NetworkLink(id="L2", source="sw-1", target="rtr-1", vlan_ids=[20]),
            NetworkLink(id="L3", source="rtr-1", target="srv-1", vlan_ids=[30]),
        ],
        defenses=default_defenses(protected_preset=False),
    )


def test_01_create_network_with_pc_switch_router_server():
    """TEST 1: Creazione di una rete con PC, switch, router e server."""
    topo = _make_custom_lab_topology()
    with TestClient(api_main.app) as client:
        res = client.post("/api/topologies?activate=true", json=topo.model_dump())
        assert res.status_code == 200
        active = client.get("/api/topologies/active").json()["topology"]
        types = {d["device_type"] for d in active["devices"]}
        assert {"desktop_pc", "switch_l2", "router", "web_server"} <= types
        assert len(active["links"]) == 3


def test_02_configure_subnets_and_vlans():
    """TEST 2: Configurazione di subnet e VLAN (isolamento senza L3 vs instradamento L3 e VLAN isolate)."""
    topo = _make_custom_lab_topology()
    # Add second PC in VLAN 99 on same L2 switch without L3 path between them
    pc2 = Device(
        id="pc-2", name="Lab PC VLAN99", device_type="desktop_pc", category=DeviceCategory.ENDPOINT,
        ip="10.99.0.10", subnet="10.99.0.0/24", gateway="10.99.0.1", vlan_id=99,
    )
    topo.devices.append(pc2)
    topo.links.append(NetworkLink(id="L4", source="pc-2", target="sw-1", vlan_ids=[99]))
    ne = NetworkEngine(topo)

    # pc-1 (VLAN 20) -> pc-2 (VLAN 99) only passes through sw-1 (L2) -> MUST FAIL
    res_l2 = ne.check_reachability("pc-1", "pc-2", port=445)
    assert res_l2.reachable is False
    assert "Layer 3" in res_l2.reason or "VLAN" in res_l2.reason

    # pc-1 (VLAN 20) -> srv-1 (VLAN 30) passes through rtr-1 (L3) -> MUST SUCCEED
    res_l3 = ne.check_reachability("pc-1", "srv-1", port=443)
    assert res_l3.reachable is True
    assert 20 in res_l3.crossed_vlans and 30 in res_l3.crossed_vlans

    # Mark VLAN 20 as isolated -> pc-1 -> srv-1 MUST FAIL
    topo.vlans[0].isolated = True
    ne.refresh()
    res_iso = ne.check_reachability("pc-1", "srv-1", port=443)
    assert res_iso.reachable is False
    assert "isolata" in res_iso.reason


def test_03_verify_device_communication_and_firewall():
    """TEST 3: Verifica della comunicazione tra dispositivi (porte, rotte, gateway, firewall)."""
    topo = build_sorint_msp_topology(protected_preset=False)
    ne = NetworkEngine(topo)

    # Internet -> web-dmz via ngfw-01 & waf-01 on 443 MUST succeed
    ok = ne.check_reachability("internet", "web-dmz", port=443, protocol="TCP")
    assert ok.reachable is True

    # Internet -> srv-db directly on 5432 MUST be blocked by FW-99
    blocked = ne.check_reachability("internet", "srv-db", port=5432, protocol="TCP")
    assert blocked.reachable is False
    assert blocked.blocked_by == "ngfw-01"

    # Remove default gateway from pc-corp-01 -> cross-VLAN traffic to srv-file MUST fail
    pc = next(d for d in topo.devices if d.id == "pc-corp-01")
    pc.gateway = None
    res_nogw = ne.check_reachability("pc-corp-01", "srv-file", port=445)
    assert res_nogw.reachable is False
    assert "Gateway" in res_nogw.reason


def test_04_ddos_simulation_causes_service_unavailability():
    """TEST 4: Avvio di una simulazione DDoS e osservazione dell'indisponibilità del servizio."""
    with TestClient(api_main.app) as client:
        res = client.post("/api/simulation/start-attack", json={
            "attack_id": "ddos_volumetric",
            "source_device_id": "internet",
            "target_device_id": "web-dmz",
            "mode": "run",
            "reset_first": True,
        })
        assert res.status_code == 200
        state = res.json()
        assert state["status"] == "completed"
        web_dmz = next(d for d in state["topology"]["devices"] if d["id"] == "web-dmz")
        assert web_dmz["status"] == "down"
        assert web_dmz["availability"] == 0.0

        risk = state["risk_report"]
        assert risk["unavailable_services"] >= 1
        assert risk["estimated_cost_eur"] > 0
        portal_row = next(s for s in risk["service_rows"] if s["service_id"] == "svc-portal")
        assert portal_row["status"] == "unavailable"


def test_05_ransomware_propagation_across_reachable_resources():
    """TEST 5: Avvio di un ransomware simulato e verifica della propagazione attraverso le risorse raggiungibili."""
    with TestClient(api_main.app) as client:
        res = client.post("/api/simulation/start-attack", json={
            "attack_id": "ransomware",
            "source_device_id": "ws-admin",
            "target_device_id": "srv-file",
            "mode": "run",
            "reset_first": True,
        })
        assert res.status_code == 200
        state = res.json()
        encrypted = [d for d in state["topology"]["devices"] if d["status"] == "encrypted"]
        # Initial target srv-file + reachable SMB/RDP/WinRM neighbors get encrypted
        assert len(encrypted) >= 3
        # Immutable Backup Vault MUST remain healthy
        vault = next(d for d in state["topology"]["devices"] if d["id"] == "vault-imm")
        assert vault["status"] == "healthy"
        prop_events = [e for e in state["events"] if e["event_type"] == "propagation"]
        assert len(prop_events) >= 2


def test_06_network_segmentation_reduces_propagation():
    """TEST 6: Attivazione della segmentazione e verifica della riduzione della propagazione."""
    with TestClient(api_main.app) as client:
        # Run baseline ransomware from Corporate PC (VLAN 20) targeting srv-file (VLAN 30)
        res_unseg = client.post("/api/simulation/start-attack", json={
            "attack_id": "ransomware",
            "source_device_id": "pc-corp-01",
            "target_device_id": "srv-file",
            "mode": "run",
            "reset_first": True,
        }).json()
        unseg_comp = res_unseg["risk_report"]["compromised_devices"]
        assert unseg_comp >= 3

        # Enable Network Segmentation defense -> inter-VLAN SMB 445 from VLAN 20 is blocked
        client.put("/api/defenses/network_segmentation", json={"enabled": True, "level": 3})
        res_seg = client.post("/api/simulation/start-attack", json={
            "attack_id": "ransomware",
            "source_device_id": "pc-corp-01",
            "target_device_id": "srv-file",
            "mode": "run",
            "reset_first": True,
        }).json()
        seg_comp = res_seg["risk_report"]["compromised_devices"]
        assert seg_comp == 0
        assert seg_comp < unseg_comp


def test_07_soc_detects_attack_and_opens_incident():
    """TEST 7: Rilevamento di un attacco attraverso il SOC."""
    with TestClient(api_main.app) as client:
        client.post("/api/simulation/start-attack", json={
            "attack_id": "kerberoasting",
            "source_device_id": "pc-corp-01",
            "target_device_id": "dc-01",
            "mode": "run",
            "reset_first": True,
        })
        soc = client.get("/api/soc/overview").json()
        assert len(soc["alerts"]) >= 1
        assert len(soc["system_logs"]) >= 1
        alert_id = soc["alerts"][0]["id"]

        inc_res = client.post("/api/soc/incidents", json={
            "title": "Kerberoasting su Domain Controller dc-01",
            "alert_ids": [alert_id],
            "severity": "critical",
        })
        assert inc_res.status_code == 200
        inc = inc_res.json()["incident"]
        assert inc["status"] == "investigating"
        assert "dc-01" in inc["affected_devices"]


def test_08_soc_isolates_compromised_device_and_blocks_chain():
    """TEST 8: Isolamento di un dispositivo compromesso (ferma il proseguimento della catena e ripristino)."""
    with TestClient(api_main.app) as client:
        # Step 1 of MSP compromise chain compromises ws-admin
        step1 = client.post("/api/simulation/start-chain", json={
            "chain_id": "chain_msp_compromise",
            "mode": "step",
            "reset_first": True,
        }).json()
        ws = next(d for d in step1["topology"]["devices"] if d["id"] == "ws-admin")
        assert ws["status"] == "compromised"

        # SOC Analyst immediately isolates ws-admin
        iso = client.post("/api/soc/actions/isolate", json={"device_id": "ws-admin"}).json()
        assert iso["ok"] is True
        assert iso["status"] == "isolated"

        # Continue running remaining steps of the chain -> all subsequent steps pivoting from ws-admin fail
        while True:
            st = client.post("/api/simulation/step").json()
            if st["status"] == "completed":
                break
        srv_rmm = next(d for d in st["topology"]["devices"] if d["id"] == "srv-rmm")
        srv_file = next(d for d in st["topology"]["devices"] if d["id"] == "srv-file")
        assert srv_rmm["status"] == "healthy"
        assert srv_file["status"] == "healthy"

        # Restore ws-admin from backup
        rst = client.post("/api/soc/actions/restore", json={"device_id": "ws-admin"}).json()
        assert rst["ok"] is True


def test_09_compare_protected_vs_unprotected_network():
    """TEST 9: Confronto tra una rete protetta e una non protetta (Config A vs Config B)."""
    with TestClient(api_main.app) as client:
        res = client.post("/api/simulation/compare", json={
            "attack_id": "ransomware",
            "source_device_id": "ws-admin",
            "target_device_id": "srv-file",
        })
        assert res.status_code == 200
        cmp_data = res.json()
        assert cmp_data["config_a_report"]["compromised_devices"] >= 3
        assert cmp_data["config_b_report"]["compromised_devices"] == 0
        assert cmp_data["devices_saved"] >= 3
        assert cmp_data["cost_saved_eur"] > 0
        assert cmp_data["mttd_improvement_hours"] > 0


def test_10_save_and_load_topology_persistence():
    """TEST 10: Salvataggio, duplicazione e caricamento di una topologia."""
    topo = _make_custom_lab_topology()
    topo.id = "persisted-topo-test"
    topo.name = "Topologia Persistita Test"
    with TestClient(api_main.app) as client:
        save_res = client.post("/api/topologies?activate=false", json=topo.model_dump())
        assert save_res.status_code == 200

        dup_res = client.post("/api/topologies/persisted-topo-test/duplicate", json={"name": "Topologia Duplicata"})
        assert dup_res.status_code == 200
        dup_id = dup_res.json()["topology"]["id"]

        load_res = client.post(f"/api/topologies/load/{dup_id}")
        assert load_res.status_code == 200
        assert load_res.json()["topology"]["name"] == "Topologia Duplicata"

        listing = client.get("/api/topologies").json()["topologies"]
        ids = {t["id"] for t in listing}
        assert "persisted-topo-test" in ids and dup_id in ids


def test_11_academy_quiz_completion_and_score_persistence():
    """TEST 11: Completamento di un quiz e registrazione del punteggio."""
    with TestClient(api_main.app) as client:
        mods = client.get("/api/academy/modules").json()
        assert mods["count"] == 14

        drill = client.get("/api/academy/drill").json()
        assert drill["id"] == "drill-supply-chain-collaborator"

        qs = client.get("/api/academy/quiz?level=Base").json()["questions"]
        assert len(qs) == 6
        # Ensure answers are stripped on GET
        assert all("correct_index" not in q for q in qs)

        # Known correct answers for Base questions q-b1..q-b6: [1, 1, 1, 0, 0, 1]
        answers = {"q-b1": 1, "q-b2": 1, "q-b3": 1, "q-b4": 0, "q-b5": 0, "q-b6": 1}
        sub = client.post("/api/academy/quiz/submit", json={
            "user_id": "tester-sorint",
            "level": "Base",
            "answers": answers,
        }).json()
        assert sub["saved"] is True
        assert sub["score_pct"] == 100.0
        assert sub["passed"] is True

        hist = client.get("/api/academy/quiz/progress?user_id=tester-sorint").json()["history"]
        assert len(hist) >= 1
        assert hist[0]["score_pct"] == 100.0


def test_12_cross_tenant_attack_simulation():
    """TEST 12: Simulazione di un attacco tra ambienti appartenenti a tenant differenti."""
    with TestClient(api_main.app) as client:
        # 1. Baseline MSP topology: Tenant Alpha web RCE -> ta-app -> srv-rmm -> Tenant Beta DB
        client.post("/api/topologies/preset/default")
        res_open = client.post("/api/simulation/start-chain", json={
            "chain_id": "chain_client_to_shared",
            "mode": "run",
            "reset_first": True,
        }).json()
        tb_db_open = next(d for d in res_open["topology"]["devices"] if d["id"] == "tb-db")
        assert tb_db_open["status"] == "compromised"

        # 2. Protected MSP topology: strict tenant isolation + NGFW deny + Zero Trust + WAF + PAM
        client.post("/api/topologies/preset/protected")
        res_prot = client.post("/api/simulation/start-chain", json={
            "chain_id": "chain_client_to_shared",
            "mode": "run",
            "reset_first": True,
        }).json()
        tb_db_prot = next(d for d in res_prot["topology"]["devices"] if d["id"] == "tb-db")
        srv_rmm_prot = next(d for d in res_prot["topology"]["devices"] if d["id"] == "srv-rmm")
        assert tb_db_prot["status"] == "healthy"
        assert srv_rmm_prot["status"] == "healthy"


def test_13_catalog_completeness_and_all_chains_and_websocket():
    """Bonus verification: 55 devices, 89 attacks, 8 chains baseline vs hardened, Dashboard KPIs & WebSocket."""
    assert len(DEVICE_CATALOG) >= 50
    assert len(ATTACK_CATALOG) == 89
    assert len(PREBUILT_ATTACK_CHAINS) == 8

    # Verify all 8 prebuilt chains work coherently in baseline vs protected
    for chain in PREBUILT_ATTACK_CHAINS:
        eng_base = SimulationEngine(build_sorint_msp_topology(protected_preset=False))
        eng_base.prepare_attack_chain(chain)
        st_base = eng_base.run_all()
        assert st_base["risk_report"]["compromised_devices"] + st_base["risk_report"]["degraded_or_down_devices"] >= 1, f"Chain {chain.id} had zero impact in baseline!"

        eng_prot = SimulationEngine(build_sorint_msp_topology(protected_preset=True))
        eng_prot.prepare_attack_chain(chain)
        st_prot = eng_prot.run_all()
        assert st_prot["risk_report"]["compromised_devices"] == 0, f"Chain {chain.id} bypassed hardened defenses!"

    with TestClient(api_main.app) as client:
        dash = client.get("/api/dashboard/summary").json()
        assert dash["available_attacks"] == 89
        assert dash["total_defenses"] == 16
        assert dash["network_segments"] == 10

        tk_res = client.post("/api/ws/ticket")
        assert tk_res.status_code == 200
        assert "no-store" in tk_res.headers.get("cache-control", "")
        tk = tk_res.json()["ticket"]
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "simulation_state"
            assert msg["data"]["topology"]["id"] == "sorint-msp-default"


def test_14_soc_tools_custom_chain_and_streaming_controls():
    """Verify SOC block/disable/scan/soar, custom chain persistence, and play/pause/reset controls."""
    with TestClient(api_main.app) as client:
        # Custom chain CRUD
        custom_chain = {
            "id": "custom-test-chain",
            "name": "Custom Test Chain",
            "description": "Test custom chain",
            "difficulty": "Intermedio",
            "steps": [
                {"step_order": 1, "attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "objective": "SQLi DMZ"},
                {"step_order": 2, "attack_id": "rce", "source_device_id": "web-dmz", "target_device_id": "srv-app", "objective": "Pivot to App"},
            ],
        }
        assert client.post("/api/catalog/chains", json=custom_chain).status_code == 200
        chains = client.get("/api/catalog/chains").json()
        assert any(c["id"] == "custom-test-chain" for c in chains["custom"])

        # Step mode + pause/speed/reset
        s1 = client.post("/api/simulation/start-chain", json={"chain_id": "custom-test-chain", "mode": "step"}).json()
        assert s1["tick"] == 1
        assert client.put("/api/simulation/speed", json={"speed": 2.0}).json()["speed"] == 2.0

        # SOC actions: block, disable account, vuln scan, soar containment
        blk = client.post("/api/soc/actions/block", json={"firewall_id": "ngfw-01", "src_cidr": "203.0.113.10", "dst_cidr": "10.50.0.10", "port": "443"}).json()
        assert blk["ok"] is True
        dis = client.post("/api/soc/actions/disable-account", json={"device_id": "vpn-gw", "username": "vpn_ops"}).json()
        assert dis["ok"] is True
        scn = client.post("/api/soc/actions/scan", json={"target_device_id": "web-dmz"}).json()
        assert scn["count"] >= 1
        soar = client.post("/api/soc/actions/soar-contain").json()
        assert soar["ok"] is True

        # Reset & delete custom chain
        rst = client.post("/api/simulation/reset").json()
        assert rst["tick"] == 0
        assert client.delete("/api/catalog/chains/custom-test-chain").status_code == 200


def test_15_auth_registration_login_and_cloud_sync():
    """Verify user registration, login, per-user isolation, and workspace cloud sync."""
    with TestClient(api_main.app) as client:
        reg_a = client.post("/api/auth/register", json={
            "username": "alice_soc",
            "email": "alice@sorintlab.example",
            "password": "password123",
            "full_name": "Alice SOC",
            "role": "SOC Analyst",
        })
        assert reg_a.status_code == 200
        tok_a = reg_a.json()["token"]
        hdr_a = {"Authorization": f"Bearer {tok_a}"}

        # Save user A custom topology & sync workspace
        topo_a = _make_custom_lab_topology()
        topo_a.id = "alice-private-topo"
        topo_a.name = "Alice Private Lab"
        assert client.post("/api/topologies?activate=true", json=topo_a.model_dump(), headers=hdr_a).status_code == 200
        assert client.put("/api/sync/state", json={"active_tab": "network-lab", "topology": topo_a.model_dump()}, headers=hdr_a).status_code == 200

        # Submit quiz as Alice
        assert client.post("/api/academy/quiz/submit", json={
            "level": "Base",
            "answers": {"q-b1": 1, "q-b2": 1},
        }, headers=hdr_a).status_code == 200

        # Register user B -> should not see Alice's private topology or quiz history
        reg_b = client.post("/api/auth/register", json={
            "username": "bob_net",
            "email": "bob@sorintlab.example",
            "password": "password123",
        })
        assert reg_b.status_code == 200
        hdr_b = {"Authorization": f"Bearer {reg_b.json()['token']}"}
        b_topos = {t["id"] for t in client.get("/api/topologies", headers=hdr_b).json()["topologies"]}
        assert "alice-private-topo" not in b_topos
        assert len(client.get("/api/academy/quiz/progress", headers=hdr_b).json()["history"]) == 0

        # Login again as Alice -> restore workspace & verify synced items
        login_a = client.post("/api/auth/login", json={"identifier": "alice@sorintlab.example", "password": "password123"})
        assert login_a.status_code == 200
        hdr_a2 = {"Authorization": f"Bearer {login_a.json()['token']}"}
        sync_info = client.get("/api/sync/state", headers=hdr_a2).json()
        assert sync_info["active_tab"] == "network-lab"
        assert sync_info["counts"]["quiz_attempts"] == 1
        restored = client.post("/api/sync/restore", headers=hdr_a2).json()
        assert restored["restored"] is True
        assert restored["state"]["topology"]["id"] == "alice-private-topo"


def test_16_public_overview_security_headers_cors_and_rate_limit():
    """Verify public /about + /api/public/overview, HTTP security headers, CORS allowlist, and rate limiter."""
    with TestClient(api_main.app) as client:
        # 1. Public unauthenticated overview endpoints (HTML + JSON)
        about_res = client.get("/about")
        assert about_res.status_code == 200
        assert "Enterprise Cyber Range" in about_res.text
        assert "VLAN" in about_res.text

        pub_res = client.get("/api/public/overview")
        assert pub_res.status_code == 200
        pub = pub_res.json()
        assert pub["counts"]["device_templates"] == len(DEVICE_CATALOG)
        assert pub["counts"]["attack_techniques"] == len(ATTACK_CATALOG)
        assert len(pub["reference_vlans"]) >= 8

        # 2. HTTP Security Headers on API, /about, and Swagger /docs
        for path in ("/about", "/api/public/overview"):
            r = client.get(path)
            assert r.headers.get("x-content-type-options") == "nosniff"
            assert r.headers.get("x-frame-options") == "DENY"
            assert r.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
            assert "frame-ancestors 'none'" in r.headers.get("content-security-policy", "")

        docs_res = client.get("/docs")
        assert docs_res.status_code == 200
        assert "cdn.jsdelivr.net" in docs_res.headers.get("content-security-policy", "")

        # 3. CORS Origin restriction
        allowed_res = client.get(
            "/api/public/overview",
            headers={"Origin": "https://enterprise-cyber-range-production.up.railway.app"},
        )
        assert (
            allowed_res.headers.get("access-control-allow-origin")
            == "https://enterprise-cyber-range-production.up.railway.app"
        )
        blocked_res = client.get(
            "/api/public/overview",
            headers={"Origin": "https://evil.example"},
        )
        assert "access-control-allow-origin" not in blocked_res.headers

        # 4. Rate limiter on /api/auth/login (limit = 12 / 60s)
        for _ in range(12):
            r = client.post("/api/auth/login", json={"identifier": "nobody", "password": "wrongpassword"})
            assert r.status_code == 401
        limited = client.post("/api/auth/login", json={"identifier": "nobody", "password": "wrongpassword"})
        assert limited.status_code == 429
        assert int(limited.headers.get("retry-after", "0")) >= 1


def test_17_multi_session_isolation_and_require_auth(monkeypatch):
    """Verify per-session REST/WS isolation and configurable REQUIRE_AUTH gate."""
    from starlette.websockets import WebSocketDisconnect

    with TestClient(api_main.app) as client:
        hdr_a = {"X-Session-Id": "guest_alpha_1111"}
        hdr_b = {"X-Session-Id": "guest_beta_2222"}

        # Guest A loads protected preset & runs an attack
        assert client.post("/api/topologies/preset/protected", headers=hdr_a).status_code == 200
        run_a = client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=hdr_a,
        )
        assert run_a.status_code == 200
        assert run_a.json()["tick"] >= 1
        assert run_a.json()["topology"]["id"] == "sorint-msp-protected"

        # Guest B remains completely isolated on clean default topology
        state_b = client.get("/api/simulation/state", headers=hdr_b).json()
        assert state_b["tick"] == 0
        assert state_b["status"] == "idle"
        assert state_b["topology"]["id"] == "sorint-msp-default"

        # WebSocket session isolation check using single-use tickets
        tk_a = client.post("/api/ws/ticket", headers=hdr_a).json()["ticket"]
        tk_b = client.post("/api/ws/ticket", headers=hdr_b).json()["ticket"]
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk_a}") as ws_a:
            msg_a = ws_a.receive_json()
            assert msg_a["data"]["topology"]["id"] == "sorint-msp-protected"
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk_b}") as ws_b:
            msg_b = ws_b.receive_json()
            assert msg_b["data"]["topology"]["id"] == "sorint-msp-default"
            assert msg_b["data"]["tick"] == 0

        # Register authenticated user Alice -> isolated user workspace
        reg = client.post("/api/auth/register", json={
            "username": "alice_iso",
            "email": "alice_iso@sorintlab.example",
            "password": "password123",
        })
        assert reg.status_code == 200
        tok_alice = reg.json()["token"]
        hdr_alice = {"Authorization": f"Bearer {tok_alice}"}

        # Enable strict REQUIRE_AUTH policy dynamically
        monkeypatch.setenv("REQUIRE_AUTH", "true")

        # Public informational/health routes stay accessible
        assert client.get("/api/public/overview").status_code == 200
        assert client.get("/api/health").status_code == 200
        assert client.get("/about").status_code == 200

        # Operational routes & WS ticket reject unauthenticated guests with 401
        assert client.get("/api/dashboard/summary", headers=hdr_b).status_code == 401
        assert client.get("/api/topologies", headers=hdr_b).status_code == 401
        assert client.post("/api/ws/ticket", headers=hdr_b).status_code == 401
        assert client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=hdr_b,
        ).status_code == 401

        # Authenticated user passes REQUIRE_AUTH cleanly on REST & ticketed WS (and ?token= is rejected)
        assert client.get("/api/dashboard/summary", headers=hdr_alice).status_code == 200
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/ws/simulation/active?token={tok_alice}") as ws_denied:
                ws_denied.receive_json()
        tk_alice_res = client.post("/api/ws/ticket", headers=hdr_alice)
        assert tk_alice_res.status_code == 200
        tk_alice = tk_alice_res.json()["ticket"]
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk_alice}") as ws_alice:
            msg_alice = ws_alice.receive_json()
            assert msg_alice["type"] == "simulation_state"


def test_18_ws_ticket_single_use_expiry_and_query_token_rejection():
    """Verify /api/ws/ticket single-use semantics, TTL expiration, ?token= rejection, and rate limit."""
    from starlette.websockets import WebSocketDisconnect

    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_ws_ticket_01"}
        res1 = client.post("/api/ws/ticket", headers=hdr)
        assert res1.status_code == 200
        assert "no-store" in res1.headers.get("cache-control", "")
        data1 = res1.json()
        assert data1["expires_in"] == 20
        tk1 = data1["ticket"]

        # 1. First WS connection consumes the ticket
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk1}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "simulation_state"

        # 2. Second attempt with the exact same ticket MUST be rejected (single-use)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/ws/simulation/active?ticket={tk1}") as ws_reused:
                ws_reused.receive_json()

        # 3. Missing ticket rejected
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/simulation/active") as ws_missing:
                ws_missing.receive_json()

        # 4. Expired ticket rejected
        tk2 = client.post("/api/ws/ticket", headers=hdr).json()["ticket"]
        skey, exp = api_main.runtime.ws_tickets[tk2]
        api_main.runtime.ws_tickets[tk2] = (skey, exp - 60.0)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/ws/simulation/active?ticket={tk2}") as ws_expired:
                ws_expired.receive_json()
        assert tk2 not in api_main.runtime.ws_tickets

        # 5. Any ?token= query param is rejected even alongside a valid ticket
        tk3 = client.post("/api/ws/ticket", headers=hdr).json()["ticket"]
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/ws/simulation/active?ticket={tk3}&token=jwt_leak") as ws_tok:
                ws_tok.receive_json()

        # 6. Dedicated rate limit on /api/ws/ticket (30/60s -> 3 issued above + 27 more = 30, 31st -> 429)
        for _ in range(27):
            assert client.post("/api/ws/ticket", headers=hdr).status_code == 200
        limited = client.post("/api/ws/ticket", headers=hdr)
        assert limited.status_code == 429
        assert int(limited.headers.get("retry-after", "0")) >= 1


def test_19_session_eviction_isolation_and_guest_creation_limit(monkeypatch):
    """Verify separate auth/guest session pools, strict X-Session-Id format, zero public allocation, and guest creation limit."""
    with TestClient(api_main.app) as client:
        # 1. Public endpoints MUST NOT allocate sessions
        before_guest = len(api_main.runtime.guest_sessions)
        before_auth = len(api_main.runtime.auth_sessions)
        for path in ("/about", "/api/public/overview", "/api/health"):
            assert client.get(path, headers={"X-Session-Id": "public_probe_9999"}).status_code == 200
        assert len(api_main.runtime.guest_sessions) == before_guest
        assert len(api_main.runtime.auth_sessions) == before_auth

        # 2. Invalid X-Session-Id formats rejected with 400
        for bad_sid in ("short", "../etc/passwd", "bad space id", "a" * 80):
            r = client.get("/api/simulation/state", headers={"X-Session-Id": bad_sid})
            assert r.status_code == 400

        # 3. Authenticated user session created & loaded with protected preset
        reg = client.post("/api/auth/register", json={
            "username": "alice_pool",
            "email": "alice_pool@sorintlab.example",
            "password": "password123",
        })
        assert reg.status_code == 200
        alice_id = reg.json()["user"]["id"]
        hdr_alice = {"Authorization": f"Bearer {reg.json()['token']}"}
        assert client.post("/api/topologies/preset/protected", headers=hdr_alice).status_code == 200
        assert f"user:{alice_id}" in api_main.runtime.auth_sessions

        # 4. Guest new-session creation rate limit (10 new/min from same IP), existing guest remains unaffected
        for idx in range(10):
            r = client.get("/api/simulation/state", headers={"X-Session-Id": f"guest_rate_{idx:04d}"})
            assert r.status_code == 200
        blocked = client.get("/api/simulation/state", headers={"X-Session-Id": "guest_rate_0099"})
        assert blocked.status_code == 429
        assert int(blocked.headers.get("retry-after", "0")) >= 1
        # Existing session is NOT impacted by new-session creation limit
        assert client.get("/api/simulation/state", headers={"X-Session-Id": "guest_rate_0000"}).status_code == 200

        # 5. Flood guest pool beyond MAX_GUEST_SESSIONS (80) from distinct proxy IPs -> never evicts auth_sessions or default
        monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
        for idx in range(90):
            r = client.get(
                "/api/simulation/state",
                headers={
                    "X-Session-Id": f"guest_flood_{idx:04d}",
                    "X-Forwarded-For": f"198.51.{(idx // 250) + 1}.{(idx % 250) + 1}",
                },
            )
            assert r.status_code == 200

        assert len(api_main.runtime.guest_sessions) <= api_main.runtime.MAX_GUEST_SESSIONS
        assert "default" in api_main.runtime.guest_sessions
        assert f"user:{alice_id}" in api_main.runtime.auth_sessions
        assert (
            client.get("/api/topologies/active", headers=hdr_alice).json()["topology"]["id"]
            == "sorint-msp-protected"
        )


def test_20_proxy_aware_rate_limit_and_heavy_endpoints(monkeypatch):
    """Verify TRUSTED_PROXY_HOPS resists XFF left-spoofing and limits CPU-intensive simulation/risk routes."""
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    with TestClient(api_main.app) as client:
        # 1. Spoofing leftmost X-Forwarded-For IP cannot bypass limit on real rightmost client hop 203.0.113.10
        for i in range(12):
            r = client.post(
                "/api/auth/login",
                json={"identifier": "nobody", "password": "wrongpassword"},
                headers={"X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.10"},
            )
            assert r.status_code == 401
        spoof_blocked = client.post(
            "/api/auth/login",
            json={"identifier": "nobody", "password": "wrongpassword"},
            headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.10"},
        )
        assert spoof_blocked.status_code == 429

        # Different genuine client IP is unaffected
        other_ip = client.post(
            "/api/auth/login",
            json={"identifier": "nobody", "password": "wrongpassword"},
            headers={"X-Forwarded-For": "1.2.3.4, 198.51.100.77"},
        )
        assert other_ip.status_code == 401

        # 2. CPU-intensive routes rate limits (/api/risk/report and /api/simulation/start-attack)
        heavy_hdr = {"X-Forwarded-For": "198.51.100.200"}
        for _ in range(25):
            assert client.get("/api/risk/report", headers=heavy_hdr).status_code == 200
        assert client.get("/api/risk/report", headers=heavy_hdr).status_code == 429

        for _ in range(25):
            r = client.post(
                "/api/simulation/start-attack",
                json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
                headers=heavy_hdr,
            )
            assert r.status_code == 200
        assert client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=heavy_hdr,
        ).status_code == 429


def test_21_enable_docs_toggle_and_about_consistency(monkeypatch):
    """Verify ENABLE_DOCS controls /docs, /redoc, /openapi.json, /api/public/overview, and /about copy consistency."""
    with TestClient(api_main.app) as client:
        # 1. Default state (REQUIRE_AUTH=false -> docs enabled)
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200
        pub_on = client.get("/api/public/overview").json()
        assert pub_on["docs_enabled"] is True
        about_on = client.get("/about").text
        assert 'href="/docs"' in about_on
        assert "tenant-alfa" not in about_on
        assert "tenant-alpha" in about_on
        assert "36 Dispositivi" in about_on

        # 2. Explicit ENABLE_DOCS=false hides OpenAPI routes & link from /about
        monkeypatch.setenv("ENABLE_DOCS", "false")
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        pub_off = client.get("/api/public/overview").json()
        assert pub_off["docs_enabled"] is False
        assert "api_docs" not in pub_off["links"]
        assert 'href="/docs"' not in client.get("/about").text

        # 3. REQUIRE_AUTH=true smart default disables docs unless ENABLE_DOCS=true
        monkeypatch.delenv("ENABLE_DOCS", raising=False)
        monkeypatch.setenv("REQUIRE_AUTH", "true")
        assert client.get("/docs").status_code == 404
        assert client.get("/api/public/overview").json()["docs_enabled"] is False

        monkeypatch.setenv("ENABLE_DOCS", "true")
        assert client.get("/docs").status_code == 200
        assert client.get("/api/public/overview").json()["docs_enabled"] is True


def test_22_blind_soc_classroom_anti_spoiler_and_reveal():
    """Verify Blind SOC classroom creation, Trainee 403 guards, anti-spoiler sanitization, and Instructor reveal scorecard."""
    with TestClient(api_main.app) as client:
        inst_hdr = {"X-Session-Id": "inst_room_test22"}
        tr_hdr = {"X-Session-Id": "trainee_room_test22"}

        # 1. Instructor creates room
        c_res = client.post("/api/classroom/create", json={"display_name": "Prof. Rossi"}, headers=inst_hdr)
        assert c_res.status_code == 200
        assert "no-store" in c_res.headers.get("cache-control", "")
        c_data = c_res.json()
        room_code = c_data["room_code"]
        assert room_code.startswith("SRN-")
        assert len(c_data["instructor_key"]) >= 16
        assert c_data["role"] == "instructor"
        assert c_data["blind_active"] is True
        assert c_data["revealed"] is False

        # 2. Trainee joins room
        j_res = client.post(
            "/api/classroom/join",
            json={"room_code": room_code, "display_name": "Analyst Luca"},
            headers=tr_hdr,
        )
        assert j_res.status_code == 200
        j_data = j_res.json()
        assert j_data["role"] == "trainee"
        assert j_data["blind_active"] is True
        assert j_data["revealed"] is False

        # 3. Instructor starts SQLi attack in sync run mode
        atk_res = client.post(
            "/api/simulation/start-attack",
            json={
                "attack_id": "sqli",
                "source_device_id": "internet",
                "target_device_id": "web-dmz",
                "mode": "run",
                "speed": 2.0,
            },
            headers=inst_hdr,
        )
        assert atk_res.status_code == 200

        # 4. Pre-reveal Trainee is strictly blocked (403) from offensive, topology, noise, compare, export, and reveal routes
        assert client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=tr_hdr,
        ).status_code == 403
        assert client.post("/api/simulation/step", headers=tr_hdr).status_code == 403
        assert client.post("/api/simulation/reset", headers=tr_hdr).status_code == 403
        assert client.post("/api/soc/noise", json={"noise_level": "high"}, headers=tr_hdr).status_code == 403
        assert client.post("/api/defenses/apply-preset", json={"mode": "hardened"}, headers=tr_hdr).status_code == 403
        assert client.post(
            "/api/simulation/compare",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz"},
            headers=tr_hdr,
        ).status_code == 403
        assert client.get("/api/simulation/report/export?format=json", headers=tr_hdr).status_code == 403
        assert client.post("/api/classroom/reveal", json={"room_code": room_code}, headers=tr_hdr).status_code == 403

        # 5. Pre-reveal Trainee state & SOC overview MUST be sanitized against spoilers
        tr_state = client.get("/api/simulation/state", headers=tr_hdr).json()
        assert tr_state["classroom"]["role"] == "trainee"
        assert tr_state["classroom"]["revealed"] is False
        assert tr_state["current_attack_id"] is None
        assert tr_state["current_chain_id"] is None
        assert len(tr_state["alerts"]) >= 1
        for al in tr_state["alerts"]:
            assert "is_false_positive" not in al
            assert "is_detection" not in al
            assert al["mitre_id"] is None
            assert all("attack" not in str(i).lower() for i in al["iocs"])
            assert "SQL Injection" not in al["title"]
            assert "SQL Injection" not in al["description"]
        for ev in tr_state["events"]:
            assert ev["attack_id"] is None
            assert ev["mitre_id"] is None

        # 6. Trainee performs triage and containment
        first_alert_id = tr_state["alerts"][0]["id"]
        tri_res = client.post(
            f"/api/soc/alerts/{first_alert_id}/triage",
            json={"action": "escalated_tp", "note": "Attività anomala verso DMZ Web"},
            headers=tr_hdr,
        )
        assert tri_res.status_code == 200
        assert "is_false_positive" not in tri_res.json()["alert"]

        iso_res = client.post("/api/soc/actions/isolate", json={"device_id": "web-dmz"}, headers=tr_hdr)
        assert iso_res.status_code == 200

        # 7. Instructor reveals debriefing & scorecard
        rev_res = client.post("/api/classroom/reveal", json={"room_code": room_code}, headers=inst_hdr)
        assert rev_res.status_code == 200
        rev_data = rev_res.json()
        assert rev_data["revealed"] is True
        sc = rev_data["scorecard"]
        assert 0 <= sc["score"] <= 100
        assert sc["grade"] in {"Eccellente", "Buono", "Sufficiente", "Critico"}

        # 8. Post-reveal unlocks full truth & report export for Trainee too
        tr_after = client.get("/api/simulation/state", headers=tr_hdr).json()
        assert tr_after["classroom"]["revealed"] is True
        assert tr_after["current_attack_id"] == "sqli"
        assert any(a["is_false_positive"] is False for a in tr_after["alerts"])
        exp_res = client.get("/api/simulation/report/export?format=json", headers=tr_hdr)
        assert exp_res.status_code == 200


def test_23_alert_fatigue_deterministic_noise_and_triage_scoring():
    """Verify deterministic Alert Fatigue templates with evidence_hints, reset preservation, and triage scorecard metrics."""
    with TestClient(api_main.app) as client:
        hdr_a = {"X-Session-Id": "guest_noise_a"}
        hdr_b = {"X-Session-Id": "guest_noise_b"}

        # 1. Deterministic generation with identical seed
        na = client.post("/api/soc/noise", json={"noise_level": "medium", "seed": 4242}, headers=hdr_a)
        nb = client.post("/api/soc/noise", json={"noise_level": "medium", "seed": 4242}, headers=hdr_b)
        assert na.status_code == 200
        assert nb.status_code == 200
        assert na.json()["generated_count"] >= 4
        alerts_a = na.json()["state"]["alerts"]
        alerts_b = nb.json()["state"]["alerts"]
        assert [a["title"] for a in alerts_a] == [b["title"] for b in alerts_b]
        assert all(a["is_false_positive"] is True for a in alerts_a)
        assert all(isinstance(a["evidence_hints"], dict) and len(a["evidence_hints"]) >= 2 for a in alerts_a)

        # 2. noise_level survives simulation reset
        rst = client.post("/api/simulation/reset", headers=hdr_a).json()
        assert rst["noise_level"] == "medium"

        # 3. Classroom triage scorecard accuracy (TP escalated + FP dismissed)
        inst_hdr = {"X-Session-Id": "inst_fatigue_23"}
        tr_hdr = {"X-Session-Id": "tr_fatigue_23"}
        room_code = client.post("/api/classroom/create", json={"display_name": "Trainer"}, headers=inst_hdr).json()["room_code"]
        client.post("/api/classroom/join", json={"room_code": room_code, "display_name": "Blue1"}, headers=tr_hdr)

        client.post("/api/soc/noise", json={"noise_level": "medium", "seed": 101}, headers=inst_hdr)
        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=inst_hdr,
        )

        # Instructor knows ground truth IDs; simulate Trainee triaging via clues
        inst_alerts = client.get("/api/simulation/state", headers=inst_hdr).json()["alerts"]
        tr_alerts = client.get("/api/simulation/state", headers=tr_hdr).json()["alerts"]
        assert all("is_false_positive" not in a for a in tr_alerts)
        assert all(len(a["evidence_hints"]) >= 1 for a in tr_alerts)

        fp_id = next(a["id"] for a in inst_alerts if a["is_false_positive"] is True)
        tp_id = next(a["id"] for a in inst_alerts if a["is_false_positive"] is False)

        assert client.post(
            f"/api/soc/alerts/{fp_id}/triage", json={"action": "investigating"}, headers=tr_hdr
        ).status_code == 200
        assert client.post(
            f"/api/soc/alerts/{fp_id}/triage", json={"action": "dismissed_fp", "note": "Manutenzione programmata"}, headers=tr_hdr
        ).status_code == 200
        assert client.post(
            f"/api/soc/alerts/{tp_id}/triage", json={"action": "escalated_tp", "note": "Payload anomalo confermato"}, headers=tr_hdr
        ).status_code == 200

        sc = client.post("/api/classroom/reveal", json={"room_code": room_code}, headers=inst_hdr).json()["scorecard"]
        assert sc["false_positives_total"] >= 1
        assert sc["true_positives_total"] >= 1
        assert sc["fp_dismissed_correctly"] >= 1
        assert sc["tp_escalated_or_contained"] >= 1


def test_24_containment_collateral_damage_and_rollback():
    """Verify healthy/shared dependency collateral impact + Tenant SLA calculation + reversible isolate/block/account rollback."""
    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_collateral_24"}

        # Baseline: zero collateral cost and all Tenant SLAs OK
        base_risk = client.get("/api/risk/report", headers=hdr).json()
        assert base_risk["collateral_downtime_cost_eur"] == 0.0
        assert base_risk["tenant_sla_status"]["tenant-alpha"]["sla_ok"] is True

        # 1. Isolate healthy core Domain Controller (dc-01) -> propagates collateral downtime across dependent workloads
        iso_res = client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=hdr).json()
        assert iso_res["ok"] is True
        assert iso_res["collateral_damage"] is not None
        assert iso_res["collateral_damage"]["was_healthy"] is True
        assert len(iso_res["collateral_damage"]["affected_device_ids"]) >= 1

        risk_after_iso = client.get("/api/risk/report", headers=hdr).json()
        assert risk_after_iso["collateral_downtime_cost_eur"] > 0.0
        assert len(risk_after_iso["collateral_events"]) >= 1
        assert any(s["impact_source"] in {"collateral", "mixed"} for s in risk_after_iso["service_rows"])
        assert any(v["collateral_affected"] is True for v in risk_after_iso["tenant_sla_status"].values())

        # Rollback via /api/soc/unisolate -> restores devices and clears collateral cost
        uniso = client.post("/api/soc/unisolate", json={"device_id": "dc-01"}, headers=hdr).json()
        assert uniso["ok"] is True
        risk_after_uniso = client.get("/api/risk/report", headers=hdr).json()
        assert risk_after_uniso["collateral_downtime_cost_eur"] == 0.0
        assert risk_after_uniso["collateral_events"][-1]["reverted"] is True

        # 2. Blocking a single external attacker IP does NOT create false collateral damage,
        #    while blocking a shared internal CIDR (10.0.0.0/8 -> 10.40.0.0/24) DOES.
        ext_blk = client.post(
            "/api/soc/actions/block",
            json={"firewall_id": "ngfw-01", "src_cidr": "203.0.113.10", "dst_cidr": "10.30.0.10", "port": "443"},
            headers=hdr,
        ).json()
        assert ext_blk["collateral_damage"] is None

        int_blk = client.post(
            "/api/soc/actions/block",
            json={"firewall_id": "ngfw-01", "src_cidr": "10.0.0.0/8", "dst_cidr": "10.40.0.0/24", "port": "*"},
            headers=hdr,
        ).json()
        assert int_blk["collateral_damage"] is not None
        rule_id = int_blk["rule"]["id"]

        unblk = client.post("/api/soc/unblock-ngfw", json={"firewall_id": "ngfw-01", "rule_id": rule_id}, headers=hdr).json()
        assert unblk["ok"] is True

        # 3. Disabling an account on healthy core AD/DC emits collateral damage; re-enabling reverts it
        dis_res = client.post(
            "/api/soc/actions/disable-account",
            json={"device_id": "dc-01", "username": "svc_sql_spn"},
            headers=hdr,
        ).json()
        assert dis_res["ok"] is True
        en_res = client.post(
            "/api/soc/enable-account",
            json={"device_id": "dc-01", "username": "svc_sql_spn"},
            headers=hdr,
        ).json()
        assert en_res["ok"] is True
        final_risk = client.get("/api/risk/report", headers=hdr).json()
        assert all(ev["reverted"] is True for ev in final_risk["collateral_events"])


def test_25_classroom_rate_limit_scale_and_export_report(monkeypatch):
    """Verify RATE_LIMIT_SCALE scales single-IP classroom limits, v3.0 metadata/health, and JSON/MD report export."""
    monkeypatch.setenv("RATE_LIMIT_SCALE", "4.0")
    with TestClient(api_main.app) as client:
        health = client.get("/api/health").json()
        assert health["version"] == "3.1.0"
        assert health["rate_limit_scale"] == 4.0
        assert client.get("/api/public/overview").json()["version"] == "3.1.0"
        assert "v3.1" in client.get("/about").text

        # With RATE_LIMIT_SCALE=4.0, /api/ws/ticket scales from 30 -> 120 req/60s from the same classroom NAT IP
        nat_hdr = {"X-Session-Id": "guest_nat_lab_25", "X-Forwarded-For": "198.51.100.250"}
        for _ in range(36):
            r = client.post("/api/ws/ticket", headers=nat_hdr)
            assert r.status_code == 200

        # Run attack + noise + collateral and verify JSON & Markdown report exports
        client.post("/api/soc/noise", json={"noise_level": "low", "seed": 77}, headers=nat_hdr)
        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=nat_hdr,
        )
        client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=nat_hdr)

        rep_json = client.get("/api/simulation/report/export?format=json", headers=nat_hdr)
        assert rep_json.status_code == 200
        assert "no-store" in rep_json.headers.get("cache-control", "")
        payload = rep_json.json()
        assert "risk_report" in payload
        assert "scorecard" in payload
        assert "timeline" in payload
        assert len(payload["risk_report"]["collateral_events"]) >= 1

        rep_md = client.get("/api/simulation/report/export?format=md", headers=nat_hdr)
        assert rep_md.status_code == 200
        assert "text/markdown" in rep_md.headers.get("content-type", "")
        md_text = rep_md.text
        assert "Enterprise Cyber Range" in md_text
        assert "Scorecard" in md_text
        assert "Danni Collaterali" in md_text


def test_26_blind_soc_ws_sync_and_leave_isolation():
    """Verify real-time Blind SOC WS broadcasts stay sanitized until Instructor reveal, and Trainee leave restores solo sandbox."""
    with TestClient(api_main.app) as client:
        inst_hdr = {"X-Session-Id": "inst_ws_26"}
        tr_hdr = {"X-Session-Id": "tr_ws_26"}

        room_code = client.post("/api/classroom/create", json={"display_name": "Instructor WS"}, headers=inst_hdr).json()["room_code"]
        client.post("/api/classroom/join", json={"room_code": room_code, "display_name": "Trainee WS"}, headers=tr_hdr)

        tk = client.post("/api/ws/ticket", headers=tr_hdr).json()["ticket"]
        with client.websocket_connect(f"/ws/simulation/active?ticket={tk}") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "simulation_state"
            assert hello["data"]["classroom"]["role"] == "trainee"
            assert hello["data"]["current_attack_id"] is None

            # Instructor runs attack -> Trainee receives sanitized WS state push
            client.post(
                "/api/simulation/start-attack",
                json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
                headers=inst_hdr,
            )
            pushed = None
            for _ in range(5):
                msg = ws.receive_json()
                if msg["data"]["alerts"]:
                    pushed = msg["data"]
                    break
            assert pushed is not None
            assert pushed["current_attack_id"] is None
            assert all("is_false_positive" not in a and a["mitre_id"] is None for a in pushed["alerts"])

            # Instructor reveals -> Trainee receives Debriefing WS update
            client.post("/api/classroom/reveal", json={"room_code": room_code}, headers=inst_hdr)
            revealed_msg = None
            for _ in range(5):
                msg = ws.receive_json()
                if msg["data"]["classroom"]["revealed"] is True:
                    revealed_msg = msg["data"]
                    break
            assert revealed_msg is not None
            assert revealed_msg["current_attack_id"] == "sqli"
            assert revealed_msg["classroom"]["scorecard"] is not None

        # Trainee leaves classroom and returns to clean solo workspace
        leave_res = client.post("/api/classroom/leave", headers=tr_hdr)
        assert leave_res.status_code == 200
        assert leave_res.json()["role"] == "solo"
        assert client.get("/api/classroom/status", headers=tr_hdr).json()["role"] == "solo"
        assert client.get("/api/classroom/status", headers=inst_hdr).json()["participants_count"] == 1


def assert_clean_post_reset_state(
    client: TestClient,
    state: dict,
    headers: dict | None = None,
    expected_min_epoch: int | None = None,
    baseline_reachability: list[tuple[str, str, int | None, bool]] | None = None,
) -> None:
    """Reusable structural invariant checker verifying zero residual attack, SOC, collateral, or timeline state after reset."""
    hdrs = headers or {}
    assert state["status"] == "idle"
    assert state["tick"] == 0
    assert state["pending_steps"] == 0
    assert state["current_attack_id"] is None
    assert state["current_chain_id"] is None
    assert state["events"] == []
    assert state["alerts"] == []
    assert state["incidents"] == []
    assert state["active_edges"] == []
    assert state["triage_log"] == []
    if expected_min_epoch is not None:
        assert state["state_epoch"] >= expected_min_epoch

    for dev in state["topology"]["devices"]:
        assert dev["status"] == "healthy", f"Device {dev['id']} not healthy after reset: {dev['status']}"
        assert dev["compromised_via"] is None, f"Device {dev['id']} retained compromised_via={dev['compromised_via']}"
        assert dev["availability"] == 100.0, f"Device {dev['id']} availability={dev['availability']}"
        assert not any(
            r["id"].startswith("SOC-BLK-") for r in dev.get("firewall_rules", [])
        ), f"Residual SOC NGFW rule on {dev['id']}"
        for usr in dev.get("users", []):
            assert usr["disabled"] is False, f"Account {usr['username']}@{dev['id']} stayed disabled"
            assert usr["compromised"] is False, f"Account {usr['username']}@{dev['id']} stayed compromised"

    risk = state["risk_report"]
    assert risk["compromised_devices"] == 0
    assert risk["degraded_or_down_devices"] == 0
    assert risk["unavailable_services"] == 0
    assert risk["estimated_cost_eur"] == 0.0
    assert risk["collateral_downtime_cost_eur"] == 0.0
    assert risk["collateral_events"] == []
    for tid, sla in risk["tenant_sla_status"].items():
        assert sla["sla_ok"] is True, f"Tenant {tid} SLA not healthy after reset"
        assert sla["availability_pct"] == 100.0
        assert sla["collateral_affected"] is False

    soc = client.get("/api/soc/overview", headers=hdrs).json()
    assert soc["alerts"] == []
    assert soc["incidents"] == []
    assert soc["affected_devices"] == []
    assert soc["collateral_events"] == []

    if baseline_reachability:
        for src_id, dst_id, port, exp in baseline_reachability:
            r = client.post(
                "/api/network/reachability",
                json={"source_id": src_id, "target_id": dst_id, "port": port, "protocol": "TCP"},
                headers=hdrs,
            ).json()
            assert r["reachable"] is exp, f"Reachability mismatch {src_id}->{dst_id}:{port} after reset: {r}"


def test_27_reset_after_attack_isolation_ngfw_and_collateral_damage():
    """Verify full reset after ransomware + isolation + dc-01 collateral + NGFW Priority 1 block + account disable, then deterministic re-run."""
    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_reset_27"}
        init_state = client.get("/api/simulation/state", headers=hdr).json()
        init_epoch = init_state["state_epoch"]
        checks = [
            ("internet", "web-dmz", 443, True),
            ("ws-admin", "srv-file", 445, True),
            ("pc-corp-01", "dc-01", 88, True),
        ]

        # 1. Execute ransomware attack
        run1 = client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "ransomware", "source_device_id": "ws-admin", "target_device_id": "srv-file", "mode": "run"},
            headers=hdr,
        ).json()
        comp1 = run1["risk_report"]["compromised_devices"]
        assert comp1 >= 3

        # 2. Apply full set of SOC containment & collateral actions
        assert client.post("/api/soc/actions/isolate", json={"device_id": "ws-admin"}, headers=hdr).status_code == 200
        assert client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=hdr).status_code == 200
        assert client.post(
            "/api/soc/actions/block",
            json={"firewall_id": "ngfw-01", "src_cidr": "10.0.0.0/8", "dst_cidr": "10.40.0.0/24", "port": "*"},
            headers=hdr,
        ).status_code == 200
        assert client.post(
            "/api/soc/actions/disable-account",
            json={"device_id": "dc-01", "username": "svc_sql_spn"},
            headers=hdr,
        ).status_code == 200
        assert client.post("/api/soc/actions/scan", json={}, headers=hdr).status_code == 200

        # 3. Execute atomic reset and assert every invariant holds
        rst = client.post("/api/simulation/reset", headers=hdr).json()
        assert_clean_post_reset_state(
            client,
            rst,
            headers=hdr,
            expected_min_epoch=init_epoch + 2,
            baseline_reachability=checks,
        )

        # 4. Re-run exact same attack -> must produce identical deterministic impact (no phantom immunity)
        run2 = client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "ransomware", "source_device_id": "ws-admin", "target_device_id": "srv-file", "mode": "run"},
            headers=hdr,
        ).json()
        assert run2["risk_report"]["compromised_devices"] == comp1


def test_28_reset_mid_attack_chain_and_live_play_race_condition():
    """Verify resetting mid-chain during live asyncio stream cancels task atomically with zero late tick leakage."""
    import time

    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_race_28"}
        chain1 = PREBUILT_ATTACK_CHAINS[0]
        chain2 = PREBUILT_ATTACK_CHAINS[1]

        # 1. Start multi-stage chain in step mode, then trigger live Play streaming
        step_st = client.post(
            "/api/simulation/start-chain",
            json={"chain_id": chain1.id, "mode": "step", "speed": 4.0},
            headers=hdr,
        ).json()
        assert step_st["pending_steps"] >= 1
        assert client.post("/api/simulation/play", headers=hdr).status_code == 200
        time.sleep(0.35)

        # 2. Reset while background stream task may be active
        rst = client.post("/api/simulation/reset", headers=hdr).json()
        rst_epoch = rst["state_epoch"]
        assert_clean_post_reset_state(client, rst, headers=hdr)

        # 3. Wait past a tick window and confirm zero late steps leaked
        time.sleep(0.6)
        later = client.get("/api/simulation/state", headers=hdr).json()
        assert later["state_epoch"] == rst_epoch
        assert_clean_post_reset_state(client, later, headers=hdr)

        # 4. Start a completely different second chain cleanly from step 1
        second = client.post(
            "/api/simulation/start-chain",
            json={"chain_id": chain2.id, "mode": "step", "reset_first": True},
            headers=hdr,
        ).json()
        assert second["tick"] == 1
        assert second["current_chain_id"] == chain2.id
        assert len(second["events"]) >= 1


def test_29_reset_preserves_custom_topology_but_wipes_runtime_artifacts():
    """Verify structural Network Lab additions/moves survive reset while compromised/isolated/NGFW artifacts never poison baseline."""
    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_topo_29"}
        topo = client.get("/api/topologies/active", headers=hdr).json()["topology"]

        # 1. Add structural custom app node in Network Lab
        custom_dev = {
            "id": "custom-app-99",
            "name": "Custom Lab App 99",
            "device_type": "app_server",
            "category": "server",
            "zone": "Server Farm",
            "tenant_id": "tenant-alpha",
            "os": "Ubuntu 24.04",
            "ip": "10.30.0.99",
            "subnet": "10.30.0.0/24",
            "gateway": "10.30.0.1",
            "vlan_id": 30,
            "services": [{"name": "HTTPS", "port": 443, "protocol": "TCP", "version": "1.0", "running": True, "vulnerable": False}],
            "x": 640,
            "y": 510,
        }
        topo["devices"].append(custom_dev)
        topo["links"].append({
            "id": "L-CUSTOM-99",
            "source": "sw-l3-core",
            "target": "custom-app-99",
            "link_type": "ethernet",
            "bandwidth_mbps": 1000,
            "vlan_ids": [30],
            "active": True,
            "encrypted": True,
        })
        assert client.put("/api/topologies/active", json=topo, headers=hdr).status_code == 200

        # 2. Execute ransomware + isolate dc-01 + block NGFW
        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "ransomware", "source_device_id": "ws-admin", "target_device_id": "srv-file", "mode": "run"},
            headers=hdr,
        )
        client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=hdr)
        client.post(
            "/api/soc/actions/block",
            json={"firewall_id": "ngfw-01", "src_cidr": "10.20.0.0/24", "dst_cidr": "10.30.0.0/24", "port": "445"},
            headers=hdr,
        )

        # 3. Simulate a mid-incident Network Lab layout move saved via PUT /api/topologies/active
        dirty_topo = client.get("/api/topologies/active", headers=hdr).json()["topology"]
        moved_custom = next(d for d in dirty_topo["devices"] if d["id"] == "custom-app-99")
        moved_custom["x"] = 777
        moved_custom["y"] = 444
        assert client.put("/api/topologies/active", json=dirty_topo, headers=hdr).status_code == 200

        # 4. Reset MUST preserve custom-app-99 & its new coordinates, while wiping ALL runtime artifacts
        rst = client.post("/api/simulation/reset", headers=hdr).json()
        assert_clean_post_reset_state(client, rst, headers=hdr)
        restored_custom = next((d for d in rst["topology"]["devices"] if d["id"] == "custom-app-99"), None)
        assert restored_custom is not None
        assert restored_custom["x"] == 777
        assert restored_custom["y"] == 444


def test_30_blind_soc_classroom_reset_syncs_instructor_and_trainee_ws():
    """Verify Instructor reset in Blind SOC restores blind_active round, preserves noise config/seed, and broadcasts sanitized clean state to both WS."""
    with TestClient(api_main.app) as client:
        inst_hdr = {"X-Session-Id": "inst_reset_30"}
        tr_hdr = {"X-Session-Id": "tr_reset_30"}

        room_code = client.post("/api/classroom/create", json={"display_name": "Trainer 30"}, headers=inst_hdr).json()["room_code"]
        client.post("/api/classroom/join", json={"room_code": room_code, "display_name": "Blue 30"}, headers=tr_hdr)

        client.post("/api/soc/noise", json={"noise_level": "high", "seed": 123}, headers=inst_hdr)
        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=inst_hdr,
        )
        client.post("/api/soc/actions/isolate", json={"device_id": "web-dmz"}, headers=tr_hdr)
        client.post("/api/classroom/reveal", json={"room_code": room_code}, headers=inst_hdr)

        # Trainee cannot call reset
        assert client.post("/api/simulation/reset", headers=tr_hdr).status_code == 403

        tk_inst = client.post("/api/ws/ticket", headers=inst_hdr).json()["ticket"]
        tk_tr = client.post("/api/ws/ticket", headers=tr_hdr).json()["ticket"]

        with client.websocket_connect(f"/ws/simulation/active?ticket={tk_inst}") as ws_inst:
            hello_inst = ws_inst.receive_json()
            old_epoch = hello_inst["data"]["state_epoch"]

            with client.websocket_connect(f"/ws/simulation/active?ticket={tk_tr}") as ws_tr:
                _ = ws_tr.receive_json()

                # Instructor resets classroom -> both WS receive sanitized clean round with incremented state_epoch
                rst = client.post("/api/simulation/reset", headers=inst_hdr).json()
                assert rst["state_epoch"] > old_epoch
                assert rst["noise_level"] == "high"
                assert rst["classroom"]["revealed"] is False
                assert_clean_post_reset_state(client, rst, headers=inst_hdr, expected_min_epoch=old_epoch + 1)

                inst_msg = ws_inst.receive_json()
                tr_msg = ws_tr.receive_json()
                assert inst_msg["data"]["state_epoch"] == rst["state_epoch"]
                assert tr_msg["data"]["state_epoch"] == rst["state_epoch"]
                assert tr_msg["data"]["alerts"] == []
                assert tr_msg["data"]["classroom"]["blind_active"] is True
                assert tr_msg["data"]["classroom"]["revealed"] is False
                assert tr_msg["data"]["current_attack_id"] is None

                # Next round starts fresh with deterministic high noise alerts & sanitized trainee alerts
                client.post(
                    "/api/simulation/start-attack",
                    json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
                    headers=inst_hdr,
                )
                tr_next = client.get("/api/simulation/state", headers=tr_hdr).json()
                assert len(tr_next["alerts"]) >= 2
                assert all("is_false_positive" not in a and a["mitre_id"] is None for a in tr_next["alerts"])


def test_31_consecutive_resets_and_isolate_unisolate_stress_idempotency():
    """Stress sequence: attack -> isolate -> unisolate -> isolate -> chain -> reset -> reset -> attack -> reset without drift."""
    with TestClient(api_main.app) as client:
        hdr = {"X-Session-Id": "guest_stress_31"}
        baseline = client.get("/api/simulation/state", headers=hdr).json()
        init_devs = len(baseline["topology"]["devices"])
        init_links = len(baseline["topology"]["links"])
        init_vlans = len(baseline["topology"]["vlans"])

        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "sqli", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=hdr,
        )
        assert client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=hdr).status_code == 200
        assert client.post("/api/soc/unisolate", json={"device_id": "dc-01"}, headers=hdr).status_code == 200
        assert client.post("/api/soc/actions/isolate", json={"device_id": "dc-01"}, headers=hdr).status_code == 200
        assert client.post(
            "/api/simulation/start-chain",
            json={"chain_id": PREBUILT_ATTACK_CHAINS[0].id, "mode": "step", "reset_first": False},
            headers=hdr,
        ).status_code == 200

        r1 = client.post("/api/simulation/reset", headers=hdr).json()
        r2 = client.post("/api/simulation/reset", headers=hdr).json()
        assert r2["state_epoch"] == r1["state_epoch"] + 1
        assert_clean_post_reset_state(client, r2, headers=hdr)

        client.post(
            "/api/simulation/start-attack",
            json={"attack_id": "ddos_volumetric", "source_device_id": "internet", "target_device_id": "web-dmz", "mode": "run"},
            headers=hdr,
        )
        r3 = client.post("/api/simulation/reset", headers=hdr).json()
        assert r3["state_epoch"] > r2["state_epoch"]
        assert_clean_post_reset_state(client, r3, headers=hdr)
        assert len(r3["topology"]["devices"]) == init_devs
        assert len(r3["topology"]["links"]) == init_links
        assert len(r3["topology"]["vlans"]) == init_vlans


def test_32_v31_public_overview_and_about_tutorial_guide():
    """Verify v3.1.0 version metadata, tutorial_enabled flag on /api/public/overview, and Quickstart guide on /about."""
    with TestClient(api_main.app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["version"] == "3.1.0"

        overview = client.get("/api/public/overview")
        assert overview.status_code == 200
        pub = overview.json()
        assert pub["version"] == "3.1.0"
        assert pub["tutorial_enabled"] is True
        assert any(m["id"] == "tutorial" for m in pub["modules"])

        about = client.get("/about")
        assert about.status_code == 200
        html = about.text
        assert "v3.1" in html
        assert "Come Iniziare in 60 Secondi (Quickstart)" in html
        assert "Guida &amp; Tutorial Interattivo" in html
