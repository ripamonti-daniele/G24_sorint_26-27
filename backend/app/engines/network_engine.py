"""
Deterministic L2/L3 Enterprise Network Engine
Evaluates real network reachability based on:
- Active links & isolated device status
- IPv4 addressing & CIDR subnets
- VLAN tagging / trunking & inter-VLAN routing
- L3 Router / Switch L3 routing tables
- Firewall / NGFW / WAF ACL rules (src_cidr, dst_cidr, port, protocol, tenant)
- Multi-tenant isolation boundaries & Network Segmentation / Zero Trust policies
"""
from __future__ import annotations
import ipaddress
from typing import Dict, List, Optional, Set, Tuple
import networkx as nx
from app.models.schemas import Device, DeviceStatus, FirewallRule, ReachabilityResult, Topology


L2_SWITCH_TYPES = {"switch_l2", "access_point"}
L3_ROUTING_TYPES = {
    "router", "switch_l3", "firewall", "ngfw", "vpn_gateway",
    "load_balancer", "reverse_proxy", "proxy", "waf", "cloud_vnet",
    "api_gateway", "ips", "ids", "internet", "rmm_bastion"
}
FIREWALL_TYPES = {"firewall", "ngfw"}


class NetworkEngine:
    def __init__(self, topology: Topology):
        self.topology = topology
        self.devices: Dict[str, Device] = {d.id: d for d in topology.devices}
        self.graph = nx.Graph()
        self._build_graph()

    def _build_graph(self) -> None:
        self.graph.clear()
        for d in self.topology.devices:
            self.graph.add_node(d.id, device=d)
        for link in self.topology.links:
            if not link.active:
                continue
            if link.source in self.devices and link.target in self.devices:
                src_dev = self.devices[link.source]
                dst_dev = self.devices[link.target]
                # Isolated or Down devices cannot pass traffic
                if src_dev.status in (DeviceStatus.ISOLATED, DeviceStatus.DOWN):
                    continue
                if dst_dev.status in (DeviceStatus.ISOLATED, DeviceStatus.DOWN):
                    continue
                self.graph.add_edge(
                    link.source,
                    link.target,
                    link_id=link.id,
                    link_type=link.link_type,
                    vlan_ids=link.vlan_ids,
                    bandwidth_mbps=link.bandwidth_mbps,
                )

    def refresh(self) -> None:
        self.devices = {d.id: d for d in self.topology.devices}
        self._build_graph()

    def _defense_enabled(self, defense_id: str) -> bool:
        for df in self.topology.defenses:
            if df.id == defense_id and df.enabled:
                return True
        return False

    @staticmethod
    def _ip_in_cidr(ip_str: Optional[str], cidr_str: str) -> bool:
        if cidr_str in ("0.0.0.0/0", "ANY", "*"):
            return True
        if not ip_str:
            return False
        try:
            ip_obj = ipaddress.ip_address(ip_str.split("/")[0])
            net_obj = ipaddress.ip_network(cidr_str, strict=False)
            return ip_obj in net_obj
        except ValueError:
            return False

    @staticmethod
    def _same_subnet(dev_a: Device, dev_b: Device) -> bool:
        if not dev_a.ip or not dev_b.ip:
            return dev_a.vlan_id == dev_b.vlan_id
        try:
            net_a = ipaddress.ip_network(dev_a.subnet, strict=False)
            net_b = ipaddress.ip_network(dev_b.subnet, strict=False)
            ip_a = ipaddress.ip_address(dev_a.ip.split("/")[0])
            ip_b = ipaddress.ip_address(dev_b.ip.split("/")[0])
            return (ip_a in net_b) and (ip_b in net_a) and (dev_a.vlan_id == dev_b.vlan_id)
        except ValueError:
            return dev_a.vlan_id == dev_b.vlan_id

    @staticmethod
    def _port_matches(rule_port: str, target_port: Optional[int]) -> bool:
        if rule_port in ("ANY", "*") or target_port is None:
            return True
        parts = [p.strip() for p in rule_port.split(",")]
        for part in parts:
            if "-" in part:
                try:
                    lo, hi = map(int, part.split("-", 1))
                    if lo <= target_port <= hi:
                        return True
                except ValueError:
                    continue
            else:
                try:
                    if int(part) == target_port:
                        return True
                except ValueError:
                    continue
        return False

    def _eval_firewall(
        self,
        fw_dev: Device,
        src: Device,
        dst: Device,
        port: Optional[int],
        protocol: str,
    ) -> Tuple[bool, str]:
        if not fw_dev.protections.firewall_enabled:
            return True, f"{fw_dev.name}: firewall disabilitato (pass-through)"

        rules = sorted(
            [r for r in fw_dev.firewall_rules if r.enabled],
            key=lambda r: r.priority,
        )
        if not rules:
            # Default allow internal if no rules configured, deny from internet unless explicitly allowed
            if src.device_type == "internet":
                return False, f"Bloccato da {fw_dev.name}: nessuna regola inbound da Internet"
            return True, f"{fw_dev.name}: nessuna regola restrittiva"

        for r in rules:
            if r.src_tenant and r.src_tenant != src.tenant_id:
                continue
            if r.dst_tenant and r.dst_tenant != dst.tenant_id:
                continue
            if not self._ip_in_cidr(src.ip, r.src_cidr):
                continue
            if not self._ip_in_cidr(dst.ip, r.dst_cidr):
                continue
            if r.protocol != "ANY" and protocol != "ANY" and r.protocol.upper() != protocol.upper():
                continue
            if not self._port_matches(r.port, port):
                continue
            if r.action == "allow":
                return True, f"Consentito da {fw_dev.name} (regola {r.id}: {r.description})"
            else:
                return False, f"Bloccato da {fw_dev.name} (regola {r.id}: {r.description})"

        # Implicit deny if rules exist and none matched
        return False, f"Bloccato da {fw_dev.name}: implicit deny (porta {port or 'ANY'}/{protocol})"

    def _router_has_route(self, router: Device, dst: Device) -> bool:
        if not router.routes:
            # Connected interfaces or dynamic routing enabled by default on lab routers
            return True
        if not dst.ip:
            return True
        for rt in router.routes:
            if self._ip_in_cidr(dst.ip, rt.destination):
                return True
        return False

    def _validate_path(
        self,
        path: List[str],
        port: Optional[int],
        protocol: str,
        require_same_l2: bool = False,
    ) -> Tuple[bool, Optional[str], str, List[int]]:
        src = self.devices[path[0]]
        dst = self.devices[path[-1]]
        crossed_vlans: List[int] = [src.vlan_id]
        crossed_l3 = False
        same_l2 = self._same_subnet(src, dst)

        if require_same_l2 and not same_l2:
            return (
                False,
                src.id,
                f"Attacco L2 richiede stessa subnet/VLAN (sorgente VLAN {src.vlan_id}/{src.subnet} vs destinazione VLAN {dst.vlan_id}/{dst.subnet})",
                crossed_vlans,
            )

        # Multi-tenant segmentation check
        seg_enabled = self._defense_enabled("network_segmentation")
        zero_trust = self._defense_enabled("zero_trust")
        if src.tenant_id != dst.tenant_id:
            # Cross-tenant traffic must pass through an authorized bastion/RMM or firewall rule allowing it
            has_rmm_or_fw = any(
                self.devices[nid].device_type in ("rmm_bastion", "ngfw", "firewall", "vpn_gateway")
                for nid in path
            )
            if not has_rmm_or_fw:
                return (
                    False,
                    dst.id,
                    f"Isolamento Multi-Tenant: nessun gateway/bastion autorizzato tra {src.tenant_id} e {dst.tenant_id}",
                    crossed_vlans,
                )

        # Walk intermediate hops
        vlan_map = {v.vlan_id: v for v in self.topology.vlans}
        if not same_l2:
            src_vlan = vlan_map.get(src.vlan_id)
            dst_vlan = vlan_map.get(dst.vlan_id)
            if src_vlan and src_vlan.isolated and dst.device_type != "internet":
                return (
                    False,
                    src.id,
                    f"VLAN {src.vlan_id} ({src_vlan.name}) è isolata: traffico inter-VLAN verso VLAN {dst.vlan_id} bloccato",
                    crossed_vlans,
                )
            if dst_vlan and dst_vlan.isolated and src.device_type != "internet" and src.vlan_id != 10:
                return (
                    False,
                    dst.id,
                    f"VLAN {dst.vlan_id} ({dst_vlan.name}) è isolata: accesso da VLAN {src.vlan_id} negato",
                    crossed_vlans,
                )

        # Validate endpoint/server IP & gateway coherence with configured subnet
        if src.category.value in ("endpoint", "server") and src.ip:
            if not self._ip_in_cidr(src.ip, src.subnet):
                return False, src.id, f"Configurazione IP non valida su {src.name}: {src.ip} non appartiene a {src.subnet}", crossed_vlans
        if dst.category.value in ("endpoint", "server") and dst.ip:
            if not self._ip_in_cidr(dst.ip, dst.subnet):
                return False, dst.id, f"Configurazione IP non valida su {dst.name}: {dst.ip} non appartiene a {dst.subnet}", crossed_vlans

        for idx in range(len(path) - 1):
            u_id, v_id = path[idx], path[idx + 1]
            u, v = self.devices[u_id], self.devices[v_id]
            edge = self.graph.get_edge_data(u_id, v_id) or {}
            edge_vlans = edge.get("vlan_ids") or []

            if v.vlan_id not in crossed_vlans:
                crossed_vlans.append(v.vlan_id)

            # Check VLAN trunking / access enforcement on L2 switches and adjacent ports
            if edge_vlans and (u.device_type in L2_SWITCH_TYPES or v.device_type in L2_SWITCH_TYPES):
                if idx == 0 and src.device_type not in L3_ROUTING_TYPES and src.vlan_id not in edge_vlans:
                    return False, u.id, f"Porta/Link {edge.get('link_id', '')} verso {v.name} non trasporta VLAN {src.vlan_id}", crossed_vlans
                if idx == len(path) - 2 and dst.device_type not in L3_ROUTING_TYPES and dst.vlan_id not in edge_vlans:
                    return False, v.id, f"Porta/Link {edge.get('link_id', '')} verso {dst.name} non trasporta VLAN {dst.vlan_id}", crossed_vlans
                if u.device_type in L2_SWITCH_TYPES and v.device_type in L2_SWITCH_TYPES:
                    if src.vlan_id not in edge_vlans and dst.vlan_id not in edge_vlans:
                        return False, u.id, f"Trunk VLAN tra {u.name} e {v.name} non trasporta VLAN {src.vlan_id}", crossed_vlans

            # Intermediate node checks
            if 0 < idx < len(path) - 1:
                hop = u
                if hop.device_type in L2_SWITCH_TYPES and hop.allowed_vlans:
                    if same_l2 and src.vlan_id not in hop.allowed_vlans:
                        return False, hop.id, f"Switch {hop.name} non consente la VLAN {src.vlan_id}", crossed_vlans
                    if not same_l2 and src.vlan_id not in hop.allowed_vlans and dst.vlan_id not in hop.allowed_vlans:
                        return False, hop.id, f"Switch {hop.name} non consente la VLAN {src.vlan_id}", crossed_vlans

                if hop.device_type in L3_ROUTING_TYPES:
                    crossed_l3 = True
                    if require_same_l2 and hop.device_type in ("router", "firewall", "ngfw"):
                        return False, hop.id, f"Attacco Layer 2 fermato dal confine di broadcast di {hop.name}", crossed_vlans

                # Check router routing table
                if hop.device_type in ("router", "switch_l3"):
                    if not self._router_has_route(hop, dst):
                        return False, hop.id, f"Nessuna rotta su {hop.name} verso {dst.ip or dst.subnet}", crossed_vlans

                # Check Firewall / NGFW rules (plus WAF/VPN Gateway if custom firewall rules exist)
                if hop.device_type in FIREWALL_TYPES or (hop.device_type in ("waf", "vpn_gateway") and hop.firewall_rules):
                    allowed, reason = self._eval_firewall(hop, src, dst, port, protocol)
                    if not allowed:
                        return False, hop.id, reason, crossed_vlans

                # Check IPS inline inspection on known dangerous lateral ports if enabled
                if hop.device_type == "ips" and hop.protections.ips_enabled:
                    if port in (445, 135, 5985, 2375) and src.vlan_id != dst.vlan_id:
                        return False, hop.id, f"IPS {hop.name} ha bloccato traffico sospetto inter-VLAN su porta {port}", crossed_vlans

        # If different subnets/VLANs, verify an L3 routing hop existed AND src has a valid gateway
        if not same_l2:
            if not crossed_l3 and src.device_type not in L3_ROUTING_TYPES and dst.device_type not in L3_ROUTING_TYPES:
                return (
                    False,
                    src.id,
                    f"Subnet/VLAN differenti ({src.subnet}/VLAN {src.vlan_id} -> {dst.subnet}/VLAN {dst.vlan_id}) senza dispositivo Layer 3 sul percorso",
                    crossed_vlans,
                )
            if src.device_type not in ("internet",) and src.category.value in ("endpoint", "server"):
                if not src.gateway:
                    return False, src.id, f"{src.name} non ha un Default Gateway configurato per raggiungere {dst.subnet}", crossed_vlans
                if not self._ip_in_cidr(src.gateway, src.subnet):
                    return False, src.id, f"Gateway {src.gateway} su {src.name} non appartiene alla subnet {src.subnet}", crossed_vlans

            # Global Network Segmentation defense blocks lateral SMB/RDP/WinRM across different VLANs unless explicitly allowed
            if seg_enabled and port in (445, 135, 3389, 5985, 22) and src.vlan_id != dst.vlan_id:
                # Allow only from Management VLAN 10 or RMM Bastion if PAM not blocking
                if src.vlan_id != 10 and src.device_type != "rmm_bastion":
                    return (
                        False,
                        "network_segmentation",
                        f"Network Segmentation: traffico laterale porta {port} bloccato tra VLAN {src.vlan_id} e VLAN {dst.vlan_id}",
                        crossed_vlans,
                    )

        # Global Zero Trust blocks unauthorized lateral movement between endpoints/servers unless verified
        if zero_trust and src.category.value == "endpoint" and dst.category.value in ("server", "storage_backup", "virtualization_cloud"):
            if port in (445, 3389, 5985, 22, 5432, 6443, 9419, 2375):
                return (
                    False,
                    "zero_trust",
                    f"Zero Trust Microsegmentation: accesso diretto da endpoint {src.name} a {dst.name}:{port} negato",
                    crossed_vlans,
                )

        # Check target host firewall / NAC if destination is itself a firewall
        if (dst.device_type in FIREWALL_TYPES or (dst.device_type in ("waf", "vpn_gateway") and dst.firewall_rules)) and src.id != dst.id:
            allowed, reason = self._eval_firewall(dst, src, dst, port, protocol)
            if not allowed:
                return False, dst.id, reason, crossed_vlans

        return True, None, f"Percorso L2/L3 valido ({len(path)-1} hop)", crossed_vlans

    def check_reachability(
        self,
        source_id: str,
        target_id: str,
        port: Optional[int] = None,
        protocol: str = "TCP",
        require_same_l2: bool = False,
    ) -> ReachabilityResult:
        self.refresh()
        if source_id not in self.devices:
            return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, reason="Dispositivo sorgente non trovato")
        if target_id not in self.devices:
            return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, reason="Dispositivo destinazione non trovato")

        src = self.devices[source_id]
        dst = self.devices[target_id]

        if source_id == target_id:
            if src.status == DeviceStatus.ISOLATED:
                return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, blocked_by=source_id, reason=f"{src.name} è isolato dal SOC")
            return ReachabilityResult(reachable=True, source_id=source_id, target_id=target_id, port=port, protocol=protocol, path=[source_id], hops=0, reason="Accesso locale")

        if src.status == DeviceStatus.ISOLATED:
            return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, blocked_by=source_id, reason=f"Sorgente {src.name} isolata dal SOC")
        if dst.status == DeviceStatus.ISOLATED:
            return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, blocked_by=target_id, reason=f"Destinazione {dst.name} isolata dal SOC")
        if dst.status == DeviceStatus.DOWN:
            return ReachabilityResult(reachable=False, source_id=source_id, target_id=target_id, port=port, protocol=protocol, blocked_by=target_id, reason=f"Destinazione {dst.name} offline (DOWN)")

        if not nx.has_path(self.graph, source_id, target_id):
            return ReachabilityResult(
                reachable=False,
                source_id=source_id,
                target_id=target_id,
                port=port,
                protocol=protocol,
                reason=f"Nessun collegamento fisico/logico attivo tra {src.name} e {dst.name}",
            )

        # Evaluate up to 5 shortest simple paths; if any path is allowed by routing & firewall, traffic flows
        last_block = (None, "Percorso bloccato", [src.vlan_id])
        checked = 0
        for path in nx.shortest_simple_paths(self.graph, source_id, target_id):
            checked += 1
            ok, blocked_by, reason, crossed_vlans = self._validate_path(path, port, protocol, require_same_l2)
            if ok:
                return ReachabilityResult(
                    reachable=True,
                    source_id=source_id,
                    target_id=target_id,
                    port=port,
                    protocol=protocol,
                    path=path,
                    hops=len(path) - 1,
                    reason=reason,
                    crossed_tenants=(src.tenant_id != dst.tenant_id),
                    crossed_vlans=crossed_vlans,
                )
            last_block = (blocked_by, reason, crossed_vlans)
            if checked >= 5:
                break

        return ReachabilityResult(
            reachable=False,
            source_id=source_id,
            target_id=target_id,
            port=port,
            protocol=protocol,
            blocked_by=last_block[0],
            reason=last_block[1],
            crossed_tenants=(src.tenant_id != dst.tenant_id),
            crossed_vlans=last_block[2],
        )

    def get_reachable_targets(
        self,
        source_id: str,
        ports: List[int],
        protocol: str = "TCP",
        require_same_l2: bool = False,
        target_categories: Optional[Set[str]] = None,
    ) -> List[Tuple[Device, ReachabilityResult]]:
        self.refresh()
        results: List[Tuple[Device, ReachabilityResult]] = []
        check_ports = ports if ports else [None]
        for dev in self.topology.devices:
            if dev.id == source_id or dev.device_type == "internet":
                continue
            if target_categories and dev.category.value not in target_categories:
                continue
            for p in check_ports:
                # If port specified, also check target has that service running (or is a network/endpoint device with implicit port)
                if p is not None and dev.services:
                    if not any(s.port == p and s.running for s in dev.services):
                        continue
                res = self.check_reachability(source_id, dev.id, port=p, protocol=protocol, require_same_l2=require_same_l2)
                if res.reachable:
                    results.append((dev, res))
                    break
        return results
