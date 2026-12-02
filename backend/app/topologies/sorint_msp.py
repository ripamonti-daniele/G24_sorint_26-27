"""
Preconfigured MSP Enterprise Topology inspired by Managed IT Services Provider architectures
(SORINT.lab Lab Model - 100% synthetic demonstration data, zero confidential information).
Includes all 12 zones, 10 VLANs, 34 devices, multi-tenant customer environments (Tenant Alpha & Beta),
routing tables, NGFW/WAF rules, Active Directory, Kubernetes/CI-CD, Hypervisor/VMs, Backup/DR & SOC.
"""
from app.models.schemas import (
    BusinessService,
    Device,
    DeviceCategory,
    DeviceProtections,
    FirewallRule,
    NetworkLink,
    RouteEntry,
    ServiceEntry,
    Topology,
    UserAccount,
    VlanConfig,
    Vulnerability,
    Severity,
)
from app.engines.defense_engine import default_defenses


def build_sorint_msp_topology(protected_preset: bool = False) -> Topology:
    vlans = [
        VlanConfig(vlan_id=10, name="Management & OOB", subnet="10.10.0.0/24", gateway="10.10.0.1", zone="Data Center"),
        VlanConfig(vlan_id=20, name="Corporate Users", subnet="10.20.0.0/24", gateway="10.20.0.1", zone="Corporate LAN"),
        VlanConfig(vlan_id=30, name="Application Servers", subnet="10.30.0.0/24", gateway="10.30.0.1", zone="Server Farm"),
        VlanConfig(vlan_id=40, name="Database & Core AD", subnet="10.40.0.0/24", gateway="10.40.0.1", zone="Active Directory"),
        VlanConfig(vlan_id=50, name="DMZ Public Services", subnet="10.50.0.0/24", gateway="10.50.0.1", zone="DMZ"),
        VlanConfig(vlan_id=60, name="Security Operations (SOC)", subnet="10.60.0.0/24", gateway="10.60.0.1", zone="SOC"),
        VlanConfig(vlan_id=70, name="Backup & Disaster Recovery", subnet="10.70.0.0/24", gateway="10.70.0.1", zone="Backup & DR"),
        VlanConfig(vlan_id=80, name="Guest Wi-Fi & IoT", subnet="10.80.0.0/24", gateway="10.80.0.1", zone="Corporate LAN", isolated=True),
        VlanConfig(vlan_id=100, name="Tenant Alpha (Retail Corp)", subnet="172.16.100.0/24", gateway="172.16.100.1", zone="Tenant Alpha", tenant_id="tenant-alpha", isolated=protected_preset),
        VlanConfig(vlan_id=200, name="Tenant Beta (FinTech SpA)", subnet="172.16.200.0/24", gateway="172.16.200.1", zone="Tenant Beta", tenant_id="tenant-beta", isolated=protected_preset),
    ]

    p_edr = protected_preset
    p_mfa = protected_preset
    p_pam = protected_preset
    p_waf = protected_preset
    p_imm = protected_preset

    ngfw_rules = [
        FirewallRule(id="FW-01", priority=10, action="allow", src_cidr="0.0.0.0/0", dst_cidr="10.50.0.0/24", protocol="TCP", port="80,443", description="Consenti HTTP/HTTPS verso DMZ"),
        FirewallRule(id="FW-02", priority=15, action="allow", src_cidr="0.0.0.0/0", dst_cidr="10.50.0.0/24", protocol="UDP", port="53,500", description="Consenti DNS/VPN perimetrale"),
        FirewallRule(id="FW-03", priority=20, action="allow", src_cidr="0.0.0.0/0", dst_cidr="172.16.100.0/24", protocol="TCP", port="80,443", description="Pubblicazione portale web Tenant Alpha"),
        FirewallRule(id="FW-04", priority=30, action="allow", src_cidr="10.0.0.0/8", dst_cidr="10.0.0.0/8", protocol="ANY", port="ANY", description="Traffico interno inter-zona (soggetto a segmentazione)"),
        FirewallRule(id="FW-05", priority=40, action="allow", src_cidr="10.10.0.0/24", dst_cidr="172.16.0.0/16", protocol="TCP", port="22,443,3389", description="Gestione MSP da VLAN Management/RMM verso Tenant"),
        FirewallRule(
            id="FW-06",
            priority=50,
            action="deny" if protected_preset else "allow",
            src_cidr="172.16.100.0/24",
            dst_cidr="10.10.0.0/24",
            protocol="TCP",
            port="443,22,3389,445",
            src_tenant="tenant-alpha",
            dst_tenant="sorint-core",
            description="Ritorno RMM da Tenant Alpha a Core MSP (bloccato in modalità protetta)",
        ),
        FirewallRule(
            id="FW-07",
            priority=55,
            action="deny" if protected_preset else "allow",
            src_cidr="172.16.100.0/24",
            dst_cidr="172.16.200.0/24",
            protocol="ANY",
            port="ANY",
            src_tenant="tenant-alpha",
            dst_tenant="tenant-beta",
            description="Isolamento diretto tra Tenant Alpha e Tenant Beta",
        ),
        FirewallRule(id="FW-99", priority=999, action="deny", src_cidr="0.0.0.0/0", dst_cidr="10.0.0.0/8", protocol="ANY", port="ANY", description="Default Deny Inbound da Internet verso rete interna"),
    ]

    core_routes = [
        RouteEntry(destination="10.10.0.0/24", next_hop="sw-l3-core", interface="vlan10"),
        RouteEntry(destination="10.20.0.0/24", next_hop="sw-l2-corp", interface="vlan20"),
        RouteEntry(destination="10.30.0.0/24", next_hop="sw-l3-dc", interface="vlan30"),
        RouteEntry(destination="10.40.0.0/24", next_hop="sw-l3-dc", interface="vlan40"),
        RouteEntry(destination="10.50.0.0/24", next_hop="ngfw-01", interface="vlan50"),
        RouteEntry(destination="10.60.0.0/24", next_hop="sw-l3-core", interface="vlan60"),
        RouteEntry(destination="10.70.0.0/24", next_hop="sw-l3-dc", interface="vlan70"),
        RouteEntry(destination="10.80.0.0/24", next_hop="ap-guest", interface="vlan80"),
        RouteEntry(destination="172.16.100.0/24", next_hop="ngfw-01", interface="vlan100"),
        RouteEntry(destination="172.16.200.0/24", next_hop="ngfw-01", interface="vlan200"),
        RouteEntry(destination="0.0.0.0/0", next_hop="ngfw-01", interface="wan0"),
    ]

    devices = [
        # 1. INTERNET
        Device(
            id="internet", name="Internet / WAN", device_type="internet", category=DeviceCategory.EXTERNAL,
            zone="Internet", tenant_id="external", os="External BGP", ip="203.0.113.10", subnet="203.0.113.0/24",
            vlan_id=0, x=40, y=320, recovery_hours=0.0,
        ),

        # 2. SECURITY PERIMETER
        Device(
            id="ngfw-01", name="Perimeter NGFW (Palo Alto)", device_type="ngfw", category=DeviceCategory.NETWORK,
            zone="Perimetro", os="PAN-OS 11.1", ip="10.50.0.1", subnet="10.50.0.0/24", gateway="203.0.113.1", vlan_id=50,
            firewall_rules=ngfw_rules, routes=core_routes,
            services=[ServiceEntry(name="HTTPS-Mgmt", port=443), ServiceEntry(name="IPSec", port=500, protocol="UDP")],
            protections=DeviceProtections(firewall_enabled=True, ips_enabled=protected_preset, ids_enabled=True, patched=protected_preset),
            x=210, y=320, recovery_hours=3.0,
        ),
        Device(
            id="waf-01", name="Enterprise WAF / LB", device_type="waf", category=DeviceCategory.NETWORK,
            zone="Perimetro", os="F5 Advanced WAF", ip="10.50.0.5", subnet="10.50.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="HTTP", port=80)],
            protections=DeviceProtections(waf_enabled=p_waf, firewall_enabled=True, patched=protected_preset),
            x=370, y=140, recovery_hours=2.0,
        ),
        Device(
            id="vpn-gw", name="SSL/IPSec VPN Gateway", device_type="vpn_gateway", category=DeviceCategory.NETWORK,
            zone="Perimetro", os="FortiGate VPN", ip="10.50.0.6", subnet="10.50.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="HTTPS-VPN", port=443, vulnerable=not protected_preset, cve="CVE-2024-21762"), ServiceEntry(name="IKEv2", port=500, protocol="UDP")],
            users=[UserAccount(username="vpn_ops", role="standard", mfa_enabled=p_mfa, password_strength="weak" if not protected_preset else "strong")],
            vulnerabilities=[] if protected_preset else [Vulnerability(id="V-VPN-1", name="VPN SSL Auth Bypass / Spraying Risk", cve="CVE-2024-21762", severity=Severity.CRITICAL, service="HTTPS-VPN", port=443)],
            protections=DeviceProtections(mfa=p_mfa, patched=protected_preset, ips_enabled=protected_preset),
            x=370, y=460, recovery_hours=3.0,
        ),

        # 3. DMZ (VLAN 50)
        Device(
            id="web-dmz", name="Web Portal DMZ", device_type="web_server", category=DeviceCategory.SERVER,
            zone="DMZ", os="Ubuntu 24.04 / NGINX", ip="10.50.0.10", subnet="10.50.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="HTTPS", port=443, vulnerable=not protected_preset), ServiceEntry(name="HTTP", port=80), ServiceEntry(name="SSH", port=22)],
            vulnerabilities=[] if protected_preset else [Vulnerability(id="V-WEB-1", name="SQLi / SSRF su portale clienti", cve="CVE-2024-30941", severity=Severity.HIGH, service="HTTPS", port=443)],
            protections=DeviceProtections(edr=p_edr, waf_enabled=p_waf, patched=protected_preset),
            depends_on=["srv-app", "srv-db"], data_records=45000, recovery_hours=5.0, x=550, y=100,
        ),
        Device(
            id="srv-mail", name="Mail Gateway", device_type="mail_server", category=DeviceCategory.SERVER,
            zone="DMZ", os="Exchange / Postfix", ip="10.50.0.20", subnet="10.50.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="SMTP", port=25), ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(edr=p_edr, mfa=p_mfa, patched=protected_preset),
            data_records=120000, recovery_hours=6.0, x=550, y=200,
        ),
        Device(
            id="srv-dns", name="Enterprise DNS Server", device_type="dns_server", category=DeviceCategory.SERVER,
            zone="DMZ", os="Linux BIND 9.18", ip="10.50.0.53", subnet="10.50.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="DNS-UDP", port=53, protocol="UDP"), ServiceEntry(name="DNS-TCP", port=53, protocol="TCP")],
            protections=DeviceProtections(dns_security=protected_preset, patched=protected_preset),
            recovery_hours=3.0, x=550, y=290,
        ),

        # CORE NETWORKING
        Device(
            id="sw-l3-core", name="Core Switch L3", device_type="switch_l3", category=DeviceCategory.NETWORK,
            zone="Data Center", os="Arista EOS 4.30", ip="10.10.0.1", subnet="10.10.0.0/24", gateway="10.50.0.1", vlan_id=10,
            routes=core_routes, allowed_vlans=[10, 20, 30, 40, 50, 60, 70, 80, 100, 200],
            services=[ServiceEntry(name="SSH", port=22)],
            protections=DeviceProtections(patched=protected_preset, nac_compliant=protected_preset),
            x=430, y=320, recovery_hours=3.0,
        ),
        Device(
            id="ips-core", name="Internal IPS / NDR Sensor", device_type="ips", category=DeviceCategory.NETWORK,
            zone="SOC", os="Snort 3 Inline", ip="10.60.0.2", subnet="10.60.0.0/24", gateway="10.60.0.1", vlan_id=60,
            protections=DeviceProtections(ips_enabled=protected_preset, ids_enabled=True),
            x=640, y=380, recovery_hours=2.0,
        ),

        # 4. CORPORATE LAN (VLAN 20 & 80)
        Device(
            id="sw-l2-corp", name="Switch L2 Corporate LAN", device_type="switch_l2", category=DeviceCategory.NETWORK,
            zone="Corporate LAN", os="Cisco Catalyst L2", ip="10.20.0.2", subnet="10.20.0.0/24", gateway="10.20.0.1", vlan_id=20,
            allowed_vlans=[20, 80],
            protections=DeviceProtections(nac_compliant=protected_preset),
            x=570, y=520, recovery_hours=2.0,
        ),
        Device(
            id="pc-corp-01", name="PC Corporate Finance", device_type="desktop_pc", category=DeviceCategory.ENDPOINT,
            zone="Corporate LAN", os="Windows 11 Enterprise", ip="10.20.0.15", subnet="10.20.0.0/24", gateway="10.20.0.1", dns_server="10.50.0.53", vlan_id=20,
            services=[ServiceEntry(name="SMB", port=445), ServiceEntry(name="RDP", port=3389)],
            users=[UserAccount(username="m.rossi", role="standard", mfa_enabled=p_mfa)],
            protections=DeviceProtections(edr=p_edr, patched=protected_preset, zero_trust_agent=protected_preset),
            data_records=2500, recovery_hours=2.5, x=430, y=640,
        ),
        Device(
            id="laptop-dev", name="DevOps Engineer Laptop", device_type="laptop", category=DeviceCategory.ENDPOINT,
            zone="Corporate LAN", os="Ubuntu 24.04 / macOS", ip="10.20.0.25", subnet="10.20.0.0/24", gateway="10.20.0.1", dns_server="10.50.0.53", vlan_id=20,
            services=[ServiceEntry(name="SSH", port=22), ServiceEntry(name="SMB", port=445)],
            users=[UserAccount(username="l.bianchi_dev", role="local_admin", privileged=True, mfa_enabled=p_mfa)],
            protections=DeviceProtections(edr=p_edr, patched=protected_preset),
            data_records=1500, recovery_hours=2.5, x=570, y=660,
        ),
        Device(
            id="ws-admin", name="Admin Workstation (IT Ops)", device_type="workstation", category=DeviceCategory.ENDPOINT,
            zone="Corporate LAN", os="Windows 11 PAW", ip="10.10.0.15", subnet="10.10.0.0/24", gateway="10.10.0.1", dns_server="10.50.0.53", vlan_id=10,
            services=[ServiceEntry(name="SMB", port=445), ServiceEntry(name="RDP", port=3389), ServiceEntry(name="WinRM", port=5985)],
            users=[UserAccount(username="adm_sorint_ops", role="domain_admin", privileged=True, mfa_enabled=p_mfa)],
            protections=DeviceProtections(edr=p_edr, pam_enforced=p_pam, mfa=p_mfa, patched=protected_preset),
            data_records=5000, recovery_hours=4.0, x=710, y=560,
        ),
        Device(
            id="ap-guest", name="Wi-Fi Guest AP (VLAN 80)", device_type="access_point", category=DeviceCategory.NETWORK,
            zone="Corporate LAN", os="ArubaOS 8.11", ip="10.80.0.2", subnet="10.80.0.0/24", gateway="10.80.0.1", vlan_id=80,
            protections=DeviceProtections(nac_compliant=protected_preset),
            x=300, y=620, recovery_hours=1.5,
        ),

        # 5. ACTIVE DIRECTORY & CORE IDENTITY (VLAN 40)
        Device(
            id="sw-l3-dc", name="Data Center Fabric Switch L3", device_type="switch_l3", category=DeviceCategory.NETWORK,
            zone="Data Center", os="Cisco Nexus NX-OS", ip="10.30.0.1", subnet="10.30.0.0/24", gateway="10.10.0.1", vlan_id=30,
            routes=core_routes, allowed_vlans=[10, 30, 40, 60, 70],
            x=820, y=320, recovery_hours=3.0,
        ),
        Device(
            id="dc-01", name="Primary Domain Controller (AD)", device_type="domain_controller", category=DeviceCategory.SERVER,
            zone="Active Directory", os="Windows Server 2022 AD DS", ip="10.40.0.10", subnet="10.40.0.0/24", gateway="10.40.0.1", vlan_id=40,
            services=[
                ServiceEntry(name="Kerberos", port=88), ServiceEntry(name="RPC", port=135),
                ServiceEntry(name="LDAP", port=389), ServiceEntry(name="LDAPS", port=636),
                ServiceEntry(name="SMB", port=445), ServiceEntry(name="NTP", port=123, protocol="UDP"),
            ],
            users=[
                UserAccount(username="svc_sql_spn", role="service_account", privileged=True, kerberoastable=not protected_preset, password_strength="weak" if not protected_preset else "strong"),
                UserAccount(username="svc_legacy_asrep", role="service_account", asrep_roastable=not protected_preset),
                UserAccount(username="krbtgt", role="domain_admin", privileged=True),
            ],
            vulnerabilities=[] if protected_preset else [Vulnerability(id="V-AD-1", name="SPN RC4 Kerberoastable & ACL Delegation", severity=Severity.HIGH, service="Kerberos", port=88)],
            protections=DeviceProtections(edr=p_edr, pam_enforced=p_pam, mfa=p_mfa, patched=protected_preset),
            data_records=85000, recovery_hours=10.0, x=990, y=120,
        ),

        # 6. DATA CENTER & SERVER FARM (VLAN 10, 30, 40)
        Device(
            id="srv-rmm", name="MSP RMM / Bastion Server", device_type="rmm_bastion", category=DeviceCategory.SERVER,
            zone="Data Center", os="RHEL 9 Hardened Bastion", ip="10.10.0.50", subnet="10.10.0.0/24", gateway="10.10.0.1", vlan_id=10,
            services=[ServiceEntry(name="SSH", port=22), ServiceEntry(name="HTTPS-RMM", port=443), ServiceEntry(name="RDP", port=3389), ServiceEntry(name="SMB", port=445)],
            users=[UserAccount(username="msp_rmm_admin", role="domain_admin", privileged=True, mfa_enabled=p_mfa)],
            protections=DeviceProtections(edr=p_edr, pam_enforced=p_pam, mfa=p_mfa, zero_trust_agent=protected_preset, patched=protected_preset),
            data_records=15000, recovery_hours=5.0, x=790, y=130,
        ),
        Device(
            id="srv-app", name="ERP / Core Application Server", device_type="app_server", category=DeviceCategory.SERVER,
            zone="Server Farm", os="RHEL 9 / JVM Enterprise", ip="10.30.0.20", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            services=[ServiceEntry(name="App-HTTP", port=8080, vulnerable=not protected_preset), ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="SSH", port=22), ServiceEntry(name="SMB", port=445)],
            depends_on=["srv-db", "dc-01"],
            protections=DeviceProtections(edr=p_edr, patched=protected_preset),
            data_records=95000, recovery_hours=6.0, x=1010, y=240,
        ),
        Device(
            id="srv-file", name="Enterprise File Server", device_type="file_server", category=DeviceCategory.SERVER,
            zone="Server Farm", os="Windows Server 2022 SMB", ip="10.30.0.30", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            services=[ServiceEntry(name="SMB", port=445), ServiceEntry(name="WinRM", port=5985)],
            depends_on=["dc-01"],
            protections=DeviceProtections(edr=p_edr, backup_enabled=True, patched=protected_preset),
            data_records=250000, recovery_hours=7.0, x=1010, y=340,
        ),
        Device(
            id="srv-db", name="Core Database Server (PostgreSQL)", device_type="database_server", category=DeviceCategory.SERVER,
            zone="Server Farm", os="RHEL 9 / PostgreSQL 16", ip="10.40.0.20", subnet="10.40.0.0/24", gateway="10.40.0.1", vlan_id=40,
            services=[ServiceEntry(name="PostgreSQL", port=5432), ServiceEntry(name="SSH", port=22)],
            protections=DeviceProtections(edr=p_edr, backup_enabled=True, immutable_backup=p_imm, patched=protected_preset),
            data_records=1200000, recovery_hours=10.0, x=1190, y=230,
        ),
        Device(
            id="hv-01", name="Hypervisor Cluster (ESXi 8)", device_type="hypervisor", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Data Center", os="VMware ESXi 8.0", ip="10.10.0.20", subnet="10.10.0.0/24", gateway="10.10.0.1", vlan_id=10,
            services=[ServiceEntry(name="HTTPS-Mgmt", port=443), ServiceEntry(name="SSH", port=22), ServiceEntry(name="IPMI", port=623, protocol="UDP")],
            protections=DeviceProtections(pam_enforced=p_pam, mfa=p_mfa, patched=protected_preset),
            recovery_hours=12.0, x=1010, y=450,
        ),
        Device(
            id="vm-billing", name="VM Billing & ITSM", device_type="virtual_machine", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Data Center", os="Ubuntu 24.04 VM", ip="10.30.0.41", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            hosted_on="hv-01", depends_on=["hv-01", "srv-db"],
            services=[ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="SSH", port=22)],
            protections=DeviceProtections(edr=p_edr, patched=protected_preset),
            data_records=180000, recovery_hours=4.0, x=1190, y=430,
        ),
        Device(
            id="san-01", name="Enterprise Storage Array (SAN)", device_type="storage_array", category=DeviceCategory.STORAGE_BACKUP,
            zone="Data Center", os="Pure Storage Purity", ip="10.10.0.30", subnet="10.10.0.0/24", gateway="10.10.0.1", vlan_id=10,
            services=[ServiceEntry(name="HTTPS-Mgmt", port=443), ServiceEntry(name="iSCSI", port=3260)],
            protections=DeviceProtections(pam_enforced=p_pam, immutable_backup=p_imm),
            data_records=2000000, recovery_hours=11.0, x=1190, y=520,
        ),

        # 7 & 8. CLOUD INFRASTRUCTURE + KUBERNETES & DEVOPS
        Device(
            id="srv-cicd", name="CI/CD Pipeline (GitLab Runner)", device_type="cicd_server", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Kubernetes & DevOps", os="RHEL 9 / GitLab CI", ip="10.30.0.60", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            services=[ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="SSH", port=22)],
            protections=DeviceProtections(mfa=p_mfa, edr=p_edr, patched=protected_preset),
            recovery_hours=5.0, x=830, y=640,
        ),
        Device(
            id="k8s-reg", name="Harbor Container Registry", device_type="container_registry", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Kubernetes & DevOps", os="Harbor Enterprise", ip="10.30.0.61", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            services=[ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(mfa=p_mfa, patched=protected_preset),
            recovery_hours=4.0, x=1010, y=640,
        ),
        Device(
            id="k8s-prod", name="Kubernetes Prod Cluster", device_type="kubernetes_cluster", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Kubernetes & DevOps", os="OpenShift / K8s 1.30", ip="10.30.0.70", subnet="10.30.0.0/24", gateway="10.30.0.1", vlan_id=30,
            services=[ServiceEntry(name="K8s-API", port=6443), ServiceEntry(name="Kubelet", port=10250), ServiceEntry(name="Ingress", port=443)],
            depends_on=["k8s-reg", "cloud-db"],
            protections=DeviceProtections(edr=p_edr, zero_trust_agent=protected_preset, patched=protected_preset),
            data_records=310000, recovery_hours=8.0, x=1190, y=640,
        ),
        Device(
            id="cloud-vnet", name="Multi-Cloud VPC / API GW", device_type="cloud_vnet", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Cloud Infrastructure", os="Hybrid Cloud VPC", ip="10.90.0.1", subnet="10.90.0.0/24", gateway="10.50.0.1", vlan_id=50,
            services=[ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(waf_enabled=p_waf, zero_trust_agent=protected_preset),
            x=1360, y=540, recovery_hours=3.0,
        ),
        Device(
            id="cloud-storage", name="Cloud Storage Bucket (S3)", device_type="cloud_storage", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Cloud Infrastructure", os="S3 Object Storage", ip="10.90.0.10", subnet="10.90.0.0/24", gateway="10.90.0.1", vlan_id=50,
            services=[ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(immutable_backup=p_imm, zero_trust_agent=protected_preset),
            data_records=500000, recovery_hours=3.0, x=1360, y=650,
        ),
        Device(
            id="cloud-db", name="Cloud Managed Database", device_type="cloud_database", category=DeviceCategory.VIRTUALIZATION_CLOUD,
            zone="Cloud Infrastructure", os="Managed PostgreSQL", ip="10.90.0.20", subnet="10.90.0.0/24", gateway="10.90.0.1", vlan_id=50,
            services=[ServiceEntry(name="PostgreSQL", port=5432), ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(backup_enabled=True, immutable_backup=p_imm),
            data_records=620000, recovery_hours=6.0, x=1360, y=430,
        ),

        # 9. BACKUP & DISASTER RECOVERY (VLAN 70)
        Device(
            id="srv-backup", name="Backup Server (Veeam)", device_type="backup_server", category=DeviceCategory.STORAGE_BACKUP,
            zone="Backup & DR", os="Veeam Linux Hardened", ip="10.70.0.10", subnet="10.70.0.0/24", gateway="10.70.0.1", vlan_id=70,
            services=[ServiceEntry(name="Backup-API", port=9419), ServiceEntry(name="SSH", port=22), ServiceEntry(name="SMB", port=445)],
            protections=DeviceProtections(edr=p_edr, mfa=p_mfa, pam_enforced=p_pam, immutable_backup=p_imm),
            recovery_hours=8.0, x=1190, y=100,
        ),
        Device(
            id="vault-imm", name="Immutable Backup Vault (WORM)", device_type="immutable_backup", category=DeviceCategory.STORAGE_BACKUP,
            zone="Backup & DR", os="Object Lock WORM Vault", ip="10.70.0.20", subnet="10.70.0.0/24", gateway="10.70.0.1", vlan_id=70,
            services=[ServiceEntry(name="S3-ObjectLock", port=443)],
            protections=DeviceProtections(immutable_backup=True, pam_enforced=True),
            recovery_hours=4.0, x=1360, y=100,
        ),
        Device(
            id="dr-site", name="Disaster Recovery Site", device_type="dr_site", category=DeviceCategory.STORAGE_BACKUP,
            zone="Backup & DR", os="Warm Standby DR", ip="10.70.0.30", subnet="10.70.0.0/24", gateway="10.70.0.1", vlan_id=70,
            services=[ServiceEntry(name="Replication", port=443)],
            protections=DeviceProtections(immutable_backup=p_imm, firewall_enabled=True),
            recovery_hours=3.0, x=1360, y=210,
        ),

        # 10. SOC (VLAN 60)
        Device(
            id="srv-siem", name="SOC SIEM Server (Splunk/Elastic)", device_type="siem_server", category=DeviceCategory.SERVER,
            zone="SOC", os="Elastic Security / Splunk", ip="10.60.0.10", subnet="10.60.0.0/24", gateway="10.60.0.1", vlan_id=60,
            services=[ServiceEntry(name="Syslog", port=514, protocol="UDP"), ServiceEntry(name="HTTPS-UI", port=8443)],
            protections=DeviceProtections(edr=True, mfa=True, pam_enforced=True, patched=True),
            recovery_hours=6.0, x=790, y=490,
        ),
        Device(
            id="srv-edr", name="EDR Management Console", device_type="edr_server", category=DeviceCategory.SERVER,
            zone="SOC", os="Defender / CrowdStrike Mgmt", ip="10.60.0.11", subnet="10.60.0.0/24", gateway="10.60.0.1", vlan_id=60,
            services=[ServiceEntry(name="EDR-Agent", port=443)],
            protections=DeviceProtections(edr=True, mfa=True, pam_enforced=True, patched=True),
            recovery_hours=5.0, x=890, y=560,
        ),

        # 11. MULTI-TENANT CUSTOMER ENVIRONMENTS (VLAN 100 & 200)
        Device(
            id="ta-web", name="[Tenant Alpha] E-Commerce Web", device_type="web_server", category=DeviceCategory.SERVER,
            zone="Tenant Alpha", tenant_id="tenant-alpha", os="Ubuntu 22.04 / Apache", ip="172.16.100.10", subnet="172.16.100.0/24", gateway="172.16.100.1", vlan_id=100,
            services=[ServiceEntry(name="HTTPS", port=443, vulnerable=not protected_preset), ServiceEntry(name="HTTP", port=80), ServiceEntry(name="SSH", port=22)],
            vulnerabilities=[] if protected_preset else [Vulnerability(id="V-TA-1", name="RCE su plugin e-commerce cliente", cve="CVE-2024-4577", severity=Severity.CRITICAL, service="HTTPS", port=443)],
            protections=DeviceProtections(edr=p_edr, waf_enabled=p_waf, patched=protected_preset),
            data_records=90000, recovery_hours=5.0, x=210, y=100,
        ),
        Device(
            id="ta-app", name="[Tenant Alpha] Managed ERP", device_type="app_server", category=DeviceCategory.SERVER,
            zone="Tenant Alpha", tenant_id="tenant-alpha", os="Windows Server 2019", ip="172.16.100.20", subnet="172.16.100.0/24", gateway="172.16.100.1", vlan_id=100,
            services=[ServiceEntry(name="HTTPS", port=443), ServiceEntry(name="RDP", port=3389), ServiceEntry(name="SMB", port=445)],
            protections=DeviceProtections(edr=p_edr, patched=protected_preset),
            data_records=140000, recovery_hours=7.0, x=40, y=100,
        ),
        Device(
            id="tb-db", name="[Tenant Beta] FinTech Core DB", device_type="database_server", category=DeviceCategory.SERVER,
            zone="Tenant Beta", tenant_id="tenant-beta", os="RHEL 9 / Oracle-PG", ip="172.16.200.20", subnet="172.16.200.0/24", gateway="172.16.200.1", vlan_id=200,
            services=[ServiceEntry(name="PostgreSQL", port=5432), ServiceEntry(name="SSH", port=22), ServiceEntry(name="HTTPS", port=443)],
            protections=DeviceProtections(edr=p_edr, pam_enforced=p_pam, immutable_backup=p_imm, patched=protected_preset),
            data_records=850000, recovery_hours=10.0, x=40, y=520,
        ),
    ]

    links = [
        NetworkLink(id="L01", source="internet", target="ngfw-01", link_type="wan", bandwidth_mbps=10000),
        NetworkLink(id="L02", source="ngfw-01", target="waf-01", link_type="fiber", vlan_ids=[50]),
        NetworkLink(id="L03", source="ngfw-01", target="vpn-gw", link_type="fiber", vlan_ids=[50]),
        NetworkLink(id="L04", source="ngfw-01", target="sw-l3-core", link_type="trunk", bandwidth_mbps=10000, vlan_ids=[10, 20, 30, 40, 50, 60, 70, 80, 100, 200]),
        NetworkLink(id="L05", source="waf-01", target="web-dmz", link_type="ethernet", vlan_ids=[50]),
        NetworkLink(id="L06", source="ngfw-01", target="srv-mail", link_type="ethernet", vlan_ids=[50]),
        NetworkLink(id="L07", source="ngfw-01", target="srv-dns", link_type="ethernet", vlan_ids=[50]),
        NetworkLink(id="L08", source="vpn-gw", target="sw-l3-core", link_type="vpn", vlan_ids=[10, 20]),
        NetworkLink(id="L09", source="sw-l3-core", target="sw-l2-corp", link_type="trunk", vlan_ids=[20, 80]),
        NetworkLink(id="L10", source="sw-l2-corp", target="pc-corp-01", link_type="ethernet", vlan_ids=[20]),
        NetworkLink(id="L11", source="sw-l2-corp", target="laptop-dev", link_type="ethernet", vlan_ids=[20]),
        NetworkLink(id="L12", source="sw-l2-corp", target="ap-guest", link_type="ethernet", vlan_ids=[80]),
        NetworkLink(id="L13", source="sw-l3-core", target="ws-admin", link_type="ethernet", vlan_ids=[10]),
        NetworkLink(id="L14", source="sw-l3-core", target="srv-rmm", link_type="ethernet", vlan_ids=[10]),
        NetworkLink(id="L15", source="sw-l3-core", target="ips-core", link_type="fiber", bandwidth_mbps=10000, vlan_ids=[10, 30, 40, 60, 70]),
        NetworkLink(id="L16", source="ips-core", target="sw-l3-dc", link_type="fiber", bandwidth_mbps=10000, vlan_ids=[10, 30, 40, 70]),
        NetworkLink(id="L17", source="ips-core", target="srv-siem", link_type="ethernet", vlan_ids=[60]),
        NetworkLink(id="L18", source="ips-core", target="srv-edr", link_type="ethernet", vlan_ids=[60]),
        NetworkLink(id="L19", source="sw-l3-dc", target="dc-01", link_type="fiber", vlan_ids=[40]),
        NetworkLink(id="L20", source="sw-l3-dc", target="srv-app", link_type="fiber", vlan_ids=[30]),
        NetworkLink(id="L21", source="sw-l3-dc", target="srv-file", link_type="fiber", vlan_ids=[30]),
        NetworkLink(id="L22", source="sw-l3-dc", target="srv-db", link_type="fiber", vlan_ids=[40]),
        NetworkLink(id="L23", source="sw-l3-dc", target="hv-01", link_type="fiber", vlan_ids=[10, 30]),
        NetworkLink(id="L24", source="hv-01", target="vm-billing", link_type="ethernet", vlan_ids=[30]),
        NetworkLink(id="L25", source="hv-01", target="san-01", link_type="fiber", vlan_ids=[10]),
        NetworkLink(id="L26", source="sw-l3-dc", target="srv-cicd", link_type="ethernet", vlan_ids=[30]),
        NetworkLink(id="L27", source="srv-cicd", target="k8s-reg", link_type="ethernet", vlan_ids=[30]),
        NetworkLink(id="L28", source="k8s-reg", target="k8s-prod", link_type="fiber", vlan_ids=[30]),
        NetworkLink(id="L29", source="k8s-prod", target="cloud-vnet", link_type="cloud", vlan_ids=[50]),
        NetworkLink(id="L30", source="cloud-vnet", target="cloud-storage", link_type="cloud", vlan_ids=[50]),
        NetworkLink(id="L31", source="cloud-vnet", target="cloud-db", link_type="cloud", vlan_ids=[50]),
        NetworkLink(id="L32", source="sw-l3-dc", target="srv-backup", link_type="fiber", vlan_ids=[70]),
        NetworkLink(id="L33", source="srv-backup", target="vault-imm", link_type="fiber", vlan_ids=[70]),
        NetworkLink(id="L34", source="srv-backup", target="dr-site", link_type="wan", vlan_ids=[70]),
        # Multi-tenant managed links through NGFW
        NetworkLink(id="L35", source="ngfw-01", target="ta-web", link_type="vpn", vlan_ids=[100]),
        NetworkLink(id="L36", source="ta-web", target="ta-app", link_type="ethernet", vlan_ids=[100]),
        NetworkLink(id="L37", source="ngfw-01", target="tb-db", link_type="vpn", vlan_ids=[200]),
    ]

    business_services = [
        BusinessService(id="svc-portal", name="Portale Clienti & Web Services", tenant_id="sorint-core", required_devices=["ngfw-01", "waf-01", "web-dmz", "srv-app", "srv-db"], hourly_cost_eur=2400, rto_hours=4, criticality=Severity.CRITICAL),
        BusinessService(id="svc-managed-ops", name="Managed IT Operations & RMM", tenant_id="sorint-core", required_devices=["dc-01", "srv-rmm", "hv-01", "vm-billing"], hourly_cost_eur=3500, rto_hours=6, criticality=Severity.CRITICAL),
        BusinessService(id="svc-k8s-cloud", name="Piattaforma Hybrid Cloud & Kubernetes", tenant_id="sorint-core", required_devices=["k8s-prod", "k8s-reg", "cloud-vnet", "cloud-db"], hourly_cost_eur=2800, rto_hours=4, criticality=Severity.HIGH),
        BusinessService(id="svc-corp-collab", name="File Sharing, Posta & Active Directory", tenant_id="sorint-core", required_devices=["dc-01", "srv-file", "srv-mail", "srv-dns"], hourly_cost_eur=1400, rto_hours=8, criticality=Severity.HIGH),
        BusinessService(id="svc-tenant-alpha", name="[Tenant Alpha] Retail E-Commerce & ERP", tenant_id="tenant-alpha", required_devices=["ta-web", "ta-app"], hourly_cost_eur=1900, rto_hours=4, criticality=Severity.HIGH),
        BusinessService(id="svc-tenant-beta", name="[Tenant Beta] FinTech Core Database", tenant_id="tenant-beta", required_devices=["tb-db"], hourly_cost_eur=4200, rto_hours=2, criticality=Severity.CRITICAL),
    ]

    return Topology(
        id="sorint-msp-protected" if protected_preset else "sorint-msp-default",
        name="SORINT.lab MSP Reference Architecture (Hardened)" if protected_preset else "SORINT.lab MSP Reference Architecture (Lab Baseline)",
        description="Modello didattico multi-tenant ispirato a un Managed IT Services Provider (12 zone, 10 VLAN, AD, Kubernetes, Hybrid Cloud, Backup/DR, SOC e 2 Tenant Clienti). Tutti i dati sono di laboratorio.",
        is_preset=True,
        tenants=["sorint-core", "tenant-alpha", "tenant-beta"],
        vlans=vlans,
        devices=devices,
        links=links,
        business_services=business_services,
        defenses=default_defenses(protected_preset=protected_preset),
    )
