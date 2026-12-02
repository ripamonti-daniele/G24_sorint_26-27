"""
Comprehensive Enterprise Cyber Attack Catalog (89 Attacks across 6 Categories)
& 8 Prebuilt Multi-Stage Attack Chains.
100% safe declarative logic models - zero real malware or exploit payloads.
"""
from typing import Dict, List
from app.models.schemas import AttackChain, AttackChainStep, AttackDefinition, AttackPhase


def _mk(
    id: str,
    name: str,
    category: str,
    difficulty: str,
    description: str,
    target_types: List[str],
    entry_point_types: List[str],
    prerequisites: List[str],
    required_conditions: List[str],
    required_ports: List[int],
    required_protocol: str,
    mitre: List[str],
    propagation_mode: str,
    impact_type: str,
    base_impact: int,
    iocs: List[str],
    countermeasures: List[str],
    detection_sources: List[str],
    blocked_by: List[str],
    requires_same_l2: bool = False,
    requires_ad: bool = False,
    requires_vuln_keyword: str | None = None,
    phases: List[tuple] | None = None,
) -> AttackDefinition:
    default_phases = phases or [
        (1, "Ricognizione e validazione bersaglio", "Discovery", mitre[0] if mitre else "T1046", f"Verifica raggiungibilità e prerequisiti tecnici per {name}."),
        (2, "Accesso / Esecuzione tecnica", "Execution", mitre[min(1, len(mitre)-1)] if mitre else "T1059", f"Sfruttamento controllato della condizione vulnerabile su bersaglio."),
        (3, "Impatto e propagazione controllata", "Impact", mitre[-1] if mitre else "T1486", f"Valutazione propagazione e conseguenze operative sui servizi dipendenti."),
    ]
    return AttackDefinition(
        id=id,
        name=name,
        category=category,
        difficulty=difficulty,
        description=description,
        target_types=target_types,
        entry_point_types=entry_point_types,
        prerequisites=prerequisites,
        required_conditions=required_conditions,
        required_ports=required_ports,
        required_protocol=required_protocol,
        requires_same_l2=requires_same_l2,
        requires_ad=requires_ad,
        requires_vuln_keyword=requires_vuln_keyword,
        phases=[AttackPhase(step=s, name=n, tactic=t, mitre_id=m, description=d) for s, n, t, m, d in default_phases],
        propagation_mode=propagation_mode,
        impact_type=impact_type,
        base_impact_score=base_impact,
        iocs=iocs,
        mitre_techniques=mitre,
        countermeasures=countermeasures,
        detection_sources=detection_sources,
        blocked_by_defenses=blocked_by,
    )


ALL_EP_SRV = ["desktop_pc", "laptop", "workstation", "windows_server", "linux_server", "file_server", "app_server", "web_server", "database_server", "domain_controller", "virtual_machine", "mail_server", "backup_server", "rmm_bastion"]
WIN_HOSTS = ["desktop_pc", "laptop", "workstation", "windows_server", "file_server", "domain_controller", "backup_server"]
SERVERS = ["windows_server", "linux_server", "web_server", "app_server", "database_server", "file_server", "mail_server", "domain_controller", "backup_server", "rmm_bastion", "virtual_machine"]
NET_DEVS = ["router", "switch_l2", "switch_l3", "firewall", "ngfw", "load_balancer", "reverse_proxy", "dns_server", "dns_appliance", "dhcp_server", "dhcp_appliance", "access_point", "vpn_gateway"]
WEB_TARGETS = ["web_server", "app_server", "reverse_proxy", "api_gateway", "load_balancer", "mail_server", "cicd_server"]
CLOUD_K8S = ["kubernetes_cluster", "docker_host", "container", "container_registry", "cloud_vnet", "cloud_storage", "cloud_database", "api_gateway", "cicd_server"]
INFRA_VIRT = ["hypervisor", "virtual_machine", "nas", "san", "storage_array", "backup_server", "backup_repository", "immutable_backup", "dr_site", "domain_controller"]


ATTACK_CATALOG: List[AttackDefinition] = [
    # =========================================================================
    # 6.1 MALWARE (18)
    # =========================================================================
    _mk(
        "ransomware", "Ransomware Enterprise (Lateral Encryption)", "Malware", "Avanzato",
        "Malware crittografico con movimento laterale SMB/WinRM, tentativo di eliminazione shadow copy e targeting dei repository di backup raggiungibili.",
        ALL_EP_SRV + ["nas", "backup_repository"], ["desktop_pc", "laptop", "workstation", "vpn_gateway", "rmm_bastion", "windows_server"],
        ["Accesso iniziale su endpoint o server", "Condivisioni SMB/RDP raggiungibili per propagazione"],
        ["Assenza di EDR bloccante", "Segmentazione assente o permissiva su porta 445/3389"],
        [445, 3389, 5985], "TCP", ["T1486", "T1021.002", "T1490"], "lateral_smb", "encrypt", 95,
        ["Modifica massiva estensioni file (.locked)", "Comando vssadmin delete shadows", "Picco connessioni SMB 445 verso più subnet"],
        ["EDR in modalità block", "Network Segmentation VLAN", "Backup Immutabili (WORM)", "PAM & Least Privilege"],
        ["EDR", "SIEM", "NDR", "IPS"], ["edr", "network_segmentation", "immutable_backup", "zero_trust"],
        phases=[
            (1, "Esecuzione Payload su Patient Zero", "Execution", "T1059.001", "Avvio del processo simulato di cifratura e raccolta credenziali locali."),
            (2, "Scansione SMB e Movimento Laterale", "Lateral Movement", "T1021.002", "Ricerca di host raggiungibili su porta 445/3389 rispettando VLAN, routing e firewall."),
            (3, "Targeting Backup e Cifratura Dati", "Impact", "T1486", "Cifratura volumi locali e tentativo di compromissione dei backup non immutabili."),
        ]
    ),
    _mk(
        "worm", "Network Worm Autopropagante", "Malware", "Intermedio",
        "Codice autoreplicante che sfrutta servizi di rete esposti (SMB/SSH) non aggiornati per propagarsi automaticamente lungo i segmenti raggiungibili.",
        ALL_EP_SRV, ["desktop_pc", "laptop", "linux_server", "windows_server", "internet"],
        ["Servizi vulnerabili non patchati (SMB/SSH)", "Connettività di rete tra nodi"],
        ["Patch Management assente", "IPS/Segmentation non attivi"],
        [445, 22, 135], "TCP", ["T1210", "T1046"], "worm", "compromise", 85,
        ["Scansione orizzontale rapida porte 445/22", "Anomalia traffico Est-Ovest su switch L3"],
        ["Patch Management", "IPS Inline", "Network Segmentation"],
        ["IPS", "IDS", "NDR", "SIEM"], ["patch_management", "ips", "network_segmentation"]
    ),
    _mk(
        "trojan", "Trojan Bancario / Enterprise Dropper", "Malware", "Base",
        "Software camuffato da utility legittima che installa un agente persistente e apre un canale C2 in uscita.",
        ["desktop_pc", "laptop", "workstation", "windows_server"], ["desktop_pc", "laptop", "workstation", "internet"],
        ["Esecuzione da parte di un utente", "Egress HTTPS/DNS verso esterno"],
        ["EDR non attivo", "Controllo applicazioni assente"],
        [443, 80], "TCP", ["T1204.002", "T1071.001"], "none", "compromise", 60,
        ["Beaconing periodico HTTPS verso dominio recente", "Processo firmato non attendibile in %APPDATA%"],
        ["EDR", "Proxy/DNS Security", "Access Control / AppLocker"],
        ["EDR", "Firewall", "SIEM"], ["edr", "dns_security", "access_control"]
    ),
    _mk(
        "rat", "Remote Access Trojan (RAT)", "Malware", "Intermedio",
        "Backdoor interattiva che consente controllo remoto completo, keylogging e pivoting verso la rete interna.",
        ALL_EP_SRV, ["desktop_pc", "laptop", "workstation", "internet"],
        ["Connessione C2 attiva", "Endpoint privo di EDR"],
        ["Egress non filtrato", "Assenza di Zero Trust"],
        [443, 8443, 445], "TCP", ["T1219", "T1090", "T1056"], "credential_pivot", "compromise", 78,
        ["Sessione TLS persistente anomala", "Comandi interattivi cmd/powershell da processo utente"],
        ["EDR", "NDR", "Zero Trust", "Egress Firewall"],
        ["EDR", "NDR", "SIEM"], ["edr", "zero_trust", "firewall"]
    ),
    _mk(
        "rootkit", "Kernel-Mode Rootkit", "Malware", "Esperto",
        "Impianto a livello kernel che occulta processi, socket e moduli, rendendo inefficaci i controlli standard del sistema operativo.",
        SERVERS + ["workstation"], ["workstation", "linux_server", "windows_server"],
        ["Privilegi amministrativi o vulnerabilità kernel"],
        ["Patch kernel mancanti", "EDR con visibilità kernel assente"],
        [22, 445, 5985], "TCP", ["T1014", "T1547.006"], "none", "persistence", 88,
        ["Discrepanza tra tabella processi kernel e userspace", "Caricamento driver non firmato"],
        ["Secure Boot", "Patch Management", "EDR Kernel Sensor", "PAM"],
        ["EDR", "SIEM"], ["edr", "patch_management", "pam"]
    ),
    _mk(
        "bootkit", "UEFI / MBR Bootkit", "Malware", "Esperto",
        "Malware persistente nel bootloader/firmware che sopravvive alla reinstallazione del sistema operativo.",
        ["windows_server", "linux_server", "hypervisor", "workstation"], ["workstation", "rmm_bastion"],
        ["Accesso privilegiato locale o fisico/BMC"],
        ["Secure Boot disabilitato", "PAM assente"],
        [22, 3389, 623], "TCP", ["T1542.003", "T1542.001"], "none", "persistence", 90,
        ["Alterazione hash partizione EFI", "Disabilitazione avvisi Secure Boot"],
        ["UEFI Secure Boot + TPM", "PAM", "EDR Firmware Monitor"],
        ["EDR", "SIEM"], ["pam", "edr", "access_control"]
    ),
    _mk(
        "wiper", "Destructive Wiper Malware", "Malware", "Avanzato",
        "Malware distruttivo progettato per sovrascrivere MBR, dischi e datastore senza possibilità di decifratura.",
        SERVERS + ["hypervisor", "nas", "backup_server"], ["workstation", "rmm_bastion", "domain_controller"],
        ["Accesso amministrativo o compromissione dominio/RMM"],
        ["Backup immutabili assenti", "Segmentazione assente"],
        [445, 22, 5985], "TCP", ["T1485", "T1561.002"], "lateral_smb", "infra_down", 98,
        ["Scrittura sequenziale raw su PhysicalDrive0", "Arresto improvviso massivo dei servizi"],
        ["Immutable Backup", "DR Site isolato", "EDR", "PAM", "Network Segmentation"],
        ["EDR", "SIEM", "NDR"], ["edr", "immutable_backup", "network_segmentation", "pam"]
    ),
    _mk(
        "spyware", "Enterprise Spyware / Screen & Audio Capture", "Malware", "Base",
        "Raccolta silenziosa di schermate, documenti riservati e comunicazioni interne da postazioni aziendali.",
        ["desktop_pc", "laptop", "workstation", "smartphone", "tablet"], ["desktop_pc", "laptop", "internet"],
        ["Compromissione endpoint utente"],
        ["EDR assente"],
        [443], "TCP", ["T1113", "T1005"], "none", "exfiltration", 62,
        ["Upload periodico di archivi cifrati verso cloud esterno non autorizzato"],
        ["EDR", "DLP / Proxy", "Access Control"],
        ["EDR", "Firewall", "SIEM"], ["edr", "firewall"]
    ),
    _mk(
        "infostealer", "Infostealer (Browser, Token & Credenziali)", "Malware", "Intermedio",
        "Estrae cookie di sessione, token SSO, credenziali salvate e chiavi SSH per abilitare accessi successivi senza password.",
        ["desktop_pc", "laptop", "workstation"], ["desktop_pc", "laptop", "workstation", "internet"],
        ["Esecuzione su endpoint con sessioni attive"],
        ["MFA resistente a phishing assente", "EDR assente"],
        [443, 80], "TCP", ["T1555.003", "T1539"], "credential_pivot", "identity", 76,
        ["Accesso anomalo a Login Data / Keychain", "Riutilizzo session cookie da IP geografico anomalo"],
        ["EDR", "MFA FIDO2", "Zero Trust", "Conditional Access"],
        ["EDR", "SIEM", "NDR"], ["edr", "mfa", "zero_trust"]
    ),
    _mk(
        "fileless_malware", "Fileless Malware (PowerShell / Living-off-the-Land)", "Malware", "Avanzato",
        "Esecuzione interamente in memoria tramite PowerShell, WMI e LOLBins senza scrivere binari su disco.",
        WIN_HOSTS, ["desktop_pc", "laptop", "workstation"],
        ["PowerShell/WMI abilitati senza Constrained Language Mode"],
        ["EDR comportamentale assente"],
        [5985, 445], "TCP", ["T1059.001", "T1047", "T1620"], "credential_pivot", "compromise", 82,
        ["PowerShell -EncodedCommand in Event ID 4104", "Processo svchost/mshta anomalo in memoria"],
        ["EDR comportamentale + AMSI", "Zero Trust", "Access Control"],
        ["EDR", "SIEM"], ["edr", "siem", "access_control"]
    ),
    _mk(
        "polymorphic_malware", "Malware Polimorfico (Evasione Firme)", "Malware", "Avanzato",
        "Payload che muta la propria firma binaria ad ogni infezione per aggirare antivirus tradizionali basati su hash.",
        ALL_EP_SRV, ["desktop_pc", "laptop", "internet"],
        ["Difesa basata solo su AV a firme statiche"],
        ["EDR comportamentale e IPS non attivi"],
        [445, 443], "TCP", ["T1027", "T1140"], "lateral_smb", "compromise", 78,
        ["Hash binari sempre diversi con medesimo pattern comportamentale di iniezione"],
        ["EDR comportamentale", "IPS", "Network Segmentation"],
        ["EDR", "IPS", "SIEM"], ["edr", "ips"]
    ),
    _mk(
        "botnet", "Botnet Agent & C2 Participation", "Malware", "Intermedio",
        "Arruola endpoint, server o dispositivi IoT in una rete controllata per attacchi DDoS o proxy malevoli.",
        ["desktop_pc", "laptop", "iot_device", "printer", "linux_server", "web_server"], ["internet", "iot_device", "desktop_pc"],
        ["Credenziali di default o servizio esposto"],
        ["NAC assente", "DNS Security disattiva"],
        [80, 443, 22, 1883], "TCP", ["T1583.005", "T1071"], "worm", "availability", 70,
        ["Query DNS DGA (Domain Generation Algorithm)", "Traffico anomalo in uscita da stampanti/IoT"],
        ["NAC", "DNS Security", "Network Segmentation", "Firewall"],
        ["NDR", "IDS", "SIEM", "Firewall"], ["nac", "dns_security", "network_segmentation"]
    ),
    _mk(
        "cryptojacking", "Enterprise Cryptojacking (CPU/K8s Hijack)", "Malware", "Intermedio",
        "Abusa delle risorse CPU di server, VM o cluster Kubernetes per mining illecito, degradando le prestazioni dei servizi.",
        ["linux_server", "app_server", "kubernetes_cluster", "docker_host", "virtual_machine", "web_server"], ["internet", "cicd_server", "docker_host"],
        ["API container/server esposte o credenziali deboli"],
        ["Patch mancanti", "EDR/Monitoring assente"],
        [2375, 6443, 22, 8080], "TCP", ["T1496"], "worm", "availability", 65,
        ["CPU satura al 99% su nodi applicativi", "Connessioni Stratum verso pool di mining"],
        ["EDR", "DNS Security", "Firewall Egress", "Patch Management"],
        ["SIEM", "EDR", "NDR"], ["edr", "dns_security", "patch_management"]
    ),
    _mk(
        "backdoor", "Persistent Enterprise Backdoor", "Malware", "Avanzato",
        "Accesso nascosto tramite account ombra, chiavi SSH autorizzate o servizi systemd modificati.",
        SERVERS + ["rmm_bastion", "vpn_gateway"], ["workstation", "rmm_bastion", "web_server"],
        ["Compromissione iniziale del sistema"],
        ["PAM e FIM/EDR assenti"],
        [22, 443, 3389], "TCP", ["T1098.004", "T1543.002"], "none", "persistence", 80,
        ["Modifica ~/.ssh/authorized_keys fuori finestra di change", "Nuovo servizio systemd sconosciuto"],
        ["PAM", "EDR", "SIEM File Integrity Monitoring"],
        ["EDR", "SIEM"], ["pam", "edr", "siem"]
    ),
    _mk(
        "persistence_malware", "Multi-Layer Persistence Implant", "Malware", "Avanzato",
        "Combina Scheduled Task, WMI Event Subscription e chiavi Run per sopravvivere ai riavvii e alle bonifiche parziali.",
        WIN_HOSTS + ["linux_server"], ["desktop_pc", "workstation", "windows_server"],
        ["Esecuzione sul sistema bersaglio"],
        ["EDR/SIEM non configurati su audit persistenza"],
        [445, 5985], "TCP", ["T1053.005", "T1546.003"], "none", "persistence", 75,
        ["Nuovo WMI EventFilter/Consumer", "Scheduled Task anomalo eseguito come SYSTEM"],
        ["EDR", "SIEM", "Access Control"],
        ["EDR", "SIEM"], ["edr", "siem"]
    ),
    _mk(
        "virt_malware", "Hypervisor-Targeting Malware (ESXi Ransomware)", "Malware", "Esperto",
        "Malware ELF compilato per hypervisor che arresta le VM in esecuzione e cifra i file VMDK/datastore.",
        ["hypervisor", "san", "storage_array"], ["workstation", "rmm_bastion", "backup_server"],
        ["Accesso SSH/HTTPS alla rete Management VLAN 10"],
        ["Segmentazione VLAN Management debole", "MFA/PAM assenti su ESXi"],
        [22, 443], "TCP", ["T1486", "T1489"], "service_cascade", "infra_down", 97,
        ["Esecuzione esxcli vm process kill massiva", "Cifratura file .vmdk/.vmx su datastore"],
        ["Network Segmentation VLAN 10", "PAM + MFA su Hypervisor", "Immutable Backup", "Patch Management"],
        ["SIEM", "NDR", "EDR"], ["network_segmentation", "pam", "mfa", "immutable_backup"]
    ),
    _mk(
        "backup_malware", "Backup-Destroying Malware", "Malware", "Esperto",
        "Identifica console Veeam/Commvault e repository SMB/Linux per eliminare snapshot e rendere impossibile il ripristino.",
        ["backup_server", "backup_repository", "nas", "immutable_backup"], ["workstation", "rmm_bastion", "domain_controller", "windows_server"],
        ["Accesso alla VLAN Backup (70) o credenziali Backup Admin"],
        ["Backup non immutabili", "Backup server unito al dominio AD"],
        [9419, 6162, 445, 22], "TCP", ["T1490"], "none", "infra_down", 94,
        ["Eliminazione massiva job e restore points", "Tentativo di modifica retention policy Object Lock"],
        ["Immutable Backup (WORM)", "Network Segmentation VLAN 70", "MFA + PAM separato da AD"],
        ["SIEM", "EDR", "NDR"], ["immutable_backup", "network_segmentation", "pam", "mfa"]
    ),
    _mk(
        "supply_chain_malware", "Supply Chain Malware (Trojanized Build/Package)", "Malware", "Esperto",
        "Compromissione di una libreria o pacchetto software distribuito tramite CI/CD o repository verso tutti gli ambienti che dipendono dall'artefatto.",
        ["cicd_server", "container_registry", "app_server", "web_server", "kubernetes_cluster", "rmm_bastion"], ["internet", "cicd_server", "laptop"],
        ["Pipeline CI/CD o registro pacchetti raggiungibile/vulnerabile"],
        ["Verifica firme artefatti assente", "Code review insufficiente"],
        [443, 22], "TCP", ["T1195.002"], "supply_chain", "compromise", 96,
        ["Hash artefatto di build divergente da build riproducibile", "Connessione egress anomala durante fase di build"],
        ["CI/CD Signing & SBOM", "Zero Trust", "EDR", "SIEM Pipeline Audit"],
        ["SIEM", "EDR", "NDR"], ["zero_trust", "edr", "siem", "access_control"]
    ),

    # =========================================================================
    # 6.2 NETWORK ATTACKS (18)
    # =========================================================================
    _mk(
        "ddos_volumetric", "DDoS Volumetrico (Link Saturation)", "Network Attacks", "Intermedio",
        "Inondazione massiva di traffico dall'esterno volta a saturare la banda perimetrale e rendere irraggiungibili i servizi esposti.",
        ["firewall", "ngfw", "router", "load_balancer", "reverse_proxy", "web_server", "vpn_gateway", "api_gateway"], ["internet"],
        ["Percorso raggiungibile da Internet verso il bersaglio"],
        ["Assenza di mitigazione DDoS / rate-limiting IPS/WAF"],
        [80, 443, 500, 53], "ANY", ["T1498.001"], "ddos_flood", "availability", 88,
        ["Saturazione banda WAN >95%", "Drop rate anomalo su interfaccia esterna NGFW"],
        ["IPS / Anti-DDoS scrubbing", "Firewall rate limiting", "Load Balancer scalabile"],
        ["Firewall", "IPS", "NDR", "SIEM"], ["ips", "firewall", "waf"]
    ),
    _mk(
        "ddos_app", "DDoS Applicativo (Layer 7 HTTP Flood)", "Network Attacks", "Intermedio",
        "Richieste HTTP/HTTPS legittime ad alto costo computazionale che esauriscono worker pool di web server e API gateway.",
        WEB_TARGETS, ["internet"],
        ["Servizio HTTP/HTTPS 80/443 raggiungibile"],
        ["WAF assente o non in modalità rate-limit"],
        [443, 80], "TCP", ["T1499.002"], "ddos_flood", "availability", 82,
        ["Picco HTTP 503/504", "Esaurimento thread applicativi e connessioni DB"],
        ["WAF Rate Limiting & Bot Mitigation", "Load Balancer", "IPS"],
        ["WAF", "SIEM", "NDR"], ["waf", "ips"]
    ),
    _mk(
        "syn_flood", "TCP SYN Flood", "Network Attacks", "Base",
        "Invio massivo di pacchetti TCP SYN senza completare il 3-way handshake, esaurendo la tabella delle connessioni half-open.",
        ["web_server", "reverse_proxy", "load_balancer", "firewall", "ngfw", "vpn_gateway"], ["internet", "desktop_pc"],
        ["Porta TCP aperta raggiungibile"],
        ["SYN Cookies / IPS non attivi"],
        [443, 80], "TCP", ["T1499.001"], "ddos_flood", "availability", 76,
        ["Coda SYN_RECV satura", "Alto rapporto pacchetti SYN rispetto ad ACK"],
        ["IPS SYN Proxy / SYN Cookies", "Firewall stateful"],
        ["IPS", "Firewall", "IDS"], ["ips", "firewall"]
    ),
    _mk(
        "udp_flood", "UDP Flood", "Network Attacks", "Base",
        "Invio ad alto volume di datagrammi UDP verso porte casuali o servizi UDP (DNS/VPN), saturando CPU e banda.",
        ["firewall", "ngfw", "router", "vpn_gateway", "dns_server", "dns_appliance"], ["internet"],
        ["Raggiungibilità UDP dal perimetro"],
        ["Filtro rate-limit UDP assente"],
        [53, 500], "UDP", ["T1498.001"], "ddos_flood", "availability", 75,
        ["Picco pacchetti ICMP Port Unreachable", "Saturazione interfaccia WAN"],
        ["Firewall UDP rate-limit", "IPS"],
        ["Firewall", "IPS", "NDR"], ["firewall", "ips"]
    ),
    _mk(
        "dns_amplification", "DNS Amplification DDoS", "Network Attacks", "Intermedio",
        "Sfrutta resolver DNS aperti con IP sorgente falsificato per amplificare il traffico verso la vittima fino a 50x.",
        ["dns_server", "dns_appliance", "firewall", "ngfw", "router"], ["internet"],
        ["Porta UDP 53 esposta"],
        ["DNS Security / Response Rate Limiting assente"],
        [53], "UDP", ["T1498.002"], "ddos_flood", "availability", 80,
        ["Risposte DNS ANY/TXT di grandi dimensioni su UDP 53"],
        ["DNS Security (RRL)", "Disabilitare Open Recursion", "IPS"],
        ["IDS", "IPS", "Firewall", "SIEM"], ["dns_security", "ips", "firewall"]
    ),
    _mk(
        "dns_tunneling", "DNS Tunneling (C2 & Exfiltration)", "Network Attacks", "Avanzato",
        "Incapsula dati rubati o traffico C2 all'interno di query DNS TXT/A codificate, aggirando firewall che lasciano aperta la porta 53.",
        ["dns_server", "dns_appliance", "desktop_pc", "workstation", "database_server"], ["desktop_pc", "workstation", "linux_server"],
        ["Risoluzione DNS verso server esterni consentita"],
        ["DNS Security / NDR non attivi"],
        [53], "UDP", ["T1071.004", "T1048.003"], "none", "exfiltration", 79,
        ["Sottodomini ad alta entropia (>50 caratteri)", "Volume anomalo query TXT verso singolo dominio"],
        ["DNS Security (Inspection)", "NDR", "Firewall DNS egress solo da DNS interno"],
        ["NDR", "IDS", "SIEM"], ["dns_security", "firewall", "siem"]
    ),
    _mk(
        "dns_spoofing", "DNS Spoofing / Cache Poisoning", "Network Attacks", "Avanzato",
        "Alterazione dei record DNS per dirottare il traffico di utenti e server verso nodi controllati dall'attaccante.",
        ["dns_server", "dns_appliance", "desktop_pc", "laptop", "workstation"], ["desktop_pc", "laptop", "linux_server"],
        ["Accesso alla rete DNS o vulnerabilità resolver"],
        ["DNSSEC / DNS Security assenti"],
        [53], "UDP", ["T1557", "T1584.002"], "credential_pivot", "compromise", 82,
        ["Risoluzione IP inattesa per domini interni/portali SSO", "Alert mismatch certificato TLS"],
        ["DNS Security (DNSSEC)", "IDS/IPS", "Zero Trust"],
        ["IDS", "NDR", "SIEM"], ["dns_security", "ips", "zero_trust"]
    ),
    _mk(
        "arp_spoofing", "ARP Spoofing (L2 Interception)", "Network Attacks", "Intermedio",
        "Invio di risposte ARP falsificate sullo stesso dominio di broadcast L2 per intercettare il traffico verso il gateway.",
        ["desktop_pc", "laptop", "workstation", "switch_l2", "router", "file_server"], ["desktop_pc", "laptop", "iot_device"],
        ["Stessa VLAN / Subnet Layer 2 del bersaglio"],
        ["Dynamic ARP Inspection (DAI) e NAC non attivi"],
        [], "ANY", ["T1557.002"], "none", "compromise", 74,
        ["Duplicazione MAC address per l'IP del Default Gateway", "Raffica pacchetti ARP gratuiti"],
        ["Dynamic ARP Inspection su Switch", "NAC (802.1X)", "Network Segmentation"],
        ["IDS", "NDR", "SIEM"], ["nac", "network_segmentation", "ips"],
        requires_same_l2=True
    ),
    _mk(
        "dhcp_spoofing", "DHCP Spoofing / Rogue DHCP Server", "Network Attacks", "Intermedio",
        "Un nodo nella stessa VLAN risponde alle richieste DHCP prima del server legittimo, distribuendo gateway e DNS malevoli.",
        ["dhcp_server", "dhcp_appliance", "desktop_pc", "laptop", "switch_l2"], ["desktop_pc", "laptop", "iot_device"],
        ["Accesso fisico/logico alla stessa VLAN L2"],
        ["DHCP Snooping e NAC assenti"],
        [67], "UDP", ["T1557.003"], "none", "compromise", 75,
        ["Pacchetti DHCP OFFER provenienti da porta access non trusted"],
        ["DHCP Snooping su Switch", "NAC", "IDS/NDR"],
        ["IDS", "NDR", "SIEM"], ["nac", "ips"] ,
        requires_same_l2=True
    ),
    _mk(
        "mac_flooding", "MAC Flooding (CAM Table Overflow)", "Network Attacks", "Base",
        "Saturazione della tabella CAM di uno Switch Layer 2 con migliaia di MAC casuali per forzarlo in modalità fail-open hub.",
        ["switch_l2"], ["desktop_pc", "laptop", "iot_device"],
        ["Connessione diretta alla stessa LAN L2 dello switch"],
        ["Port Security e NAC disabilitati"],
        [], "ANY", ["T1557", "T1499"], "none", "availability", 68,
        ["Esaurimento CAM table su switch L2", "Traffico unicast replicato su tutte le porte"],
        ["Switch Port Security", "NAC 802.1X", "IDS"],
        ["IDS", "NDR", "SIEM"], ["nac", "network_segmentation"],
        requires_same_l2=True
    ),
    _mk(
        "vlan_hopping", "VLAN Hopping (Switch Spoofing / Double Tagging)", "Network Attacks", "Avanzato",
        "Sfrutta porte trunk non protette o VLAN nativa condivisa per inviare frame verso altre VLAN bypassando la segmentazione L2.",
        ["switch_l2", "switch_l3", "windows_server", "file_server"], ["desktop_pc", "laptop", "iot_device"],
        ["Connessione a switch con DTP attivo o VLAN nativa errata"],
        ["Segmentazione rigorosa e NAC assenti"],
        [], "ANY", ["T1599"], "lateral_smb", "compromise", 84,
        ["Frame 802.1Q con doppio tag su porta access", "Negoziazione DTP inattesa da endpoint"],
        ["Disabilitare DTP", "VLAN nativa dedicata", "NAC", "Network Segmentation"],
        ["IDS", "NDR", "SIEM"], ["nac", "network_segmentation", "ips"],
        requires_same_l2=True
    ),
    _mk(
        "stp_manipulation", "STP Root Bridge Manipulation", "Network Attacks", "Avanzato",
        "Invio di BPDU con priorità inferiore per diventare Root Bridge Spanning Tree e dirottare/interrompere il traffico L2.",
        ["switch_l2", "switch_l3"], ["desktop_pc", "laptop"],
        ["Accesso a porta switch L2 senza BPDU Guard"],
        ["BPDU Guard e NAC non configurati"],
        [], "ANY", ["T1557", "T1498"], "none", "availability", 77,
        ["Cambio improvviso Topology Change Notification (TCN) STP", "BPDU ricevuto su porta edge"],
        ["BPDU Guard & Root Guard", "NAC"],
        ["IDS", "NDR", "SIEM"], ["nac", "network_segmentation"],
        requires_same_l2=True
    ),
    _mk(
        "ip_spoofing", "IP Address Spoofing", "Network Attacks", "Intermedio",
        "Falsificazione dell'indirizzo IP sorgente nei pacchetti per aggirare ACL basate solo su IP o mascherare attacchi flood.",
        ["firewall", "ngfw", "router", "web_server", "app_server"], ["internet", "desktop_pc"],
        ["Percorso di rete senza uRPF/anti-spoofing"],
        ["Firewall/IPS anti-spoofing assenti"],
        [80, 443, 53], "TCP", ["T1036", "T1498"], "none", "compromise", 66,
        ["Pacchetti con IP sorgente interno ricevuti su interfaccia esterna"],
        ["Strict uRPF", "Firewall Anti-Spoofing", "Zero Trust"],
        ["Firewall", "IPS", "IDS"], ["firewall", "ips", "zero_trust"]
    ),
    _mk(
        "mitm", "Man-in-the-Middle (Traffic Interception)", "Network Attacks", "Intermedio",
        "Interposizione attiva lungo il percorso di comunicazione per intercettare sessioni non cifrate o effettuare SSL stripping.",
        ["switch_l2", "router", "access_point", "proxy", "desktop_pc", "laptop"], ["desktop_pc", "laptop", "access_point", "switch_l2"],
        ["Posizionamento su nodo di transito o stesso segmento L2"],
        ["TLS mutuo / Zero Trust / NAC non attivi"],
        [80, 443, 389], "TCP", ["T1557"], "credential_pivot", "exfiltration", 80,
        ["Certificato TLS self-signed anomalo", "Downgrade HTTP/LDAP in chiaro"],
        ["TLS 1.3 + HSTS", "Zero Trust mTLS", "NAC", "NDR"],
        ["NDR", "IDS", "SIEM"], ["zero_trust", "nac", "ips"]
    ),
    _mk(
        "rogue_ap", "Rogue Access Point", "Network Attacks", "Base",
        "Collegamento di un Access Point non autorizzato a una porta Ethernet aziendale per creare un varco wireless diretto nella LAN.",
        ["access_point", "switch_l2", "laptop", "smartphone"], ["laptop", "smartphone", "iot_device"],
        ["Porta switch aperta senza 802.1X NAC"],
        ["NAC disattivato"],
        [], "ANY", ["T1200", "T1557"], "none", "compromise", 72,
        ["Nuovo BSSID aziendale non censito nel WLC", "MAC vendor Wi-Fi su porta cablata uffici"],
        ["NAC 802.1X", "WIDS/WIPS", "Network Segmentation Guest"],
        ["IDS", "NDR", "SIEM"], ["nac", "network_segmentation"]
    ),
    _mk(
        "evil_twin", "Evil Twin Wi-Fi Attack", "Network Attacks", "Intermedio",
        "Clonazione dell'SSID aziendale/guest con segnale più forte per catturare credenziali Wi-Fi o handshake WPA/EAP.",
        ["access_point", "laptop", "smartphone", "tablet"], ["internet", "laptop", "smartphone"],
        ["Client wireless con auto-connect senza validazione certificato RADIUS"],
        ["MFA e 802.1X EAP-TLS assenti"],
        [443], "TCP", ["T1557", "T1056"], "credential_pivot", "identity", 74,
        ["Frame deauthentication massivi su canale Wi-Fi", "SSID duplicato con BSSID sconosciuto"],
        ["WPA3-Enterprise EAP-TLS", "MFA", "Zero Trust"],
        ["IDS", "SIEM"], ["mfa", "zero_trust", "nac"]
    ),
    _mk(
        "bgp_hijacking", "BGP Route Hijacking", "Network Attacks", "Esperto",
        "Annuncio illegittimo di prefissi IP via BGP per dirottare o blackholare il traffico Internet destinato al Data Center MSP.",
        ["router", "firewall", "ngfw"], ["internet"],
        ["Router di bordo BGP esposto"],
        ["RPKI / BGP filtering non configurato"],
        [179], "TCP", ["T1584.008", "T1498"], "ddos_flood", "availability", 91,
        ["Annuncio AS-PATH anomalo su prefissi aziendali", "Perdita improvvisa raggiungibilità WAN"],
        ["RPKI Route Origin Validation", "BGP Prefix Filtering", "NDR/Monitoring BGP"],
        ["SIEM", "NDR", "IDS"], ["firewall", "siem"]
    ),
    _mk(
        "ntp_manipulation", "NTP Time Skew Manipulation", "Network Attacks", "Avanzato",
        "Alterazione della sorgente oraria NTP per far scadere ticket Kerberos, invalidare certificati o desincronizzare la correlazione log SIEM.",
        ["domain_controller", "siem_server", "linux_server", "router"], ["desktop_pc", "linux_server", "internet"],
        ["Porta UDP 123 raggiungibile senza autenticazione NTS"],
        ["NTP autenticato assente"],
        [123], "UDP", ["T1070", "T1499"], "none", "availability", 71,
        ["Deriva orologio >5 minuti su DC/SIEM", "Errori KRB_AP_ERR_SKEW nei log Active Directory"],
        ["NTS / Authenticated NTP", "Firewall filtro UDP 123", "SIEM Time Integrity Alert"],
        ["SIEM", "IDS", "Firewall"], ["firewall", "siem"]
    ),

    # =========================================================================
    # 6.3 ACTIVE DIRECTORY & IDENTITY ATTACKS (17)
    # =========================================================================
    _mk(
        "kerberoasting", "Kerberoasting (SPN Ticket Cracking)", "Active Directory & Identity", "Intermedio",
        "Richiesta di ticket TGS per account di servizio con SPN registrato per estrarre hash RC4 e craccarli offline.",
        ["domain_controller", "app_server", "database_server"], ["desktop_pc", "laptop", "workstation", "windows_server"],
        ["Account di dominio autenticato", "Raggiungibilità porta Kerberos 88 verso Domain Controller"],
        ["Account di servizio con password debole e SPN"],
        [88], "TCP", ["T1558.003"], "credential_pivot", "identity", 83,
        ["Event ID 4769 con cifratura 0x17 (RC4) verso multipli SPN in pochi secondi"],
        ["gMSA (Group Managed Service Accounts)", "Password >25 caratteri + AES256", "PAM", "SIEM/EDR"],
        ["SIEM", "EDR", "NDR"], ["pam", "edr", "siem"],
        requires_ad=True
    ),
    _mk(
        "asrep_roasting", "AS-REP Roasting", "Active Directory & Identity", "Intermedio",
        "Sfrutta utenti AD configurati con 'Do not require Kerberos preauthentication' per ottenere materiale crittografico crackabile offline.",
        ["domain_controller"], ["desktop_pc", "laptop", "workstation"],
        ["Raggiungibilità porta 88 su Domain Controller", "Utente con pre-auth disabilitata"],
        ["Hardening AD incompleto"],
        [88], "TCP", ["T1558.004"], "credential_pivot", "identity", 79,
        ["Event ID 4768 con Pre-Authentication Type = 0"],
        ["Abilitare Kerberos Pre-Auth su tutti gli account", "MFA", "SIEM Audit"],
        ["SIEM", "EDR"], ["pam", "mfa", "siem"],
        requires_ad=True
    ),
    _mk(
        "pass_the_hash", "Pass-the-Hash (PtH)", "Active Directory & Identity", "Intermedio",
        "Riutilizzo dell'hash NTLM estratto dalla memoria LSASS per autenticarsi su altri server senza conoscere la password in chiaro.",
        WIN_HOSTS, ["desktop_pc", "laptop", "workstation", "windows_server"],
        ["Hash NTLM rubato", "Raggiungibilità SMB 445 o WinRM 5985"],
        ["Credential Guard / PAM / Segmentazione non attivi"],
        [445, 5985], "TCP", ["T1550.002"], "lateral_smb", "identity", 86,
        ["Event ID 4624 Logon Type 3 con NTLM anomalo", "Accesso LSASS sospetto su EDR"],
        ["Windows Defender Credential Guard", "PAM Tiering", "Network Segmentation", "EDR"],
        ["EDR", "SIEM", "NDR"], ["edr", "pam", "network_segmentation", "zero_trust"]
    ),
    _mk(
        "pass_the_ticket", "Pass-the-Ticket (PtT)", "Active Directory & Identity", "Avanzato",
        "Estrazione e iniezione di ticket Kerberos TGT/TGS validi in un'altra sessione per muoversi lateralmente nel dominio.",
        WIN_HOSTS, ["workstation", "desktop_pc", "windows_server"],
        ["Ticket Kerberos estratto", "Raggiungibilità DC/server"],
        ["EDR e PAM assenti"],
        [88, 445], "TCP", ["T1550.003"], "lateral_smb", "identity", 85,
        ["Utilizzo dello stesso TGT da indirizzi IP diversi in Event ID 4769"],
        ["EDR", "PAM + Protected Users Group", "Zero Trust"],
        ["EDR", "SIEM", "NDR"], ["edr", "pam", "zero_trust"],
        requires_ad=True
    ),
    _mk(
        "golden_ticket", "Kerberos Golden Ticket (KRBTGT Forge)", "Active Directory & Identity", "Esperto",
        "Forgiatura di TGT arbitrari con privilegi Domain Admin firmati con l'hash KRBTGT compromesso, garantendo persistenza totale nel dominio.",
        ["domain_controller", "windows_server", "file_server", "backup_server", "rmm_bastion"], ["domain_controller", "workstation"],
        ["Hash dell'account KRBTGT estratto"],
        ["Dominio già compromesso", "Doppia rotazione KRBTGT non eseguita"],
        [88, 445], "TCP", ["T1558.001"], "lateral_smb", "identity", 98,
        ["TGT con durata anomala (10 anni) o assenza di corrispondente 4768 prima di 4769"],
        ["PAM Tier-0 Isolation", "EDR su Domain Controller", "Rotazione doppia KRBTGT", "SIEM AD Analytics"],
        ["SIEM", "EDR", "NDR"], ["pam", "edr", "siem"],
        requires_ad=True
    ),
    _mk(
        "silver_ticket", "Kerberos Silver Ticket", "Active Directory & Identity", "Avanzato",
        "Forgiatura di un ticket TGS specifico per un servizio (es. CIFS/HTTP/MSSQL) usando l'hash dell'account computer/servizio, eludendo il DC.",
        ["file_server", "database_server", "web_server", "windows_server"], ["workstation", "desktop_pc", "windows_server"],
        ["Hash dell'account di servizio target"],
        ["PAC validation non forzata", "EDR assente"],
        [445, 5432, 80, 443], "TCP", ["T1558.002"], "none", "identity", 84,
        ["Logon 4624 su server senza corrispondente richiesta TGS 4769 sul DC"],
        ["Abilitare PAC Validation", "gMSA", "EDR", "Zero Trust"],
        ["EDR", "SIEM"], ["edr", "pam", "zero_trust"],
        requires_ad=True
    ),
    _mk(
        "dcsync", "Active Directory DCSync Attack", "Active Directory & Identity", "Esperto",
        "Simula un Domain Controller sfruttando i permessi DS-Replication-Get-Changes per replicare tutti gli hash delle password del dominio.",
        ["domain_controller"], ["workstation", "windows_server", "rmm_bastion"],
        ["Privilegi di replica AD (Domain Admin o ACL delegata)", "Raggiungibilità RPC 135 / LDAP 389"],
        ["PAM Tier-0 assente", "Monitoring replica AD assente"],
        [135, 389, 445], "TCP", ["T1003.006"], "credential_pivot", "identity", 97,
        ["Event ID 4662 con GUID replica proveniente da host non-DC"],
        ["PAM + Audit ACL AD", "Network Segmentation VLAN DC", "EDR + NDR"],
        ["SIEM", "NDR", "EDR"], ["pam", "network_segmentation", "edr"],
        requires_ad=True
    ),
    _mk(
        "dcshadow", "Active Directory DCShadow", "Active Directory & Identity", "Esperto",
        "Registrazione temporanea di un falso Domain Controller per iniettare modifiche malevole nello schema/ACL AD aggirando i log di sicurezza standard.",
        ["domain_controller"], ["workstation", "windows_server"],
        ["Privilegi Domain Admin / Enterprise Admin"],
        ["EDR/NDR su traffico replica DRS assenti"],
        [135, 389], "TCP", ["T1207"], "none", "persistence", 93,
        ["Creazione temporanea oggetto nTDSDSA in Configuration partition", "Traffico DRSUAPI da workstation"],
        ["PAM Tier-0", "NDR monitoraggio DRS", "SIEM"],
        ["NDR", "SIEM", "EDR"], ["pam", "siem", "edr"],
        requires_ad=True
    ),
    _mk(
        "ntlm_relay", "NTLM Relay Attack", "Active Directory & Identity", "Avanzato",
        "Inoltro in tempo reale di autenticazioni NTLM catturate verso server SMB/LDAP/ADCS che non richiedono firma obbligatoria.",
        ["domain_controller", "file_server", "windows_server"], ["desktop_pc", "laptop", "workstation"],
        ["Stessa rete o traffico NTLM intercettato", "SMB/LDAP Signing disabilitato"],
        ["SMB Signing / EPA non enforced"],
        [445, 389], "TCP", ["T1557.001"], "lateral_smb", "identity", 85,
        ["Autenticazione NTLM da host intermedio non atteso verso LDAP/SMB"],
        ["Enforce SMB & LDAP Signing", "Disabilitare NTLMv1/v2", "Network Segmentation", "NAC"],
        ["NDR", "IDS", "SIEM"], ["network_segmentation", "nac", "zero_trust"]
    ),
    _mk(
        "llmnr_poisoning", "LLMNR / NBT-NS Poisoning", "Active Directory & Identity", "Base",
        "Risposta malevola a richieste broadcast di risoluzione nomi Windows nella LAN per catturare hash Net-NTLMv2 degli utenti.",
        ["desktop_pc", "laptop", "workstation"], ["desktop_pc", "laptop", "iot_device"],
        ["Stessa VLAN Layer 2 degli endpoint Windows"],
        ["LLMNR/NBT-NS non disabilitati via GPO"],
        [5355, 137], "UDP", ["T1557.001"], "credential_pivot", "identity", 74,
        ["Risposte UDP 5355/137 da host non-DNS", "Tentativi SMB 445 verso IP workstation anomalo"],
        ["Disabilitare LLMNR/NBT-NS via GPO", "NAC", "IDS/NDR"],
        ["IDS", "NDR", "SIEM"], ["nac", "dns_security", "ips"],
        requires_same_l2=True
    ),
    _mk(
        "shadow_credentials", "AD Shadow Credentials (msDS-KeyCredentialLink)", "Active Directory & Identity", "Esperto",
        "Aggiunta di un certificato malevolo all'attributo msDS-KeyCredentialLink di un utente/computer per ottenere TGT tramite PKINIT.",
        ["domain_controller", "windows_server"], ["workstation", "windows_server"],
        ["Permessi GenericWrite/WriteProperty su oggetto AD", "LDAP 389/636 raggiungibile"],
        ["Audit ACL AD e PAM assenti"],
        [389, 636, 88], "TCP", ["T1098", "T1556"], "credential_pivot", "identity", 89,
        ["Event ID 5136 modifica attributo msDS-KeyCredentialLink", "Richiesta PKINIT inattesa"],
        ["Hardening ACL Active Directory", "PAM", "SIEM"],
        ["SIEM", "EDR"], ["pam", "siem", "access_control"],
        requires_ad=True
    ),
    _mk(
        "rbcd_abuse", "Resource-Based Constrained Delegation (RBCD) Abuse", "Active Directory & Identity", "Esperto",
        "Abuso dei permessi di scrittura su msDS-AllowedToActOnBehalfOfOtherIdentity per impersonare Domain Admin via S4U2Self/S4U2Proxy.",
        ["domain_controller", "windows_server", "file_server", "app_server"], ["workstation", "desktop_pc"],
        ["Permesso di scrittura su oggetto computer + creazione MachineAccountQuota"],
        ["ms-DS-MachineAccountQuota > 0", "PAM assente"],
        [389, 88, 445], "TCP", ["T1134.001", "T1558"], "lateral_smb", "identity", 88,
        ["Event ID 4741 creazione account computer anomalo", "Modifica msDS-AllowedToActOnBehalfOfOtherIdentity"],
        ["Impostare ms-DS-MachineAccountQuota=0", "Protected Users", "PAM", "SIEM"],
        ["SIEM", "EDR"], ["pam", "siem", "access_control"],
        requires_ad=True
    ),
    _mk(
        "ntds_theft", "NTDS.dit Database Theft", "Active Directory & Identity", "Esperto",
        "Estrazione del file NTDS.dit e dell'hive SYSTEM dal Domain Controller tramite VSS o ntdsutil per ottenere tutte le credenziali aziendali.",
        ["domain_controller", "backup_server"], ["workstation", "rmm_bastion", "domain_controller"],
        ["Accesso amministrativo su DC o sui suoi backup"],
        ["EDR e Backup Encryption/Immutability assenti"],
        [445, 3389, 5985], "TCP", ["T1003.003"], "credential_pivot", "identity", 96,
        ["Esecuzione ntdsutil ifm / vssadmin create shadow su DC", "Trasferimento file NTDS.dit"],
        ["EDR su DC", "PAM Tier-0", "Backup cifrati e segregati"],
        ["EDR", "SIEM", "NDR"], ["edr", "pam", "immutable_backup"],
        requires_ad=True
    ),
    _mk(
        "golden_saml", "Golden SAML (ADFS / IdP Token Forgery)", "Active Directory & Identity", "Esperto",
        "Furto della chiave privata di firma SAML dell'Identity Provider per forgiare asserzioni SSO verso servizi Cloud e SaaS bypassando MFA.",
        ["domain_controller", "cloud_vnet", "cloud_storage", "api_gateway"], ["workstation", "domain_controller"],
        ["Compromissione server ADFS/IdP o chiave token-signing"],
        ["HSM/PAM assenti", "Zero Trust Conditional Access debole"],
        [443], "TCP", ["T1606.002"], "cross_tenant", "identity", 95,
        ["Accesso Cloud con asserzione SAML senza corrispondente log di autenticazione su IdP"],
        ["Chiavi SAML in HSM", "Zero Trust", "PAM", "SIEM Cloud-OnPrem Correlation"],
        ["SIEM", "EDR"], ["pam", "zero_trust", "siem"]
    ),
    _mk(
        "oauth_consent_abuse", "OAuth Consent Phishing / Illicit App Grant", "Active Directory & Identity", "Intermedio",
        "Induce un utente o admin a concedere permessi OAuth eccessivi a un'app cloud malevola ottenendo accesso persistente a mail e dati.",
        ["mail_server", "cloud_storage", "desktop_pc", "laptop"], ["internet", "desktop_pc", "laptop"],
        ["Utenti autorizzati ad approvare app OAuth terze parti"],
        ["Admin Consent Workflow / Access Control non attivi"],
        [443], "TCP", ["T1528", "T1566.002"], "none", "exfiltration", 78,
        ["Registrazione Enterprise App con scope Mail.Read / Files.Read.All"],
        ["Admin Consent Workflow", "Access Control", "MFA + Conditional Access", "SIEM Cloud"],
        ["SIEM"], ["access_control", "zero_trust", "mfa"]
    ),
    _mk(
        "credential_theft", "Credential Dumping & Harvesting (LSASS / Vault)", "Active Directory & Identity", "Intermedio",
        "Estrazione di credenziali in memoria, SAM, file di configurazione o gestori locali per scalare verso sistemi condivisi.",
        ALL_EP_SRV, ["desktop_pc", "laptop", "workstation", "windows_server", "linux_server"],
        ["Esecuzione su host compromesso"],
        ["EDR e Credential Guard assenti"],
        [445, 22, 3389], "TCP", ["T1003.001", "T1552"], "credential_pivot", "identity", 84,
        ["Lettura memoria lsass.exe", "Accesso anomalo a /etc/shadow o .env"],
        ["EDR", "PAM", "MFA", "Zero Trust"],
        ["EDR", "SIEM"], ["edr", "pam", "mfa"]
    ),
    _mk(
        "password_spraying", "Password Spraying (Low-and-Slow)", "Active Directory & Identity", "Base",
        "Tentativo di poche password comuni su centinaia di account aziendali per evitare il blocco account e accedere a VPN/Mail/AD.",
        ["vpn_gateway", "mail_server", "domain_controller", "web_server", "rmm_bastion"], ["internet", "desktop_pc"],
        ["Endpoint di autenticazione raggiungibile", "Account con password debole senza MFA"],
        ["MFA non abilitata", "Lockout smart assente"],
        [443, 389, 25, 3389], "TCP", ["T1110.003"], "credential_pivot", "identity", 73,
        ["Event ID 4625 distribuiti su decine di username dallo stesso IP sorgente"],
        ["MFA obbligatoria", "Smart Lockout", "SIEM / IPS", "Password Policy robusta"],
        ["SIEM", "WAF", "Firewall", "IPS"], ["mfa", "waf", "access_control"]
    ),

    # =========================================================================
    # 6.4 SERVER & WEB APPLICATION ATTACKS (14)
    # =========================================================================
    _mk(
        "sqli", "SQL Injection (Data Exfiltration & Auth Bypass)", "Server & Web Application", "Intermedio",
        "Iniezione di payload SQL in input non sanitizzati dell'applicazione web per estrarre tabelle dal Database Server backend.",
        ["web_server", "app_server", "database_server", "api_gateway"], ["internet", "desktop_pc"],
        ["Applicazione web raggiungibile su HTTP/HTTPS", "Connessione verso Database Server"],
        ["WAF assente", "Input validation vulnerabile"],
        [80, 443, 8080], "TCP", ["T1190", "T1005"], "service_cascade", "exfiltration", 88,
        ["Payload UNION SELECT / OR 1=1 nei log HTTP", "Query anomale su information_schema nel DB"],
        ["WAF", "Prepared Statements / Patch Management", "Vulnerability Management"],
        ["WAF", "IDS", "SIEM"], ["waf", "patch_management", "vuln_management"]
    ),
    _mk(
        "rce", "Remote Code Execution (RCE)", "Server & Web Application", "Avanzato",
        "Sfruttamento di una vulnerabilità critica in un servizio esposto per eseguire comandi arbitrari sul server target.",
        SERVERS + ["vpn_gateway", "cicd_server", "api_gateway"], ["internet", "desktop_pc", "web_server"],
        ["Servizio vulnerabile esposto e raggiungibile"],
        ["Patch Management non aggiornato", "WAF/IPS disattivi"],
        [443, 80, 8080, 22], "TCP", ["T1190", "T1059"], "credential_pivot", "compromise", 94,
        ["Processo web (nginx/java/w3wp) che genera shell sh/bash/cmd", "Reverse shell in uscita"],
        ["Patch Management", "WAF", "IPS", "EDR"],
        ["WAF", "EDR", "IPS", "SIEM"], ["patch_management", "waf", "ips", "edr"]
    ),
    _mk(
        "ssrf", "Server-Side Request Forgery (SSRF)", "Server & Web Application", "Avanzato",
        "Induce un server esposto in DMZ a effettuare richieste interne verso metadati cloud (169.254.169.254) o servizi interni non esposti.",
        ["web_server", "app_server", "reverse_proxy", "api_gateway"], ["internet", "desktop_pc"],
        ["Web/App server raggiungibile con funzionalità fetch URL"],
        ["WAF e Network Segmentation DMZ->Internal assenti"],
        [80, 443, 8080], "TCP", ["T1190", "T1552.005"], "credential_pivot", "exfiltration", 83,
        ["Richieste HTTP dal web server verso 169.254.169.254 o subnet interne 10.30/10.40"],
        ["WAF", "Network Segmentation DMZ", "IMDSv2", "Zero Trust"],
        ["WAF", "NDR", "SIEM"], ["waf", "network_segmentation", "zero_trust"]
    ),
    _mk(
        "dir_traversal", "Directory Traversal / Local File Inclusion", "Server & Web Application", "Base",
        "Manipolazione dei percorsi file (../../etc/passwd) per leggere configurazioni sensibili, chiavi o credenziali dal server web.",
        WEB_TARGETS, ["internet", "desktop_pc"],
        ["Servizio web HTTP/HTTPS raggiungibile"],
        ["WAF non attivo", "Sanitizzazione path mancante"],
        [80, 443, 8080], "TCP", ["T1190", "T1005"], "none", "exfiltration", 72,
        ["Sequenze ../ o %2e%2e%2f nei log di accesso NGINX/Apache"],
        ["WAF", "Patch Management", "Vulnerability Management"],
        ["WAF", "IDS", "SIEM"], ["waf", "patch_management", "vuln_management"]
    ),
    _mk(
        "deserialization", "Insecure Deserialization Attack", "Server & Web Application", "Avanzato",
        "Invio di oggetti serializzati manipolati (Java/Python/.NET) che attivano gadget chain portando a esecuzione codice remoto.",
        ["app_server", "web_server", "api_gateway", "cicd_server"], ["internet", "desktop_pc"],
        ["Endpoint applicativo che accetta payload serializzati"],
        ["Librerie non aggiornate", "WAF/EDR assenti"],
        [8080, 443, 80], "TCP", ["T1190", "T1059"], "credential_pivot", "compromise", 90,
        ["Eccezioni ObjectInputStream / gadget payload in log applicativi", "Spawn processi anomali da JVM"],
        ["Patch Management", "WAF", "EDR", "Vulnerability Management"],
        ["WAF", "EDR", "SIEM"], ["patch_management", "waf", "edr"]
    ),
    _mk(
        "command_injection", "OS Command Injection", "Server & Web Application", "Intermedio",
        "Iniezione di metacaratteri shell in parametri passati a comandi di sistema dal backend web/appliance.",
        ["web_server", "app_server", "vpn_gateway", "firewall", "printer", "iot_device"], ["internet", "desktop_pc"],
        ["Interfaccia web/API raggiungibile"],
        ["WAF e Patch Management non attivi"],
        [80, 443, 8080], "TCP", ["T1190", "T1059.004"], "credential_pivot", "compromise", 87,
        ["Caratteri ; | && $(...) nei parametri HTTP", "Esecuzione whoami/id da utente www-data"],
        ["WAF", "Patch Management", "EDR"],
        ["WAF", "EDR", "SIEM"], ["waf", "patch_management", "edr"]
    ),
    _mk(
        "xss", "Stored Cross-Site Scripting (XSS)", "Server & Web Application", "Base",
        "Iniezione di script JavaScript persistenti in un portale web per dirottare sessioni di utenti e amministratori.",
        ["web_server", "app_server", "desktop_pc", "laptop"], ["internet", "desktop_pc"],
        ["Portale web raggiungibile senza CSP/WAF"],
        ["WAF assente", "Output encoding mancante"],
        [80, 443], "TCP", ["T1189", "T1539"], "none", "identity", 66,
        ["Tag <script>/onerror nei payload HTTP", "Esfiltrazione cookie verso dominio esterno"],
        ["WAF", "Content Security Policy (CSP)", "HttpOnly Cookies", "Vulnerability Management"],
        ["WAF", "SIEM"], ["waf", "vuln_management"]
    ),
    _mk(
        "auth_bypass", "Authentication Bypass", "Server & Web Application", "Avanzato",
        "Aggiramento dei meccanismi di autenticazione su portali, VPN o API tramite manipolazione JWT, header o CVE note.",
        ["web_server", "app_server", "api_gateway", "vpn_gateway", "rmm_bastion"], ["internet", "desktop_pc"],
        ["Endpoint di login raggiungibile"],
        ["MFA/Zero Trust e Patch assenti"],
        [443, 80, 8080], "TCP", ["T1190", "T1078"], "credential_pivot", "compromise", 89,
        ["Accesso a rotte /admin senza evento di login valido", "JWT con alg:none"],
        ["MFA", "Patch Management", "WAF", "Zero Trust"],
        ["WAF", "SIEM", "IDS"], ["mfa", "patch_management", "waf", "zero_trust"]
    ),
    _mk(
        "api_abuse", "API Abuse (BOLA / Mass Assignment / Scraping)", "Server & Web Application", "Intermedio",
        "Sfruttamento di controlli di autorizzazione deboli su API REST/GraphQL per accedere a dati di altri utenti o tenant.",
        ["api_gateway", "app_server", "web_server", "cloud_database"], ["internet", "desktop_pc"],
        ["API Gateway / App Server raggiungibile"],
        ["WAF/API Security e Access Control deboli"],
        [443, 8080], "TCP", ["T1190", "T1530"], "cross_tenant", "exfiltration", 84,
        ["Enumerazione sequenziale ID tenant/clienti su endpoint /api/v1/customers/{id}"],
        ["WAF API Protection", "Access Control / Object-Level Auth", "Zero Trust"],
        ["WAF", "SIEM", "NDR"], ["waf", "access_control", "zero_trust"]
    ),
    _mk(
        "web_cache_poisoning", "Web Cache Poisoning", "Server & Web Application", "Avanzato",
        "Manipolazione di header non inclusi nella cache key su Reverse Proxy/CDN per servire risposte malevole a tutti gli utenti.",
        ["reverse_proxy", "load_balancer", "web_server"], ["internet"],
        ["Reverse Proxy / Cache HTTP esposto"],
        ["WAF non attivo", "Configurazione cache insicura"],
        [80, 443], "TCP", ["T1565.002", "T1189"], "none", "compromise", 73,
        ["Header X-Forwarded-Host anomali memorizzati in cache pubblica"],
        ["WAF", "Hardening Reverse Proxy", "Vulnerability Management"],
        ["WAF", "SIEM"], ["waf", "vuln_management"]
    ),
    _mk(
        "brute_force", "Brute Force (SSH / RDP / Web Login)", "Server & Web Application", "Base",
        "Tentativi automatizzati ad alta frequenza su porte SSH (22), RDP (3389) o login web per indovinare credenziali.",
        SERVERS + ["vpn_gateway", "firewall", "router"], ["internet", "desktop_pc", "laptop"],
        ["Servizio SSH/RDP/HTTPS raggiungibile"],
        ["MFA e IPS rate-limit assenti"],
        [22, 3389, 443], "TCP", ["T1110.001"], "credential_pivot", "identity", 70,
        ["Centinaia di autenticazioni fallite/minuto sullo stesso account"],
        ["MFA", "IPS / Fail2Ban", "Firewall restrizione IP", "PAM"],
        ["IPS", "SIEM", "Firewall"], ["mfa", "ips", "firewall", "pam"]
    ),
    _mk(
        "priv_esc", "Local Privilege Escalation (Windows/Linux)", "Server & Web Application", "Avanzato",
        "Elevazione da utente standard a root/SYSTEM sfruttando vulnerabilità locali, sudoers errati o servizi mal configurati.",
        ALL_EP_SRV, ["desktop_pc", "laptop", "workstation", "web_server", "linux_server", "windows_server"],
        ["Accesso iniziale utente su sistema bersaglio"],
        ["Patch Management e PAM/Least Privilege assenti"],
        [22, 445, 5985], "TCP", ["T1068", "T1548"], "credential_pivot", "compromise", 85,
        ["Cambio improvviso UID a 0 / SeImpersonatePrivilege abuse", "Modifica /etc/sudoers"],
        ["Patch Management", "PAM", "EDR", "Vulnerability Management"],
        ["EDR", "SIEM"], ["patch_management", "pam", "edr"]
    ),
    _mk(
        "vuln_service_exploit", "Exploitation di Servizi Vulnerabili (CVE)", "Server & Web Application", "Avanzato",
        "Sfruttamento diretto di una CVE nota su un servizio di rete attivo (es. OpenSSH, SMB, Exchange, VPN).",
        SERVERS + ["vpn_gateway", "firewall", "ngfw", "hypervisor"], ["internet", "desktop_pc", "web_server"],
        ["Servizio attivo con vulnerabilità non patchata", "Raggiungibilità porta target"],
        ["Patch Management e IPS assenti"],
        [443, 445, 22, 25, 8080], "TCP", ["T1190", "T1210"], "credential_pivot", "compromise", 91,
        ["Firma exploit CVE rilevata da IDS/IPS", "Crash e riavvio anomalo demone di sistema"],
        ["Patch Management", "Vulnerability Management", "IPS", "WAF"],
        ["IPS", "IDS", "VulnScanner", "SIEM"], ["patch_management", "vuln_management", "ips"]
    ),
    _mk(
        "unpatched_app_exploit", "Exploitation di Applicazioni Non Aggiornate", "Server & Web Application", "Intermedio",
        "Sfruttamento di framework, CMS o dipendenze applicative obsolete esposte in produzione.",
        ["web_server", "app_server", "cicd_server", "mail_server"], ["internet", "desktop_pc"],
        ["Applicazione obsoleta raggiungibile"],
        ["Vulnerability Management / Patching assenti"],
        [80, 443, 8080], "TCP", ["T1190"], "credential_pivot", "compromise", 83,
        ["Richieste verso endpoint CVE noti (es. /actuator, /console, plugin obsoleti)"],
        ["Vulnerability Management", "Patch Management", "WAF"],
        ["WAF", "VulnScanner", "SIEM"], ["vuln_management", "patch_management", "waf"]
    ),

    # =========================================================================
    # 6.5 CLOUD & CONTAINER ATTACKS (13)
    # =========================================================================
    _mk(
        "cloud_metadata_abuse", "Cloud Metadata Service Abuse (IMDSv1)", "Cloud & Container", "Avanzato",
        "Interrogazione dell'endpoint di metadati cloud per sottrarre credenziali IAM temporanee dell'istanza.",
        ["cloud_vnet", "api_gateway", "kubernetes_cluster", "virtual_machine", "web_server"], ["web_server", "app_server", "container"],
        ["Accesso SSRF o shell su workload cloud"],
        ["IMDSv2 e Zero Trust non applicati"],
        [80, 443], "TCP", ["T1552.005"], "credential_pivot", "identity", 86,
        ["Accesso a http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
        ["Enforce IMDSv2", "Least Privilege IAM", "Zero Trust", "WAF"],
        ["SIEM", "NDR", "WAF"], ["zero_trust", "access_control", "waf"]
    ),
    _mk(
        "iam_misconfig", "Cloud IAM Misconfiguration Abuse", "Cloud & Container", "Avanzato",
        "Sfruttamento di ruoli IAM eccessivamente permissivi (wildcard *) per elevare privilegi su storage e database cloud.",
        ["cloud_vnet", "cloud_storage", "cloud_database", "api_gateway", "kubernetes_cluster"], ["laptop", "cicd_server", "web_server"],
        ["Accesso a un ruolo/chiave cloud iniziale"],
        ["PAM / Access Control cloud non applicati"],
        [443], "TCP", ["T1078.004", "T1098"], "cross_tenant", "identity", 90,
        ["Chiamate CloudTrail AssumeRole / AttachRolePolicy anomale"],
        ["IAM Least Privilege", "PAM Cloud", "MFA", "Zero Trust"],
        ["SIEM", "VulnScanner"], ["access_control", "pam", "mfa", "zero_trust"]
    ),
    _mk(
        "exposed_cloud_storage", "Exposed Cloud Storage Bucket", "Cloud & Container", "Base",
        "Individuazione ed esfiltrazione di dati da bucket S3/Blob configurati con ACL pubbliche o troppo permissive.",
        ["cloud_storage", "backup_repository"], ["internet", "desktop_pc"],
        ["Bucket raggiungibile con ACL pubblica"],
        ["Access Control / CSPM assenti"],
        [443], "TCP", ["T1530"], "none", "exfiltration", 82,
        ["Download massivo oggetti GetObject da IP esterni non autorizzati"],
        ["Block Public Access", "Access Control", "Vulnerability Management (CSPM)"],
        ["SIEM", "VulnScanner"], ["access_control", "vuln_management", "zero_trust"]
    ),
    _mk(
        "cross_tenant_exposure", "Cross-Tenant Cloud / MSP Exposure", "Cloud & Container", "Esperto",
        "Pivot dall'infrastruttura di un cliente (Tenant Alpha) verso servizi condivisi MSP o un secondo cliente (Tenant Beta) sfruttando trust eccessivi o RMM condiviso.",
        ["rmm_bastion", "cloud_vnet", "cloud_database", "cloud_storage", "kubernetes_cluster", "app_server", "database_server", "file_server"],
        ["desktop_pc", "laptop", "web_server", "workstation", "rmm_bastion"],
        ["Compromissione di un asset cliente o di un sistema MSP condiviso", "Percorso verso RMM/Cloud condiviso"],
        ["Network Segmentation e Zero Trust multi-tenant deboli"],
        [443, 22, 3389, 445], "TCP", ["T1199", "T1021"], "cross_tenant", "compromise", 96,
        ["Sessione da subnet Tenant Alpha verso risorse Tenant Beta / Core MSP", "Abuso token API multi-tenant"],
        ["Strict Multi-Tenant Network Segmentation", "Zero Trust", "PAM per-tenant", "Firewall regole tenant esplicite"],
        ["SIEM", "NDR", "Firewall", "EDR"], ["network_segmentation", "zero_trust", "pam", "firewall"]
    ),
    _mk(
        "container_escape", "Container Escape to Host", "Cloud & Container", "Esperto",
        "Evasione da un container privilegiato o con socket Docker montato per prendere il controllo del Docker Host / nodo Kubernetes.",
        ["docker_host", "kubernetes_cluster", "container"], ["container", "web_server", "cicd_server"],
        ["Esecuzione nel container", "Container privileged o docker.sock esposto"],
        ["Pod Security Standards e EDR runtime assenti"],
        [2375, 6443, 10250], "TCP", ["T1611"], "service_cascade", "compromise", 92,
        ["Montaggio filesystem host (/host) da container", "Esecuzione nsenter / cgroup release_agent"],
        ["Disabilitare container privileged", "EDR Container Runtime", "Zero Trust", "Patch Management"],
        ["EDR", "SIEM"], ["edr", "patch_management", "access_control"]
    ),
    _mk(
        "container_image_poisoning", "Container Image Poisoning", "Cloud & Container", "Avanzato",
        "Iniezione di codice malevolo in un'immagine Docker nel Container Registry aziendale, propagata a tutti i cluster che eseguono il deploy.",
        ["container_registry", "kubernetes_cluster", "docker_host"], ["cicd_server", "laptop", "internet"],
        ["Accesso push al Container Registry"],
        ["Firma immagini (Cosign) e Vulnerability Scanning assenti"],
        [443], "TCP", ["T1525", "T1195.002"], "supply_chain", "compromise", 91,
        ["Push immagine con tag :latest modificato fuori pipeline", "Layer sconosciuto con binary sospetto"],
        ["Image Signing & Admission Controller", "Vulnerability Management", "Access Control"],
        ["SIEM", "VulnScanner", "EDR"], ["vuln_management", "access_control", "zero_trust"]
    ),
    _mk(
        "k8s_rbac_abuse", "Kubernetes RBAC Abuse", "Cloud & Container", "Avanzato",
        "Abuso di ClusterRoleBindings eccessivi (es. cluster-admin o create pods) per scalare privilegi nell'intero cluster Kubernetes.",
        ["kubernetes_cluster"], ["container", "cicd_server", "workstation"],
        ["Accesso a ServiceAccount token e porta K8s API 6443"],
        ["RBAC Least Privilege e Zero Trust assenti"],
        [6443], "TCP", ["T1078", "T1609"], "service_cascade", "compromise", 90,
        ["Audit log K8s: creazione pod privilegiato da ServiceAccount applicativo"],
        ["RBAC Least Privilege", "Access Control", "Network Segmentation API Server", "SIEM K8s Audit"],
        ["SIEM", "EDR", "NDR"], ["access_control", "zero_trust", "network_segmentation"]
    ),
    _mk(
        "k8s_secret_exposure", "Kubernetes Secret Exposure", "Cloud & Container", "Intermedio",
        "Lettura non autorizzata di Secret Kubernetes (credenziali DB, API key, token cloud) tramite RBAC permissivo o etcd esposto.",
        ["kubernetes_cluster", "database_server", "cloud_database"], ["container", "cicd_server", "workstation"],
        ["Accesso API 6443 o pod con permessi get secrets"],
        ["Encryption at rest / Vault esterno assenti"],
        [6443], "TCP", ["T1552.007"], "credential_pivot", "exfiltration", 84,
        ["Chiamata API GET /api/v1/secrets su tutti i namespace"],
        ["External Secrets Vault + PAM", "RBAC restrittivo", "SIEM K8s Audit"],
        ["SIEM", "EDR"], ["access_control", "pam", "zero_trust"]
    ),
    _mk(
        "registry_compromise", "Compromissione di Container Registry", "Cloud & Container", "Avanzato",
        "Accesso amministrativo ad Harbor/Registry per sottrarre immagini proprietarie e sostituirle con immagini backdoorizzate.",
        ["container_registry", "kubernetes_cluster"], ["cicd_server", "workstation", "internet"],
        ["Porta 443 Registry raggiungibile"],
        ["MFA e Access Control deboli"],
        [443], "TCP", ["T1525", "T1195"], "supply_chain", "compromise", 89,
        ["Login admin anomalo su Registry", "Sovrascrittura multipla tag produzione"],
        ["MFA", "Access Control", "Immutability Tag", "Vulnerability Management"],
        ["SIEM", "VulnScanner", "WAF"], ["mfa", "access_control", "waf"]
    ),
    _mk(
        "cicd_compromise", "CI/CD Pipeline Compromise", "Cloud & Container", "Esperto",
        "Alterazione di file pipeline (.gitlab-ci.yml / Jenkinsfile) per rubare segreti di deploy e iniettare codice negli artefatti di produzione.",
        ["cicd_server", "container_registry", "kubernetes_cluster", "app_server", "web_server"], ["laptop", "workstation", "internet"],
        ["Account sviluppatore/runner compromesso o server CI/CD raggiungibile"],
        ["Branch protection, MFA e code review obbligatoria assenti"],
        [443, 22], "TCP", ["T1195.002", "T1552"], "supply_chain", "compromise", 94,
        ["Modifica file di build da branch non protetto", "Esfiltrazione variabili segrete durante job CI"],
        ["Branch Protection + 2-person review", "MFA", "PAM Secrets Vault", "Zero Trust"],
        ["SIEM", "EDR", "NDR"], ["mfa", "access_control", "pam", "zero_trust"]
    ),
    _mk(
        "dependency_confusion", "Dependency Confusion Attack", "Cloud & Container", "Avanzato",
        "Pubblicazione su registry pubblici di un pacchetto con lo stesso nome di una libreria interna ma versione superiore per eseguire codice nei build server.",
        ["cicd_server", "laptop", "app_server"], ["internet", "cicd_server"],
        ["Build server con accesso a registry pubblici senza scope pinning"],
        ["Proxy pacchetti privato / DNS Security assenti"],
        [443], "TCP", ["T1195.001"], "supply_chain", "compromise", 85,
        ["Installazione pacchetto interno scaricato da npm/PyPI pubblico durante build"],
        ["Registry privato con scope pinning", "DNS Security / Egress Firewall", "Vulnerability Management"],
        ["SIEM", "NDR", "Firewall"], ["firewall", "dns_security", "vuln_management"]
    ),
    _mk(
        "secrets_leakage", "Secrets Leakage (Repo / Env / Pipeline)", "Cloud & Container", "Base",
        "Sfruttamento di API key, token cloud o password hardcoded nei repository Git o nei log CI/CD.",
        ["cicd_server", "cloud_storage", "cloud_database", "api_gateway", "database_server"], ["internet", "laptop", "cicd_server"],
        ["Segreti committati o esposti nei log"],
        ["Secret scanning e PAM/Vault assenti"],
        [443, 5432], "TCP", ["T1552.001"], "credential_pivot", "exfiltration", 80,
        ["Utilizzo chiave API da IP esterno non appartenente alla pipeline"],
        ["Secret Scanning pre-commit", "PAM Dynamic Secrets", "Access Control"],
        ["SIEM", "VulnScanner"], ["pam", "access_control", "mfa"]
    ),
    _mk(
        "cloud_lateral_movement", "Cloud Lateral Movement (VPC Peering / Role Chaining)", "Cloud & Container", "Avanzato",
        "Spostamento tra subnet cloud, cluster e servizi gestiti tramite role chaining IAM e VPC peering non segmentato.",
        ["cloud_vnet", "cloud_database", "cloud_storage", "kubernetes_cluster", "api_gateway"], ["web_server", "api_gateway", "cicd_server"],
        ["Accesso a un workload cloud", "Trust/Peering tra ambienti"],
        ["Zero Trust e Network Segmentation cloud assenti"],
        [443, 5432, 6443], "TCP", ["T1021", "T1550"], "cross_tenant", "compromise", 88,
        ["Catena AssumeRole multipla tra account/VPC diversi"],
        ["Zero Trust Cloud", "Network Segmentation Security Groups", "PAM"],
        ["SIEM", "NDR"], ["zero_trust", "network_segmentation", "pam"]
    ),

    # =========================================================================
    # 6.6 VIRTUALIZATION & ADVANCED INFRASTRUCTURE (9)
    # =========================================================================
    _mk(
        "hypervisor_compromise", "Hypervisor Compromise (ESXi / vCenter / KVM)", "Virtualization & Infrastructure", "Esperto",
        "Presa di controllo dell'hypervisor fisico, causando l'immediata esposizione o arresto a cascata di tutte le Virtual Machine ospitate.",
        ["hypervisor"], ["workstation", "rmm_bastion", "backup_server"],
        ["Raggiungibilità interfaccia Management (HTTPS 443 / SSH 22) su VLAN 10"],
        ["PAM/MFA e Patch Hypervisor assenti"],
        [443, 22], "TCP", ["T1190", "T1489", "T1078"], "service_cascade", "infra_down", 97,
        ["Abilitazione improvvisa SSH su ESXi", "Accesso root da IP non-bastion", "Arresto simultaneo VM"],
        ["Isolamento rigoroso VLAN Management", "PAM + MFA", "Patch Management", "SIEM"],
        ["SIEM", "NDR", "Firewall"], ["network_segmentation", "pam", "mfa", "patch_management"]
    ),
    _mk(
        "vm_escape", "Virtual Machine Escape", "Virtualization & Infrastructure", "Esperto",
        "Sfruttamento di una vulnerabilità critica nel layer di virtualizzazione per evadere da una VM guest verso l'hypervisor host.",
        ["hypervisor", "virtual_machine"], ["virtual_machine", "web_server"],
        ["Compromissione di una VM ospitata su hypervisor vulnerabile"],
        ["Patch hypervisor non aggiornate"],
        [], "ANY", ["T1611", "T1068"], "service_cascade", "compromise", 95,
        ["Crash anomalo processo vmx/qemu-kvm", "Accesso memoria host da guest"],
        ["Patch Management Hypervisor", "Vulnerability Management", "Zero Trust"],
        ["SIEM", "EDR"], ["patch_management", "vuln_management"]
    ),
    _mk(
        "vm_manipulation", "VM Snapshot & Disk Manipulation", "Virtualization & Infrastructure", "Avanzato",
        "Creazione di snapshot non autorizzati di VM critiche (es. Domain Controller/DB) per esfiltrare dischi virtuali offline.",
        ["hypervisor", "virtual_machine", "storage_array"], ["workstation", "rmm_bastion"],
        ["Accesso alla console di gestione virtualizzazione"],
        ["PAM e Access Control deboli"],
        [443], "TCP", ["T1578", "T1005"], "none", "exfiltration", 86,
        ["Export OVF/VMDK non pianificato di VM critiche", "Creazione snapshot fuori finestra backup"],
        ["PAM", "MFA", "SIEM Audit Virtualizzazione"],
        ["SIEM", "NDR"], ["pam", "mfa", "access_control"]
    ),
    _mk(
        "backup_infra_compromise", "Backup Infrastructure Compromise", "Virtualization & Infrastructure", "Esperto",
        "Compromissione del Backup Server e dei repository collegati per alterare o cancellare tutti i punti di ripristino prima di un attacco distruttivo.",
        ["backup_server", "backup_repository", "nas", "immutable_backup", "dr_site"], ["workstation", "rmm_bastion", "domain_controller"],
        ["Raggiungibilità VLAN Backup (70) su porte 9419/6162/445/22"],
        ["Immutable Backup assente", "Segmentazione VLAN 70 debole"],
        [9419, 6162, 445, 22], "TCP", ["T1490", "T1078"], "service_cascade", "infra_down", 95,
        ["Modifica retention policy a 1 giorno", "Cancellazione job di replica verso DR Site"],
        ["Immutable Backup (WORM)", "Network Segmentation VLAN 70", "MFA + PAM isolato da AD"],
        ["SIEM", "EDR", "NDR"], ["immutable_backup", "network_segmentation", "pam", "mfa"]
    ),
    _mk(
        "firmware_uefi_persistence", "Firmware / UEFI Persistence", "Virtualization & Infrastructure", "Esperto",
        "Impianto persistente nel firmware SPI/UEFI di server critici per mantenere il controllo anche dopo wipe completo del sistema operativo.",
        ["hypervisor", "domain_controller", "windows_server", "linux_server"], ["workstation", "rmm_bastion"],
        ["Privilegi root/SYSTEM o accesso BMC/IPMI"],
        ["Secure Boot & Firmware Lock disabilitati"],
        [22, 443, 623], "TCP", ["T1542.001"], "none", "persistence", 92,
        ["Scrittura non autorizzata su flash SPI / aggiornamento firmware non firmato"],
        ["UEFI Secure Boot + TPM Attestation", "PAM", "Patch Firmware"],
        ["SIEM", "EDR"], ["pam", "patch_management", "edr"]
    ),
    _mk(
        "bmc_ipmi_compromise", "BMC / IPMI / iDRAC Out-of-Band Compromise", "Virtualization & Infrastructure", "Esperto",
        "Compromissione dell'interfaccia di gestione out-of-band (IPMI 623 / HTTPS) per montare ISO malevole, spegnere server o estrarre hash.",
        ["hypervisor", "storage_array", "san", "linux_server", "windows_server"], ["workstation", "desktop_pc", "rmm_bastion"],
        ["Raggiungibilità porta IPMI 623 o management HTTPS sulla rete OOB"],
        ["Segmentazione rete OOB assente", "Credenziali BMC deboli"],
        [623, 443], "UDP", ["T1190", "T1078.001"], "service_cascade", "infra_down", 91,
        ["Richiesta IPMI RAKP hash dump su UDP 623", "Virtual Media ISO montata fuori manutenzione"],
        ["Segregazione fisica/VLAN Management OOB", "Disabilitare IPMI-over-LAN", "PAM + MFA"],
        ["IDS", "NDR", "SIEM", "Firewall"], ["network_segmentation", "pam", "firewall"]
    ),
    _mk(
        "rogue_ca", "Rogue Certificate Authority / ADCS Abuse (ESC1)", "Virtualization & Infrastructure", "Esperto",
        "Abuso di template di certificati mal configurati o compromissione CA interna per emettere certificati falsi a nome di Domain Admin o server.",
        ["domain_controller", "windows_server", "web_server"], ["desktop_pc", "workstation"],
        ["Accesso al dominio AD e servizio CA raggiungibile"],
        ["Hardening ADCS e PAM assenti"],
        [445, 135, 443], "TCP", ["T1649"], "credential_pivot", "identity", 93,
        ["Event ID 4886/4887: richiesta certificato con SAN arbitrario (Domain Admin)"],
        ["Hardening Template ADCS", "PAM", "SIEM Audit CA"],
        ["SIEM", "EDR"], ["pam", "access_control", "siem"],
        requires_ad=True
    ),
    _mk(
        "storage_infra_compromise", "Storage Infrastructure Compromise (SAN/NAS/Array)", "Virtualization & Infrastructure", "Esperto",
        "Compromissione dell'interfaccia di gestione SAN/NAS/Storage Array per smontare LUN, cifrare volumi o esfiltrare datastore aziendali.",
        ["san", "nas", "storage_array"], ["workstation", "rmm_bastion", "hypervisor"],
        ["Raggiungibilità gestione storage (443/3260/445)"],
        ["Segmentazione storage e PAM assenti"],
        [443, 3260, 445], "TCP", ["T1485", "T1486"], "service_cascade", "infra_down", 95,
        ["Comando unmap/delete LUN su Storage Array", "Login amministrativo anomalo su SAN"],
        ["Network Segmentation VLAN Storage", "PAM + MFA", "Immutable Snapshots"],
        ["SIEM", "NDR", "Firewall"], ["network_segmentation", "pam", "immutable_backup"]
    ),
    _mk(
        "vnet_misconfig_abuse", "Virtual Network Misconfiguration Abuse", "Virtualization & Infrastructure", "Avanzato",
        "Sfruttamento di vSwitch promiscui, Security Groups 0.0.0.0/0 o rotte errate per intercettare e raggiungere segmenti virtuali protetti.",
        ["hypervisor", "cloud_vnet", "switch_l3", "kubernetes_cluster"], ["virtual_machine", "web_server", "desktop_pc"],
        ["Configurazione permissiva di vSwitch/VPC/Firewall"],
        ["Network Segmentation e Zero Trust non applicati"],
        [443, 445, 22], "TCP", ["T1562.007", "T1557"], "lateral_smb", "compromise", 84,
        ["Traffico Est-Ovest non autorizzato tra VM di zone diverse", "vSwitch in Promiscuous Mode"],
        ["Network Segmentation", "Zero Trust", "Vulnerability Management (CSPM)"],
        ["NDR", "SIEM", "Firewall"], ["network_segmentation", "zero_trust", "firewall"]
    ),
]

ATTACK_BY_ID: Dict[str, AttackDefinition] = {a.id: a for a in ATTACK_CATALOG}


PREBUILT_ATTACK_CHAINS: List[AttackChain] = [
    AttackChain(
        id="chain_msp_compromise",
        name="Compromissione di un Managed Service Provider (SORINT MSP Scenario)",
        description="Catena completa multi-stadio: da una workstation amministrativa si scala all'RMM condiviso, si tenta il pivot verso l'ambiente di un cliente, si lancia ransomware e si attacca il backup.",
        difficulty="Esperto",
        steps=[
            AttackChainStep(step_order=1, attack_id="infostealer", source_device_id="ws-admin", target_device_id="ws-admin", objective="Compromissione workstation amministrativa e furto token"),
            AttackChainStep(step_order=2, attack_id="credential_theft", source_device_id="ws-admin", target_device_id="ws-admin", objective="Credential Access (LSASS / chiavi SSH)"),
            AttackChainStep(step_order=3, attack_id="priv_esc", source_device_id="ws-admin", target_device_id="ws-admin", objective="Privilege Escalation locale"),
            AttackChainStep(step_order=4, attack_id="pass_the_hash", source_device_id="ws-admin", target_device_id="srv-rmm", objective="Accesso al sistema di gestione remota MSP (RMM/Bastion)"),
            AttackChainStep(step_order=5, attack_id="cross_tenant_exposure", source_device_id="srv-rmm", target_device_id="ta-app", objective="Tentativo di accesso cross-tenant verso ambiente Cliente Alpha"),
            AttackChainStep(step_order=6, attack_id="ransomware", source_device_id="srv-rmm", target_device_id="srv-file", objective="Propagazione Ransomware su server condivisi e file server"),
            AttackChainStep(step_order=7, attack_id="backup_malware", source_device_id="srv-rmm", target_device_id="srv-backup", objective="Tentativo di compromissione dell'infrastruttura di backup"),
        ],
    ),
    AttackChain(
        id="chain_client_to_shared",
        name="Pivot Multi-Tenant: da Cliente Alpha a Servizi Condivisi MSP",
        description="Un attacco web su un server del Cliente Alpha tenta di sfruttare il canale RMM per raggiungere il core MSP e il secondo cliente (Tenant Beta).",
        difficulty="Esperto",
        steps=[
            AttackChainStep(step_order=1, attack_id="rce", source_device_id="internet", target_device_id="ta-web", objective="Exploit RCE su Web Server del Cliente Alpha"),
            AttackChainStep(step_order=2, attack_id="credential_theft", source_device_id="ta-web", target_device_id="ta-app", objective="Raccolta credenziali di gestione MSP sul server applicativo cliente"),
            AttackChainStep(step_order=3, attack_id="cross_tenant_exposure", source_device_id="ta-app", target_device_id="srv-rmm", objective="Pivot verso MSP RMM condiviso"),
            AttackChainStep(step_order=4, attack_id="cross_tenant_exposure", source_device_id="srv-rmm", target_device_id="tb-db", objective="Tentativo di esfiltrazione cross-tenant su Database Cliente Beta"),
        ],
    ),
    AttackChain(
        id="chain_vpn_lateral",
        name="VPN Compromise + Lateral Movement",
        description="Accesso tramite Password Spraying sul VPN Gateway seguito da movimento laterale su Active Directory e File Server.",
        difficulty="Avanzato",
        steps=[
            AttackChainStep(step_order=1, attack_id="password_spraying", source_device_id="internet", target_device_id="vpn-gw", objective="Compromissione credenziali VPN prive di MFA"),
            AttackChainStep(step_order=2, attack_id="kerberoasting", source_device_id="vpn-gw", target_device_id="dc-01", objective="Kerberoasting verso Domain Controller"),
            AttackChainStep(step_order=3, attack_id="pass_the_hash", source_device_id="dc-01", target_device_id="srv-file", objective="Lateral Movement verso File Server aziendale"),
        ],
    ),
    AttackChain(
        id="chain_dns_cred",
        name="DNS Spoofing + Credential Theft",
        description="Manipolazione DNS in Corporate LAN per intercettare credenziali aziendali e accedere ai server applicativi.",
        difficulty="Intermedio",
        steps=[
            AttackChainStep(step_order=1, attack_id="dns_spoofing", source_device_id="pc-corp-01", target_device_id="srv-dns", objective="Avvelenamento risoluzione DNS interna"),
            AttackChainStep(step_order=2, attack_id="mitm", source_device_id="pc-corp-01", target_device_id="ws-admin", objective="Intercettazione credenziali amministrative"),
            AttackChainStep(step_order=3, attack_id="credential_theft", source_device_id="ws-admin", target_device_id="srv-app", objective="Accesso a server applicativo core"),
        ],
    ),
    AttackChain(
        id="chain_supply_chain_cicd",
        name="Supply Chain + CI/CD & Kubernetes Compromise",
        description="Compromissione pipeline DevOps, avvelenamento immagini nel Container Registry e deploy malevolo sul cluster Kubernetes.",
        difficulty="Esperto",
        steps=[
            AttackChainStep(step_order=1, attack_id="cicd_compromise", source_device_id="laptop-dev", target_device_id="srv-cicd", objective="Compromissione pipeline CI/CD"),
            AttackChainStep(step_order=2, attack_id="container_image_poisoning", source_device_id="srv-cicd", target_device_id="k8s-reg", objective="Avvelenamento immagine nel Container Registry"),
            AttackChainStep(step_order=3, attack_id="k8s_rbac_abuse", source_device_id="k8s-reg", target_device_id="k8s-prod", objective="Escalation RBAC sul cluster Kubernetes"),
            AttackChainStep(step_order=4, attack_id="k8s_secret_exposure", source_device_id="k8s-prod", target_device_id="cloud-db", objective="Esposizione segreti e accesso Cloud Database"),
        ],
    ),
    AttackChain(
        id="chain_ad_ransomware",
        name="Active Directory Compromise + Ransomware",
        description="Escalation completa del dominio AD tramite LLMNR in VLAN 20, DCSync e Golden Ticket fino al deploy massivo di ransomware.",
        difficulty="Esperto",
        steps=[
            AttackChainStep(step_order=1, attack_id="llmnr_poisoning", source_device_id="pc-corp-01", target_device_id="laptop-dev", objective="Cattura hash Net-NTLMv2 in VLAN 20 (Corporate LAN)"),
            AttackChainStep(step_order=2, attack_id="dcsync", source_device_id="laptop-dev", target_device_id="dc-01", objective="Estrazione hash dominio via DCSync"),
            AttackChainStep(step_order=3, attack_id="golden_ticket", source_device_id="laptop-dev", target_device_id="dc-01", objective="Forgiatura Golden Ticket Domain Admin"),
            AttackChainStep(step_order=4, attack_id="ransomware", source_device_id="dc-01", target_device_id="srv-file", objective="Distribuzione Ransomware enterprise"),
        ],
    ),
    AttackChain(
        id="chain_hypervisor_disruption",
        name="Hypervisor Compromise + Service Disruption",
        description="Compromissione della rete Management VLAN 10, presa di controllo ESXi e arresto a cascata delle VM di produzione.",
        difficulty="Esperto",
        steps=[
            AttackChainStep(step_order=1, attack_id="credential_theft", source_device_id="ws-admin", target_device_id="ws-admin", objective="Furto credenziali infrastrutturali"),
            AttackChainStep(step_order=2, attack_id="hypervisor_compromise", source_device_id="ws-admin", target_device_id="hv-01", objective="Compromissione Hypervisor ESXi/KVM"),
            AttackChainStep(step_order=3, attack_id="virt_malware", source_device_id="hv-01", target_device_id="hv-01", objective="Cifratura datastore e arresto VM ospitate"),
        ],
    ),
    AttackChain(
        id="chain_ddos_app",
        name="DDoS Volumetrico + Application Layer Attack",
        description="Attacco combinato perimetrale per distrarre il SOC sul VPN Gateway, sfruttare una SQL Injection sul portale web e infine saturare il Web Portal.",
        difficulty="Avanzato",
        steps=[
            AttackChainStep(step_order=1, attack_id="ddos_volumetric", source_device_id="internet", target_device_id="vpn-gw", objective="Saturazione VPN perimetrale e distrazione SOC"),
            AttackChainStep(step_order=2, attack_id="sqli", source_device_id="internet", target_device_id="web-dmz", objective="SQL Injection per esfiltrazione dati dal DB"),
            AttackChainStep(step_order=3, attack_id="ddos_app", source_device_id="internet", target_device_id="web-dmz", objective="Flood L7 finale su Web Portal"),
        ],
    ),
]
