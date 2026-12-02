"""
Cybersecurity Academy & Interactive Quiz Engine
- All 14 structured technical modules (theory, deep dive, schematics, glossary, simulator links)
- Evolved Five Nodes Investigation Drill ("Il collaboratore paziente - Supply Chain SOC Drill")
- Interactive multi-level Quizzes (Base, Intermedio, Avanzato) with log analysis, scenarios, T/F, MC
"""
from __future__ import annotations
from typing import Any, Dict, List


ACADEMY_MODULES: List[Dict[str, Any]] = [
    {
        "id": "mod-01-network-security",
        "order": 1,
        "title": "Network Security & Segmentazione",
        "level": "Base",
        "summary": "Principi di segmentazione L2/L3, VLAN, subnetting, firewall stateful/NGFW e modelli DMZ per un MSP.",
        "theory": "La sicurezza di rete aziendale si fonda sul principio del minimo privilegio applicato al traffico Est-Ovest e Nord-Sud. Suddividere l'infrastruttura in VLAN dedicate (Management, Utenti, Server, Database, DMZ, Backup, SOC e Tenant Clienti) riduce drasticamente il blast radius di qualsiasi compromissione iniziale.",
        "deep_dive": "Un Next Generation Firewall (NGFW) ispeziona il traffico fino al Layer 7 (App-ID, TLS inspection, IPS inline). In un contesto Managed Service Provider, l'isolamento tra VLAN dei clienti (es. VLAN 100/200) e la VLAN di Management (VLAN 10) deve essere garantito da ACL esplicite e regole implicit-deny.",
        "example": "Se una workstation in VLAN 20 (10.20.0.15) viene infettata da ransomware, una regola ACL che blocca SMB (TCP 445) verso la VLAN 30 (Server) e VLAN 70 (Backup) impedisce la cifratura laterale dell'intero Data Center.",
        "schematic": "[Internet] -> [NGFW Perimeter] -> (DMZ VLAN 50) / (Core L3 Switch) -> [VLAN 10 Mgmt | VLAN 20 Corp | VLAN 30 Srv | VLAN 40 DB | VLAN 70 Backup | VLAN 100/200 Tenant]",
        "glossary": [
            {"term": "VLAN (802.1Q)", "def": "Segmentazione logica Layer 2 che separa i domini di broadcast su switch condivisi."},
            {"term": "Implicit Deny", "def": "Regola finale di un firewall che scarta tutto il traffico non espressamente autorizzato."},
            {"term": "East-West Traffic", "def": "Traffico interno tra server, VM e workstation dentro il data center o la LAN."},
        ],
        "linked_attacks": ["vlan_hopping", "arp_spoofing", "cross_tenant_exposure"],
    },
    {
        "id": "mod-02-network-attacks",
        "order": 2,
        "title": "Network Attacks (L2, L3, L4 & DDoS)",
        "level": "Intermedio",
        "summary": "Analisi tecnica di DDoS volumetrici/applicativi, spoofing L2 (ARP/DHCP/STP), DNS tunneling e BGP hijacking.",
        "theory": "Gli attacchi di rete mirano a compromettere disponibilità (DDoS, SYN/UDP Flood), integrità del routing (BGP/STP/ARP) o riservatezza (MitM, DNS Tunneling). Comprendere a quale livello ISO/OSI opera l'attacco permette di applicare la contromisura corretta.",
        "deep_dive": "Gli attacchi Layer 2 come ARP Spoofing, DHCP Spoofing e MAC Flooding sono confinati al singolo dominio di broadcast e si bloccano con Dynamic ARP Inspection (DAI), DHCP Snooping, Port Security e NAC 802.1X. Gli attacchi L3/L4/L7 richiedono invece IPS inline, WAF rate-limiting e scrubbing anti-DDoS.",
        "example": "Un SYN Flood satura la coda SYN_RECV del web server; abilitare SYN Cookies / IPS inline neutralizza l'esaurimento risorse prima che raggiunga i server in DMZ.",
        "schematic": "[Attacker] --(ARP/DHCP Spoof L2)--> [Switch L2 senza DAI/NAC] --X (Fermato da Router L3)\n[Botnet]   --(DDoS L4/L7)---------> [NGFW + IPS/WAF Rate Limit] -> [Web DMZ]",
        "glossary": [
            {"term": "DAI", "def": "Dynamic ARP Inspection: valida i pacchetti ARP contro la tabella DHCP Snooping."},
            {"term": "DNS Tunneling", "def": "Incapsulamento di dati o C2 in query DNS TXT/A ad alta entropia."},
            {"term": "RPKI", "def": "Resource Public Key Infrastructure per validare l'origine degli annunci BGP."},
        ],
        "linked_attacks": ["ddos_volumetric", "ddos_app", "syn_flood", "dns_tunneling", "arp_spoofing", "bgp_hijacking"],
    },
    {
        "id": "mod-03-malware",
        "order": 3,
        "title": "Malware Analysis & Ransomware Operations",
        "level": "Intermedio",
        "summary": "Ciclo di vita di ransomware moderni, wiper, RAT, malware fileless, polimorfici e attacchi a hypervisor/backup.",
        "theory": "Il malware moderno non è più un singolo eseguibile statico: i gruppi ransomware operano in modalità Human-Operated combinando infostealer, living-off-the-land (PowerShell/WMI), movimento laterale SMB, disabilitazione dei backup e cifratura finale simultanea.",
        "deep_dive": "Gli antivirus basati solo su firme hash falliscono contro malware polimorfico e fileless. Servono EDR comportamentali capaci di rilevare accessi a LSASS, esecuzione di vssadmin delete shadows e anomalie nei processi figlio di svchost/powershell.",
        "example": "Nella simulazione comparativa Config A vs Config B, l'attivazione combinata di EDR, Network Segmentation e Backup Immutabili abbatte sia il numero di server cifrati sia l'MTTR.",
        "schematic": "[Initial Access] -> [Fileless/Infostealer] -> [Lateral SMB/WinRM] -> [Backup Wipe Attempt] -> [Mass Encryption]",
        "glossary": [
            {"term": "Fileless Malware", "def": "Codice malevolo eseguito esclusivamente in RAM tramite interpreti di sistema (PowerShell/WMI)."},
            {"term": "Wiper", "def": "Malware distruttivo progettato per rendere irrecuperabili dischi e MBR."},
            {"term": "LOLBins", "def": "Living-off-the-Land Binaries: utility legittime del SO abusate dagli attaccanti."},
        ],
        "linked_attacks": ["ransomware", "wiper", "fileless_malware", "virt_malware", "backup_malware", "supply_chain_malware"],
    },
    {
        "id": "mod-04-os-security",
        "order": 4,
        "title": "Windows & Linux Enterprise Security",
        "level": "Intermedio",
        "summary": "Hardening OS, gestione privilegi, persistenza (systemd, WMI, Scheduled Tasks), kernel rootkit e patch management.",
        "theory": "Sia Windows Server sia RHEL/Ubuntu richiedono hardening continuo: disabilitazione di servizi superflui, principio del minimo privilegio, protezione delle credenziali in memoria (Credential Guard) e patching rapido delle vulnerabilità di privilege escalation locale.",
        "deep_dive": "Su Linux le tecniche di persistenza tipiche coinvolgono ~/.ssh/authorized_keys, cron, servizi systemd e moduli kernel; su Windows riguardano WMI Event Subscriptions, chiavi Run e Scheduled Tasks. Il monitoraggio dell'integrità dei file (FIM) e l'EDR sono determinanti.",
        "example": "Un attaccante che ottiene shell www-data tramite RCE tenta Local Privilege Escalation (es. sudoers errato o kernel non aggiornato) per diventare root e installare una backdoor persistente.",
        "schematic": "[User/Service Shell] -> [Enum SUID/Kernel/Privs] -> [Privilege Escalation] -> [Persistence (systemd/WMI)]",
        "glossary": [
            {"term": "Credential Guard", "def": "Isolamento basato su virtualizzazione della memoria LSASS su Windows."},
            {"term": "FIM", "def": "File Integrity Monitoring: rileva modifiche non autorizzate a file di sistema critici."},
        ],
        "linked_attacks": ["priv_esc", "rootkit", "backdoor", "persistence_malware"],
    },
    {
        "id": "mod-05-active-directory",
        "order": 5,
        "title": "Active Directory Security & Tiering",
        "level": "Avanzato",
        "summary": "Architettura Kerberos/NTLM, Kerberoasting, Pass-the-Hash, DCSync, Golden Ticket, RBCD e modello Tier-0.",
        "theory": "Active Directory è il cuore dell'identità aziendale: compromettere il Domain Controller equivale a controllare l'intera infrastruttura Windows. La difesa efficace richiede il modello di Tiering (Tier-0 isolato), PAW (Privileged Access Workstation) e disabilitazione di protocolli legacy.",
        "deep_dive": "Con DCSync un attaccante con privilegi di replica estrae l'hash KRBTGT senza accedere fisicamente al DC e forgia Golden Ticket validi per anni. Il monitoraggio degli Event ID 4662 (replica), 4769 (RC4 SPN) e 5136 (modifica ACL/msDS-KeyCredentialLink) è vitale.",
        "example": "Usare account gMSA (Group Managed Service Accounts) con password gestite automaticamente da 120 caratteri neutralizza il Kerberoasting.",
        "schematic": "[Compromised PC] -> [LLMNR/Kerberoasting] -> [Tier-1 Admin] -> [DCSync on DC-01] -> [Golden Ticket Domain Domination]",
        "glossary": [
            {"term": "DCSync", "def": "Abuso del protocollo DRSUAPI per simulare un Domain Controller ed estrarre hash password."},
            {"term": "KRBTGT", "def": "Account di servizio Kerberos la cui chiave firma tutti i TGT del dominio."},
            {"term": "gMSA", "def": "Group Managed Service Account con rotazione automatica di password complesse."},
        ],
        "linked_attacks": ["kerberoasting", "asrep_roasting", "pass_the_hash", "dcsync", "golden_ticket", "shadow_credentials", "rbcd_abuse"],
    },
    {
        "id": "mod-06-identity-security",
        "order": 6,
        "title": "Identity Security, MFA, PAM & Zero Trust",
        "level": "Intermedio",
        "summary": "Difesa delle identità ibride contro password spraying, session hijacking, OAuth phishing e Golden SAML.",
        "theory": "Nel modello moderno l'identità è il nuovo perimetro. Password complesse non bastano più: MFA phishing-resistant (FIDO2/WebAuthn), Privileged Access Management (PAM) Just-in-Time e controllo continuo Zero Trust sono indispensabili.",
        "deep_dive": "Attacchi come Infostealer (furto cookie) o Golden SAML aggirano le MFA tradizionali basate su SMS/TOTP. Per contrastarli servono Conditional Access basato sullo stato del dispositivo gestito (Zero Trust) e chiavi di firma SAML protette in HSM.",
        "example": "Abilitare MFA sul VPN Gateway blocca immediatamente gli attacchi di Password Spraying provenienti da Internet.",
        "schematic": "[Identity + Device Health + Risk Score] -> [Conditional Access / PAM JIT] -> [Authorized Resource]",
        "glossary": [
            {"term": "PAM", "def": "Privileged Access Management: vaulting, session recording e accesso Just-in-Time per admin."},
            {"term": "Golden SAML", "def": "Forgiatura di asserzioni SSO firmate con la chiave privata sottratta all'Identity Provider."},
        ],
        "linked_attacks": ["password_spraying", "infostealer", "golden_saml", "oauth_consent_abuse", "credential_theft"],
    },
    {
        "id": "mod-07-web-security",
        "order": 7,
        "title": "Web Application & API Security",
        "level": "Intermedio",
        "summary": "OWASP Top 10: SQL Injection, RCE, SSRF, Deserialization, Auth Bypass, API BOLA e ruolo del WAF.",
        "theory": "I portali web e le API in DMZ rappresentano la principale superficie esposta verso Internet. Errori di validazione input, autorizzazioni mancanti (BOLA) o librerie non aggiornate aprono varchi diretti verso i database backend.",
        "deep_dive": "Un SSRF in DMZ è particolarmente pericoloso in architetture ibride perché permette a un attaccante esterno di interrogare servizi interni non esposti o l'endpoint Cloud Metadata (169.254.169.254). La difesa in profondità combina secure coding, WAF, patching e segmentazione DMZ.",
        "example": "Una SQL Injection sul Web Portal DMZ può esfiltrare il Core Database in VLAN 40 se il WAF è spento e l'applicazione usa query concatenate.",
        "schematic": "[Internet] -> [WAF / Reverse Proxy] -> [Web Server DMZ] -> (Solo porta 5432 consentita) -> [Database VLAN 40]",
        "glossary": [
            {"term": "SSRF", "def": "Server-Side Request Forgery: forza il server a inviare richieste verso risorse interne."},
            {"term": "BOLA", "def": "Broken Object Level Authorization: accesso a dati altrui manipolando ID nelle API."},
        ],
        "linked_attacks": ["sqli", "rce", "ssrf", "deserialization", "api_abuse", "auth_bypass", "web_cache_poisoning"],
    },
    {
        "id": "mod-08-cloud-security",
        "order": 8,
        "title": "Hybrid & Multi-Cloud Security",
        "level": "Avanzato",
        "summary": "IAM Least Privilege, IMDSv2, protezione bucket S3, isolamento multi-tenant e movimento laterale cloud.",
        "theory": "Negli ambienti Hybrid e Multi-Cloud gestiti da un MSP, le configurazioni errate di IAM, bucket storage esposti e peering di rete permissivi rappresentano la prima causa di data breach.",
        "deep_dive": "Il modello di responsabilità condivisa impone al cliente/MSP di gestire identità, chiavi, cifratura, sicurezza di rete VPC e segregazione tra tenant. Strumenti CSPM e policy Zero Trust prevengono il cross-tenant exposure.",
        "example": "Forzare IMDSv2 (session-oriented token) impedisce che una vulnerabilità SSRF su un'istanza web estragga le credenziali temporanee IAM del cloud.",
        "schematic": "[Hybrid On-Prem] <==VPN/ZeroTrust==> [Cloud VPC] -> [IAM Least Privilege] -> [S3 Private / Managed DB]",
        "glossary": [
            {"term": "IMDSv2", "def": "Instance Metadata Service v2: richiede token di sessione PUT per prevenire furti via SSRF."},
            {"term": "CSPM", "def": "Cloud Security Posture Management: rileva automaticamente misconfigurazioni cloud."},
        ],
        "linked_attacks": ["cloud_metadata_abuse", "iam_misconfig", "exposed_cloud_storage", "cross_tenant_exposure", "cloud_lateral_movement"],
    },
    {
        "id": "mod-09-container-security",
        "order": 9,
        "title": "Container, Kubernetes & DevSecOps Security",
        "level": "Avanzato",
        "summary": "Container Escape, Kubernetes RBAC, sicurezza dei Secret, Container Registry e integrità delle pipeline CI/CD.",
        "theory": "I container condividono il kernel dell'host: un container avviato come privileged o con docker.sock montato può evadere sull'intero nodo. Inoltre, compromettere la pipeline CI/CD o il Container Registry permette di iniettare codice in produzione su larga scala.",
        "deep_dive": "La difesa DevSecOps integra scanning vulnerabilità immagini, firma crittografica (Cosign), Admission Controller in Kubernetes, RBAC minimo sui ServiceAccount e separazione dei segreti in Vault esterni.",
        "example": "Nel modulo di simulazione Supply Chain + CI/CD, la compromissione del GitLab Runner avvelena Harbor Registry e si propaga automaticamente al cluster Kubernetes Prod.",
        "schematic": "[Git Repo + 2-Person Review] -> [CI/CD Signed Build] -> [Harbor Registry Scan] -> [K8s Admission + RBAC]",
        "glossary": [
            {"term": "Container Escape", "def": "Evasione dai namespace/cgroup di un container per ottenere accesso root sull'host."},
            {"term": "SBOM", "def": "Software Bill of Materials: inventario completo delle dipendenze di un artefatto."},
        ],
        "linked_attacks": ["container_escape", "container_image_poisoning", "k8s_rbac_abuse", "k8s_secret_exposure", "cicd_compromise", "dependency_confusion"],
    },
    {
        "id": "mod-10-infrastructure-security",
        "order": 10,
        "title": "Virtualization, Storage & Out-of-Band Security",
        "level": "Avanzato",
        "summary": "Protezione di Hypervisor ESXi/KVM, SAN/NAS, interfacce BMC/IPMI/iDRAC, firmware UEFI e CA interne.",
        "theory": "L'infrastruttura sottostante (hypervisor, storage array, management BMC/IPMI) costituisce il piano di controllo fisico del Data Center. Una singola compromissione di ESXi o della SAN abbatte istantaneamente decine di server virtuali e servizi business.",
        "deep_dive": "Le interfacce Management e IPMI (UDP 623) devono risiedere su una VLAN Out-of-Band dedicata, raggiungibile esclusivamente da Bastion PAM autenticati con MFA. SSH su ESXi deve restare disabilitato in produzione.",
        "example": "Compromettere `hv-01` nella topologia SORINT arresta a cascata `vm-billing`, rendendo immediatamente indisponibile il servizio Managed IT Operations.",
        "schematic": "[Admin PAW + MFA] -> [PAM Bastion] -> (VLAN 10 OOB Mgmt) -> [ESXi Hypervisor | SAN Array | BMC/iDRAC]",
        "glossary": [
            {"term": "OOB Management", "def": "Rete Out-of-Band fisicamente o logicamente isolata per gestire hardware e hypervisor."},
            {"term": "IPMI", "def": "Intelligent Platform Management Interface: gestione hardware remota (porta UDP 623)."},
        ],
        "linked_attacks": ["hypervisor_compromise", "vm_escape", "bmc_ipmi_compromise", "storage_infra_compromise", "firmware_uefi_persistence", "rogue_ca"],
    },
    {
        "id": "mod-11-advanced-threats",
        "order": 11,
        "title": "Advanced Threats, APT & Supply Chain",
        "level": "Avanzato",
        "summary": "Attack Chain multi-stadio, framework MITRE ATT&CK, compromissione MSP/RMM e individuazione di segnali deboli.",
        "theory": "Gli attori avanzati (APT) non si affidano a un singolo exploit rumoroso: concatenano fasi distinte (Initial Access -> Credential Access -> Lateral Movement -> Impact) distribuite nel tempo, sfruttando rapporti di fiducia come i Managed Service Provider o i contributori software.",
        "deep_dive": "La correlazione temporale di segnali deboli (come nel caso didattico 'Il collaboratore paziente' ispirato a reali attacchi supply chain) è fondamentale: ogni evento preso singolarmente sembra innocuo, ma la sequenza rivela l'intenzione malevola.",
        "example": "Esegui la catena preconfigurata 'Compromissione di un MSP' nel simulatore e poi affronta il laboratorio investigativo 'Il collaboratore paziente' in questa Academy.",
        "schematic": "[Recon] -> [Trusted Access/RMM] -> [Low-Noise Persistence] -> [Cross-Tenant Pivot] -> [Objective/Impact]",
        "glossary": [
            {"term": "MITRE ATT&CK", "def": "Knowledge base globale di tattiche e tecniche avversarie osservate nel mondo reale."},
            {"term": "Dwell Time", "def": "Tempo che intercorre tra la compromissione iniziale e il rilevamento da parte del SOC."},
        ],
        "linked_attacks": ["supply_chain_malware", "cross_tenant_exposure", "dcshadow", "golden_saml"],
    },
    {
        "id": "mod-12-soc-siem",
        "order": 12,
        "title": "SOC Operations, SIEM, EDR, NDR & SOAR",
        "level": "Intermedio",
        "summary": "Architettura di un Security Operations Center 24/7, triage degli alert, correlazione log, riduzione falsi positivi e automazione SOAR.",
        "theory": "Un SOC moderno combina visibilità endpoint (EDR), visibilità di rete (IDS/IPS/NDR) e correlazione centralizzata (SIEM) per ridurre il Mean Time to Detect (MTTD) da settimane a pochi minuti.",
        "deep_dive": "Gli analisti SOC eseguono triage, arricchimento IOC, correlazione multi-sorgente e attivazione di playbook SOAR per isolare automaticamente host compromessi o bloccare IP ostili sul firewall perimetrale.",
        "example": "Nel SOC & Defense Center della piattaforma, ogni attacco genera telemetria automatica che puoi trasformare in Incident e contenere in tempo reale.",
        "schematic": "[Logs: FW/AD/EDR/Cloud/K8s] -> [SIEM Correlation] -> [SOC Triage] -> [SOAR Containment Playbook]",
        "glossary": [
            {"term": "MTTD / MTTR", "def": "Mean Time to Detect (tempo medio di rilevamento) e Mean Time to Respond/Recover."},
            {"term": "SOAR", "def": "Security Orchestration, Automation and Response: esecuzione automatica di playbook difensivi."},
        ],
        "linked_attacks": ["ransomware", "dcsync", "dns_tunneling"],
    },
    {
        "id": "mod-13-incident-response",
        "order": 13,
        "title": "Incident Response (NIST 800-61)",
        "level": "Intermedio",
        "summary": "Le fasi di Preparation, Detection & Analysis, Containment, Eradication, Recovery e Post-Incident Lessons Learned.",
        "theory": "Una risposta strutturata evita due errori opposti: agire troppo tardi (lasciando propagare il ransomware) o spegnere brutalmente i server distruggendo le prove forensi volatili (RAM, connessioni attive, log non sincronizzati).",
        "deep_dive": "Il contenimento a breve termine prevede isolamento di rete dell'endpoint (non spegnimento immediato), revoca di account/token compromessi e blocco firewall. Solo dopo aver eradicato persistenza e root cause si procede al ripristino verificato.",
        "example": "Se isoli `ws-admin` nel SOC durante una catena di attacco passo-passo, le fasi successive che partono da quella workstation falliscono immediatamente.",
        "schematic": "[1. Preparation] -> [2. Detection & Triage] -> [3. Containment] -> [4. Eradication] -> [5. Recovery] -> [6. Lessons Learned]",
        "glossary": [
            {"term": "Containment", "def": "Azioni immediate (isolamento host, blocco ACL) per arrestare la propagazione dell'incidente."},
            {"term": "Evidence Preservation", "def": "Conservazione forense di log, snapshot memoria e artefatti prima del ripristino."},
        ],
        "linked_attacks": ["ransomware", "wiper", "backdoor"],
    },
    {
        "id": "mod-14-disaster-recovery",
        "order": 14,
        "title": "Backup Immutabili, RTO/RPO & Disaster Recovery",
        "level": "Base",
        "summary": "Strategia 3-2-1-1-0, backup WORM immutabili, calcolo RTO/RPO, dipendenze di ripristino e analisi dell'impatto economico.",
        "theory": "Quando le difese preventive vengono superate, la resilienza aziendale dipende dalla capacità di ripristinare i sistemi critici entro l'RTO (Recovery Time Objective) senza perdere dati oltre l'RPO (Recovery Point Objective).",
        "deep_dive": "La regola 3-2-1-1-0 prevede 3 copie, 2 media diversi, 1 offsite, 1 copia immutabile/air-gapped (WORM Object Lock) e 0 errori nei test di restore. L'ordine di ripristino segue le dipendenze: prima AD e Database, poi App Server e Web Portal.",
        "example": "Senza backup immutabili, se il ransomware raggiunge il Backup Server i tempi di ripristino si moltiplicano (x2.5) causando violazione di tutti gli SLA/RTO.",
        "schematic": "[Prod Servers] -> [Backup Server VLAN 70] -> [Immutable WORM Vault] + [DR Warm Standby Site]",
        "glossary": [
            {"term": "RTO", "def": "Recovery Time Objective: tempo massimo tollerabile di fermo di un servizio business."},
            {"term": "RPO", "def": "Recovery Point Objective: quantità massima accettabile di dati perduti (intervallo tra backup)."},
            {"term": "WORM", "def": "Write Once Read Many: storage immutabile che impedisce modifica o cancellazione fino a scadenza."},
        ],
        "linked_attacks": ["backup_malware", "backup_infra_compromise", "ransomware", "wiper"],
    },
]


# Evolved from Five Nodes' scenario-collaboratore.js -> Integrated SOC Investigation Drill
INVESTIGATION_DRILL: Dict[str, Any] = {
    "id": "drill-supply-chain-collaborator",
    "title": "SOC Investigation Drill: Il Collaboratore Paziente (Supply Chain)",
    "origin_note": "Evoluzione del modulo di addestramento Five Nodes integrato nella Cybersecurity Academy SORINT.",
    "company": "Lumen Retail (Cliente Gestito)",
    "intro": "Sei un analista SOC incaricato di monitorare la supply chain software di un cliente che sviluppa la libreria di pagamento pay-core. Un contributore esterno (m.rinaldi-dev) collabora da settimane senza far scattare allarmi critici. Analizza gli indizi nelle varie fonti, distingui i segnali reali dai falsi positivi e prendi le decisioni corrette fase per fase.",
    "sources": {"repo": "Repository Git", "rev": "Code Review", "ci": "Pipeline CI/CD", "chat": "Chat Interna", "log": "SIEM / Rete"},
    "phases": [
        {
            "step": 0, "title": "Settimane 1-4: Il nuovo contributore",
            "text": "m.rinaldi-dev si presenta con contributi utili su documentazione e test. Il team apprezza la proattività.",
            "decision": None,
        },
        {
            "step": 1, "title": "Settimane 5-10: Escalation della fiducia",
            "text": "I contributi aumentano. Il tech lead propone di concedere al contributore esterno i permessi di merge sul repository principale.",
            "decision": {
                "question": "Quale policy di sicurezza proponi sui permessi di merge?",
                "options": [
                    {"text": "Concedo permessi pieni senza vincoli: ha dimostrato affidabilità", "risk_delta": 18, "trust_delta": 5, "feedback": "Errore di governance: la fiducia personale non sostituisce il principio del minimo privilegio."},
                    {"text": "Concedo merge solo con CODEOWNERS e doppia revisione obbligatoria sui file di build/CI", "risk_delta": -8, "trust_delta": 2, "feedback": "Ottimo controllo DevSecOps: proteggi la pipeline senza bloccare la collaborazione."},
                    {"text": "Blocco qualsiasi permesso al contributore esterno senza spiegazioni", "risk_delta": -5, "trust_delta": -10, "feedback": "Sicuro ma eccessivamente rigido: può ridurre la collaborazione del team."},
                ],
            },
        },
        {
            "step": 2, "title": "Settimane 11-16: Segnali deboli prima della scadenza",
            "text": "Sotto pressione per il rilascio compaiono anomalie sottili nei log CI/CD, negli orari dei commit e nelle code review.",
            "decision": {
                "question": "Come gestisci questi segnali deboli?",
                "options": [
                    {"text": "Li ignoro: fuso orario e scadenze giustificano ogni singolo evento", "risk_delta": 20, "trust_delta": 2, "feedback": "Bias cognitivo pericoloso: i segnali vanno correlati nel tempo, non valutati isolatamente."},
                    {"text": "Attivo monitoraggio silenzioso SIEM/CI e chiedo una peer review indipendente a un secondo analista SOC", "risk_delta": -10, "trust_delta": 4, "feedback": "Procedura SOC eccellente: raccogli evidenze oggettive senza allertare un eventuale attaccante."},
                    {"text": "Accuso pubblicamente il contributore nella chat aziendale e revoco subito tutto", "risk_delta": -8, "trust_delta": -25, "feedback": "Senza evidenze consolidate rischi un falso positivo grave o di indurre l'attaccante a cancellare le tracce."},
                ],
            },
        },
        {
            "step": 3, "title": "Settimana 17: Divergenza hash dell'artefatto di rilascio",
            "text": "Prima della pubblicazione, una verifica di build riproducibile mostra un hash SHA-256 diverso rispetto all'artefatto prodotto dalla pipeline principale.",
            "decision": {
                "question": "Quale azione di Incident Response esegui immediatamente?",
                "options": [
                    {"text": "Congelo la release, isolo il runner CI/CD preservando log/artefatti e ricostruisco da sorgente pulita", "risk_delta": -25, "trust_delta": 10, "outcome": "good", "feedback": "Contenimento e forensic preservation perfetti: attacco supply chain fermato prima dei clienti."},
                    {"text": "Spengo subito il server CI/CD formattandolo per sicurezza", "risk_delta": -5, "trust_delta": -5, "outcome": "partial", "feedback": "Hai bloccato l'esecuzione ma distrutto le prove forensi per capire l'estensione della compromissione."},
                    {"text": "Procedo col rilascio perché i test unitari funzionali sono verdi", "risk_delta": 35, "trust_delta": -20, "outcome": "bad", "feedback": "Grave errore: una backdoor supply chain è progettata proprio per superare i test funzionali."},
                ],
            },
        },
    ],
    "clues": [
        {"id": "c1", "phase": 0, "source": "repo", "text": "Primo commit: correzione refusi nella documentazione README", "is_real": False, "why": "Normale onboarding di un nuovo contributore."},
        {"id": "c2", "phase": 0, "source": "chat", "text": "Il contributore lavora in un altro fuso orario (attivo di notte in Italia)", "is_real": False, "why": "Da solo è un contesto normale, non una prova di compromissione."},
        {"id": "c3", "phase": 1, "source": "repo", "text": "Un commit aggiunge nella build lo scaricamento di uno script ausiliario da URL esterno non ufficiale", "is_real": True, "why": "Dipendenza esterna non verificata dentro la pipeline CI/CD (T1195.002)."},
        {"id": "c4", "phase": 1, "source": "ci", "text": "Il tempo medio di build aumenta di 40 secondi dopo quel commit", "is_real": True, "why": "Coerente con l'esecuzione di step nascosti in fase di compilazione."},
        {"id": "c5", "phase": 2, "source": "repo", "text": "Tre commit notturni toccano esclusivamente script di build e moduli di compressione binaria", "is_real": True, "why": "Pattern tipico di occultamento payload nei file di build (ispirato a XZ Utils)."},
        {"id": "c6", "phase": 2, "source": "rev", "text": "Una PR sui file di build viene approvata in 50 secondi sotto pressione di scadenza", "is_real": True, "why": "Elusione di fatto della code review su asset critici."},
        {"id": "c7", "phase": 2, "source": "ci", "text": "Un test di sicurezza statico (SAST) viene disabilitato perché definito 'instabile'", "is_real": True, "why": "Indebolimento deliberato dei controlli di sicurezza (Defense Evasion T1562)."},
        {"id": "c8", "phase": 2, "source": "ci", "text": "Un vecchio test di integrazione UI fallisce saltuariamente da 6 mesi", "is_real": False, "why": "Falso positivo: anomalia preesistente documentata prima dell'arrivo del contributore."},
        {"id": "c9", "phase": 3, "source": "log", "text": "SIEM rileva una connessione DNS/HTTPS verso dominio sconosciuto durante il job di build", "is_real": True, "why": "Egress anomalo dal runner CI/CD verso infrastruttura C2/staging esterna."},
        {"id": "c10", "phase": 3, "source": "ci", "text": "L'hash SHA-256 dell'artefatto rilasciato differisce da quello compilato su macchina pulita", "is_real": True, "why": "Prova determinante di tampering dell'artefatto in pipeline."},
        {"id": "c11", "phase": 3, "source": "log", "text": "Picco di traffico notturno alle 02:00 sul server di staging verso VLAN Backup", "is_real": False, "why": "Falso positivo: finestra pianificata dei backup notturni."},
    ],
}


QUIZ_QUESTIONS: List[Dict[str, Any]] = [
    # --- BASE (6) ---
    {
        "id": "q-b1", "level": "Base", "type": "multiple_choice", "module_id": "mod-01-network-security",
        "question": "Quale meccanismo di rete impedisce a un ransomware partito in VLAN 20 (Utenti) di propagarsi via SMB (porta 445) verso la VLAN 30 (Server)?",
        "options": [
            "Disabilitare il server DNS aziendale",
            "Network Segmentation con regole ACL/Firewall inter-VLAN che bloccano TCP 445",
            "Aumentare la banda dello switch Layer 2",
            "Usare indirizzi IP statici invece di DHCP",
        ],
        "correct_index": 1,
        "explanation": "La segmentazione inter-VLAN con ACL/Firewall filtra il traffico Est-Ovest bloccando il movimento laterale SMB tra subnet differenti.",
    },
    {
        "id": "q-b2", "level": "Base", "type": "true_false", "module_id": "mod-02-network-attacks",
        "question": "Vero o Falso: Un attacco ARP Spoofing può attraversare liberamente un router Layer 3 e colpire host in un'altra VLAN/subnet.",
        "options": ["Vero", "Falso"],
        "correct_index": 1,
        "explanation": "Falso: ARP è un protocollo Layer 2 confinato al singolo dominio di broadcast (stessa VLAN/subnet) e non attraversa i router Layer 3.",
    },
    {
        "id": "q-b3", "level": "Base", "type": "multiple_choice", "module_id": "mod-14-disaster-recovery",
        "question": "Cosa garantisce un Backup Immutabile (WORM / Object Lock) durante un attacco ransomware?",
        "options": [
            "Impedisce agli utenti di cliccare su link di phishing",
            "Impedisce la cifratura o cancellazione dei backup anche se l'attaccante ottiene credenziali amministrative",
            "Aumenta la velocità della connessione Internet",
            "Sostituisce completamente il firewall perimetrale",
        ],
        "correct_index": 1,
        "explanation": "Lo storage WORM (Write Once Read Many) impedisce alterazione o eliminazione dei punti di ripristino fino alla scadenza della retention policy.",
    },
    {
        "id": "q-b4", "level": "Base", "type": "multiple_choice", "module_id": "mod-06-identity-security",
        "question": "Quale difesa neutralizza più efficacemente un attacco di Password Spraying contro il VPN Gateway esposto su Internet?",
        "options": [
            "Multi-Factor Authentication (MFA) obbligatoria",
            "Cambio del colore del portale VPN",
            "Disattivazione dei log SIEM",
            "Aumento della MTU sull'interfaccia WAN",
        ],
        "correct_index": 0,
        "explanation": "Anche se l'attaccante indovina una password debole via spraying, l'MFA blocca il completamento dell'autenticazione.",
    },
    {
        "id": "q-b5", "level": "Base", "type": "true_false", "module_id": "mod-07-web-security",
        "question": "Vero o Falso: Un Web Application Firewall (WAF) analizza il traffico HTTP/HTTPS a Layer 7 per bloccare payload di SQL Injection e XSS.",
        "options": ["Vero", "Falso"],
        "correct_index": 0,
        "explanation": "Vero: a differenza di un firewall L3/L4 tradizionale, il WAF ispeziona parametri, header e body HTTP/HTTPS.",
    },
    {
        "id": "q-b6", "level": "Base", "type": "countermeasure", "module_id": "mod-08-cloud-security",
        "question": "Scelta contromisura: Il Vulnerability Scanner segnala un bucket Cloud Storage S3 leggibile pubblicamente da Internet. Qual è l'intervento immediato?",
        "options": [
            "Riavviare il Domain Controller",
            "Attivare 'Block Public Access', applicare Access Control Least Privilege e ruotare eventuali segreti esposti",
            "Installare un Access Point Wi-Fi",
            "Abilitare il protocollo Telnet",
        ],
        "correct_index": 1,
        "explanation": "Chiudere l'ACL pubblica, applicare Access Control rigoroso e verificare nei log eventuali download non autorizzati è la procedura corretta.",
    },

    # --- INTERMEDIO (6) ---
    {
        "id": "q-i1", "level": "Intermedio", "type": "log_analysis", "module_id": "mod-05-active-directory",
        "question": "Analisi Log Windows Security: 'Event ID 4769 | Service Name: MSSQLSvc/db01 | Ticket Encryption Type: 0x17 (RC4) | 42 richieste in 3 secondi da 10.20.0.15'. Quale attacco è in corso?",
        "options": ["ARP Spoofing", "Kerberoasting", "DNS Amplification", "BGP Hijacking"],
        "correct_index": 1,
        "explanation": "Decine di richieste TGS (4769) con cifratura RC4 (0x17) verso SPN di servizio in pochi secondi sono l'indicatore classico di Kerberoasting (T1558.003).",
    },
    {
        "id": "q-i2", "level": "Intermedio", "type": "log_analysis", "module_id": "mod-02-network-attacks",
        "question": "Analisi Log NDR/DNS: '10.40.0.20 -> Query TXT 4f9a8c12e7b09d44aa19f02c88e1.exfil.evil-lab.example (850 query/min)'. Cosa indica questo traffico?",
        "options": ["Normale aggiornamento Windows", "DNS Tunneling / Esfiltrazione dati via DNS", "DHCP Spoofing", "MAC Flooding"],
        "correct_index": 1,
        "explanation": "Sottodomini esadecimali ad alta entropia con elevata frequenza di query TXT verso un singolo dominio indicano DNS Tunneling (T1048.003).",
    },
    {
        "id": "q-i3", "level": "Intermedio", "type": "scenario", "module_id": "mod-13-incident-response",
        "question": "Scenario SOC: L'EDR rileva un processo ransomware attivo su `ws-admin` (10.10.0.15) che tenta connessioni SMB verso `srv-file`. Qual è la prima azione corretta?",
        "options": [
            "Staccare la corrente a tutto il Data Center",
            "Isolare l'endpoint `ws-admin` via EDR/NAC preservando memoria e log, quindi aprire un Incident e verificare gli account usati",
            "Attendere 24 ore per vedere quali altri server vengono colpiti",
            "Cancellare i log del SIEM per liberare spazio",
        ],
        "correct_index": 1,
        "explanation": "L'isolamento immediato dell'endpoint recide la propagazione laterale senza distruggere le evidenze forensi in RAM.",
    },
    {
        "id": "q-i4", "level": "Intermedio", "type": "vulnerability_id", "module_id": "mod-07-web-security",
        "question": "Identificazione vulnerabilità: Un portale web in DMZ accetta un parametro `?url=` che scarica immagini lato server e restituisce il contenuto di `http://169.254.169.254/latest/meta-data/`. Di quale vulnerabilità si tratta?",
        "options": ["Cross-Site Scripting (XSS)", "Server-Side Request Forgery (SSRF) + Cloud Metadata Abuse", "SYN Flood", "LLMNR Poisoning"],
        "correct_index": 1,
        "explanation": "Il server effettua richieste verso l'indirizzo link-local dei metadati cloud (SSRF), esponendo token IAM se IMDSv2 non è forzato.",
    },
    {
        "id": "q-i5", "level": "Intermedio", "type": "countermeasure", "module_id": "mod-03-malware",
        "question": "Quale combinazione di difese riduce sia l'MTTD sia la capacità di propagazione di un Fileless Malware basato su PowerShell?",
        "options": [
            "Solo un antivirus basato su firme hash MD5",
            "EDR comportamentale (con AMSI) + SIEM (PowerShell Script Block Logging 4104) + Zero Trust",
            "Aumentare il numero di switch Layer 2",
            "Disabilitare HTTPS sul reverse proxy",
        ],
        "correct_index": 1,
        "explanation": "I malware fileless non scrivono file su disco: richiedono telemetria comportamentale EDR, logging PowerShell 4104 nel SIEM e restrizioni Zero Trust.",
    },
    {
        "id": "q-i6", "level": "Intermedio", "type": "scenario", "module_id": "mod-14-disaster-recovery",
        "question": "Scenario DR: Il servizio 'Portale Clienti' dipende da `srv-db` (ripristino 10h) e `srv-app` (ripristino 6h, che può ripartire solo dopo `srv-db`). Se l'MTTD è 2h e l'RTO è 12h, l'RTO viene rispettato?",
        "options": [
            "Sì, il fermo totale è 8 ore",
            "No, il fermo totale è 2 + 10 + 6 = 18 ore (> 12h RTO)",
            "Sì, perché i server ripartono in parallelo ignorando le dipendenze",
            "Non è possibile calcolarlo",
        ],
        "correct_index": 1,
        "explanation": "A causa della dipendenza sequenziale `srv-app -> srv-db`, i tempi si sommano (10h + 6h) più l'MTTD (2h) = 18h, violando l'RTO di 12h.",
    },

    # --- AVANZATO (6) ---
    {
        "id": "q-a1", "level": "Avanzato", "type": "log_analysis", "module_id": "mod-05-active-directory",
        "question": "Analisi Log AD: 'Event ID 4662 | Object: DomainDNS | Properties: DS-Replication-Get-Changes-All | Source IP: 10.10.0.15 (ws-admin, NON è un Domain Controller)'. Cosa sta accadendo?",
        "options": [
            "Normale sincronizzazione DNS",
            "Attacco DCSync: un host non-DC sta replicando gli hash delle password dell'intero dominio",
            "Tentativo di Brute Force SSH",
            "Scan di vulnerabilità autorizzato",
        ],
        "correct_index": 1,
        "explanation": "Solo i Domain Controller legittimi devono invocare DS-Replication-Get-Changes-All. Da una workstation indica un attacco DCSync (T1003.006).",
    },
    {
        "id": "q-a2", "level": "Avanzato", "type": "scenario", "module_id": "mod-08-cloud-security",
        "question": "Scenario Multi-Tenant MSP: Un attaccante compromette il server web del Cliente Alpha (VLAN 100) e tenta di raggiungere il server RMM condiviso (VLAN 10) per saltare sul Cliente Beta (VLAN 200). Quale architettura blocca il pivot?",
        "options": [
            "Condividere le stesse credenziali Domain Admin su tutti i clienti",
            "Regole NGFW deny Tenant->Core, PAM per-tenant con sessioni unidirezionali dal Bastion e Zero Trust",
            "Mettere tutti i clienti nella stessa VLAN 20",
            "Disabilitare il logging per ridurre latenza",
        ],
        "correct_index": 1,
        "explanation": "Il traffico di gestione MSP deve essere strettamente unidirezionale/autenticato via PAM isolato per tenant, bloccando connessioni iniziate dal tenant verso il core o verso altri tenant.",
    },
    {
        "id": "q-a3", "level": "Avanzato", "type": "vulnerability_id", "module_id": "mod-09-container-security",
        "question": "Audit Kubernetes: Un pod applicativo esposto su Internet è configurato con `securityContext.privileged: true` e monta `/var/run/docker.sock`. Qual è il rischio principale?",
        "options": [
            "Rallentamento del protocollo NTP",
            "Container Escape immediato con compromissione root dell'intero nodo host Kubernetes",
            "Solo un avviso cosmetico nei log",
            "Perdita della configurazione DHCP",
        ],
        "correct_index": 1,
        "explanation": "Un container privilegiato o con accesso al socket container runtime permette all'attaccante di evadere sull'host sottostante (T1611).",
    },
    {
        "id": "q-a4", "level": "Avanzato", "type": "log_analysis", "module_id": "mod-10-infrastructure-security",
        "question": "Analisi Log Infrastructure: 'ESXi hv-01: SSH enabled by root from 10.20.0.15 -> esxcli vm process kill --type=force -> mass rename *.vmdk to *.locked'. Quale controllo architetturale avrebbe prevenuto l'accesso iniziale?",
        "options": [
            "Segregazione VLAN Management OOB (VLAN 10) non raggiungibile da VLAN 20 + PAM/MFA + SSH disabilitato su ESXi",
            "Attivazione del WAF sul portale pubblico",
            "Aumento della RAM sulle VM",
            "Abilitazione di IPMI su Internet",
        ],
        "correct_index": 0,
        "explanation": "L'interfaccia di gestione hypervisor non deve mai essere raggiungibile dalla VLAN utenti (20) e richiede accesso PAM con MFA.",
    },
    {
        "id": "q-a5", "level": "Avanzato", "type": "countermeasure", "module_id": "mod-05-active-directory",
        "question": "Dopo la conferma di un attacco Golden Ticket (compromissione hash KRBTGT), qual è l'operazione obbligatoria di eradicazione su Active Directory?",
        "options": [
            "Cambiare la password dell'utente standard colpito una sola volta",
            "Eseguire la doppia rotazione della password dell'account KRBTGT (a distanza di >10 ore), oltre a bonificare la persistenza Tier-0",
            "Riavviare soltanto il firewall perimetrale",
            "Disabilitare Kerberos e passare a NTLMv1",
        ],
        "correct_index": 1,
        "explanation": "Active Directory conserva sia la chiave KRBTGT corrente sia la precedente: serve una doppia rotazione per invalidare definitivamente tutti i Golden Ticket forgiati.",
    },
    {
        "id": "q-a6", "level": "Avanzato", "type": "scenario", "module_id": "mod-11-advanced-threats",
        "question": "Scenario Supply Chain CI/CD: Come si verifica in modo deterministico che l'artefatto distribuito su Kubernetes non sia stato alterato durante la pipeline di build?",
        "options": [
            "Eseguendo solo test funzionali sull'interfaccia utente",
            "Build riproducibili con verifica hash, firma crittografica immagini (Cosign), SBOM e Admission Controller che rifiuta immagini non firmate",
            "Fidandosi dei commit notturni di contributori recenti",
            "Disabilitando i test SAST lenti",
        ],
        "correct_index": 1,
        "explanation": "La verifica crittografica end-to-end (firma + SBOM + Admission Controller) impedisce il deploy di artefatti compromessi.",
    },
]


class AcademyEngine:
    def get_modules(self) -> List[Dict[str, Any]]:
        return ACADEMY_MODULES

    def get_module(self, module_id: str) -> Dict[str, Any] | None:
        return next((m for m in ACADEMY_MODULES if m["id"] == module_id), None)

    def get_drill(self) -> Dict[str, Any]:
        return INVESTIGATION_DRILL

    def get_quiz_questions(self, level: str | None = None, module_id: str | None = None) -> List[Dict[str, Any]]:
        qs = QUIZ_QUESTIONS
        if level and level != "Tutti":
            qs = [q for q in qs if q["level"].lower() == level.lower()]
        if module_id:
            qs = [q for q in qs if q["module_id"] == module_id]
        # Strip correct_index when serving questions for interactive quiz
        return [
            {k: v for k, v in q.items() if k not in ("correct_index", "explanation")}
            for q in qs
        ]

    def grade_quiz(self, answers: Dict[str, int], level: str = "Tutti") -> Dict[str, Any]:
        """Grades submitted answers {question_id: selected_option_index}."""
        evaluated = []
        correct_count = 0
        q_map = {q["id"]: q for q in QUIZ_QUESTIONS}

        for qid, selected in answers.items():
            q = q_map.get(qid)
            if not q:
                continue
            is_correct = (selected == q["correct_index"])
            if is_correct:
                correct_count += 1
            evaluated.append({
                "question_id": qid,
                "question": q["question"],
                "level": q["level"],
                "selected_index": selected,
                "selected_text": q["options"][selected] if 0 <= selected < len(q["options"]) else "Nessuna",
                "correct_index": q["correct_index"],
                "correct_text": q["options"][q["correct_index"]],
                "is_correct": is_correct,
                "explanation": q["explanation"],
            })

        total = len(evaluated)
        score_pct = round((correct_count / total) * 100.0, 1) if total > 0 else 0.0
        passed = score_pct >= 70.0
        return {
            "level": level,
            "total_questions": total,
            "correct_count": correct_count,
            "wrong_count": total - correct_count,
            "score_pct": score_pct,
            "passed": passed,
            "results": evaluated,
        }
