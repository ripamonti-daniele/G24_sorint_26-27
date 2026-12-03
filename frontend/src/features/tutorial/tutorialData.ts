import type { ActiveTab } from '../../types/cyber';

export const TUTORIAL_PROGRESS_KEY = 'ecr_tutorial_progress_v1';
export const ONBOARDING_DISMISSED_KEY = 'ecr_onboarding_dismissed';

export interface TutorialChecklistStep {
  id: string;
  order: number;
  shortTitle: string;
  title: string;
  objective: string;
  proTip: string;
  targetTab: ActiveTab;
  ctaLabel: string;
}

export interface GuidedMission {
  id: string;
  title: string;
  difficulty: 'Base' | 'Intermedio' | 'Avanzato' | 'Docente';
  duration: string;
  summary: string;
  steps: { title: string; detail: string }[];
  expectedOutcome: string;
  ctaTab: ActiveTab;
  ctaLabel: string;
  hasOffensiveActions?: boolean;
  instructorOnly?: boolean;
}

export interface BlindTraineeGuideStep {
  step: number;
  title: string;
  summary: string;
  details: string[];
  targetTab: ActiveTab;
  ctaLabel: string;
}

export interface VlanReferenceRow {
  vlanId: number;
  name: string;
  subnet: string;
  gateway: string;
  zone: string;
  tenant: string;
  basePreset: 'Condivisa' | 'Isolata';
  hardenedPreset: 'Condivisa' | 'Isolata';
  notes: string;
}

export interface SocActionGuideRow {
  action: string;
  effect: string;
  collateralRisk: string;
  rollback: string;
}

export interface TutorialFaqItem {
  id: string;
  question: string;
  answer: string;
}

export const QUICKSTART_STEPS: TutorialChecklistStep[] = [
  {
    id: 'explore-net',
    order: 1,
    shortTitle: 'Esplora Rete',
    title: '1. Esplora la Topologia MSP (Network Lab)',
    objective:
      'Familiarizza con i 36 dispositivi aziendali distribuiti su 10 VLAN e apri il DeviceInspector per esaminare IP, subnet, firewall e servizi.',
    proTip:
      'Usa "Test Raggiungibilità L2/L3" in alto a destra per verificare in tempo reale se due nodi comunicano prima ancora di lanciare qualsiasi scenario.',
    targetTab: 'network-lab',
    ctaLabel: 'Apri Network Lab',
  },
  {
    id: 'set-config-a',
    order: 2,
    shortTitle: 'Difese (Config A)',
    title: '2. Verifica & Imposta Difese Iniziali (Config A)',
    objective:
      'Accedi al SOC & Defense Center, scheda "Sistema di Difesa (16)", e verifica il preset minimo (Lab Baseline / Config A) e gli effetti su MTTD/MTTR.',
    proTip:
      'Puoi abilitare/disabilitare singoli controlli (EDR, PAM, Network Segmentation, Immutable Backup) anche su livello di maturità L1–L3.',
    targetTab: 'soc',
    ctaLabel: 'Controlla 16 Difese',
  },
  {
    id: 'launch-attack',
    order: 3,
    shortTitle: 'Lancia Attacco',
    title: '3. Simula un Attacco o una Kill Chain (Simulator)',
    objective:
      'Seleziona una tecnica tra le 89 disponibili o un’Attack Chain multi-stadio ed eseguila in modalità "Passo-Passo", "Stream Live" oppure "Esegui Subito".',
    proTip:
      'In modalità Passo-Passo puoi fermare la catena tra un tick e l’altro per applicare contenimenti SOC sull’host pivot prima che il malware si propaghi.',
    targetTab: 'simulator',
    ctaLabel: 'Apri Attack Simulator',
  },
  {
    id: 'triage-contain',
    order: 4,
    shortTitle: 'Rileva & Contieni',
    title: '4. Analizza Alert & Contieni in SOC Console',
    objective:
      'Esamina gli alert nella coda SIEM/EDR/IDS, apri "Evidenze", gestisci il triage (Indaga / Conferma TP / Archivia FP) e isola il nodo compromesso.',
    proTip:
      'Attenzione a non isolare infrastruttura condivisa sana come dc-01 (VLAN 40) o ngfw-01: causeresti un Danno Collaterale con violazione SLA.',
    targetTab: 'soc',
    ctaLabel: 'Vai alla SOC Console',
  },
  {
    id: 'assess-risk',
    order: 5,
    shortTitle: 'Valuta Rischio',
    title: '5. Misura Impatto Business, SLA & Monte Carlo',
    objective:
      'Osserva nella vista Risk & Impact Analysis i servizi business degradati/down, lo stato SLA per tenant, i costi stimati e la distribuzione Monte Carlo a 1.000 run.',
    proTip:
      'Qui puoi distinguere esattamente tra costi dovuti all’attacco e costi generati da errori di contenimento collaterale (impact_source).',
    targetTab: 'risk',
    ctaLabel: 'Apri Risk Analytics',
  },
  {
    id: 'harden-reset',
    order: 6,
    shortTitle: 'Hardening & Reset',
    title: '6. Esegui Reset Atomico & Confronta Config B',
    objective:
      'Usa "Reset" in topbar (oppure "Hardened MSP") per riportare istantaneamente rete, SLA e alert a zero, poi confronta Config A vs B.',
    proTip:
      'Il Reset Atomico azzera attacchi, regole SOC-BLK-* e isolamenti preservando invece eventuali dispositivi o subnet custom salvati nel Network Lab.',
    targetTab: 'soc',
    ctaLabel: 'Confronta Config A vs B',
  },
];

export const GUIDED_MISSIONS: GuidedMission[] = [
  {
    id: 'mission-1',
    title: 'Missione 1 — Il Tuo Primo Attacco & Anatomia della Rete MSP',
    difficulty: 'Base',
    duration: '5 min',
    summary:
      'Esplora la topologia multi-tenant a 36 nodi, verifica la raggiungibilità L2/L3 reale e segui un attacco passo-passo dal perimetro DMZ verso la rete interna.',
    hasOffensiveActions: true,
    steps: [
      {
        title: 'Esplora dispositivi & proprietari',
        detail:
          'Apri Enterprise Network Lab, clicca su web-dmz (VLAN 50) e dc-01 (VLAN 40) per ispezionare porte aperte, servizi e protezioni nel DeviceInspector a destra.',
      },
      {
        title: 'Verifica la raggiungibilità L2/L3',
        detail:
          'Clicca "Test Raggiungibilità L2/L3", prova "Internet / WAN → web-dmz" su porta 443 TCP (consentito da FW-01) e confrontalo con "Internet → srv-db" su porta 5432 (bloccato da FW-99).',
      },
      {
        title: 'Esegui un attacco Passo-Passo',
        detail:
          'Vai in Cyber Attack Simulator, seleziona "SQL Injection (sqli)" da internet a web-dmz, clicca "Passo-Passo" e avanza con "Step" leggendo prerequisiti, regole e Timeline Eventi.',
      },
    ],
    expectedOutcome:
      'Comprendi come NetworkEngine applica VLAN, routing e regole NGFW e perché un attacco riesce solo se esiste un percorso valido e le difese corrispondenti sono disattive.',
    ctaTab: 'network-lab',
    ctaLabel: 'Inizia nel Network Lab →',
  },
  {
    id: 'mission-2',
    title: 'Missione 2 — Dimostrare il ROI della Sicurezza: Config A vs Config B',
    difficulty: 'Intermedio',
    duration: '10 min',
    summary:
      'Simula la compromissione a catena di un MSP verso due tenant clienti sul preset base, poi dimostra numericamente il risparmio ottenibile con il preset Hardened.',
    hasOffensiveActions: true,
    steps: [
      {
        title: 'Lancia l’Attack Chain su Config A',
        detail:
          'Assicurati che in alto sia selezionato "Lab Baseline", apri Simulator → "Attack Chain" e avvia "Compromissione MSP & Pivot Cross-Tenant" con "Esegui Catena".',
      },
      {
        title: 'Analizza impatto Cross-Tenant',
        detail:
          'Apri Risk & Impact Analysis e osserva la propagazione verso tenant-alpha (172.16.100.0/24) e tenant-beta (172.16.200.0/24), la violazione RTO e la curva Monte Carlo P90.',
      },
      {
        title: 'Reset & Confronto Config A vs B',
        detail:
          'Premi "Reset" in topbar (oppure seleziona "Hardened MSP"), poi vai in SOC & Defense Center → "Confronto Config A vs B" per misurare nodi salvati, riduzione MTTD/MTTR ed euro risparmiati.',
      },
    ],
    expectedOutcome:
      'Ottieni dati quantitativi pronti per report executive che dimostrano come segmentazione VLAN 100/200, EDR, PAM e Backup WORM blocchino i movimenti laterali.',
    ctaTab: 'simulator',
    ctaLabel: 'Apri Attack Chain →',
  },
  {
    id: 'mission-3',
    title: 'Missione 3 — SOC Realistico: Alert Fatigue, Danno Collaterale & Rollback',
    difficulty: 'Avanzato',
    duration: '10 min',
    summary:
      'Allenati al triage tra veri attacchi e falsi positivi di rumore MSP, scopri l’impatto economico di un contenimento affrettato e applica il rollback reversibile.',
    hasOffensiveActions: false,
    steps: [
      {
        title: 'Attiva Alert Fatigue (Noise: MEDIUM)',
        detail:
          'Nella barra superiore di SOC & Defense Center imposta "Noise: MEDIUM". Nella coda alert appariranno eventi benigni realistici (es. script RMM, Veeam Backup, scan OpenVAS).',
      },
      {
        title: 'Esegui Triage tramite il drawer Evidenze',
        detail:
          'Espandi "Evidenze" su ciascun alert: controlla change ticket, processo firmato e source VLAN; clicca "Archivia FP" sui falsi positivi e "Indaga" / "Conferma TP" sui sospetti reali.',
      },
      {
        title: 'Osserva il Danno Collaterale su dc-01 & esegui Rollback',
        detail:
          'Prova a isolare il nodo sano critico "Primary Domain Controller (dc-01, VLAN 40)". Osserva il banner di allerta collaterale, l’impatto SLA in Risk Analytics, poi clicca "Rollback Isolamento" (o "Rimuovi Isolamento") per ripristinare tutto.',
      },
    ],
    expectedOutcome:
      'Apprendi a correlare le evidenze riducendo i falsi positivi e ad applicare contenimenti chirurgici senza fermare Active Directory, DNS o servizi dei tenant.',
    ctaTab: 'soc',
    ctaLabel: 'Vai alla SOC Console →',
  },
  {
    id: 'mission-4',
    title: 'Missione 4 — Gestire un’Esercitazione d’Aula Blind SOC',
    difficulty: 'Docente',
    duration: '15 min',
    summary:
      'Coordina una simulazione multi-utente dal vivo: tu orchestri scenari e rumore in incognito, mentre gli allievi investigano senza spoiler fino al Debriefing finale.',
    instructorOnly: true,
    steps: [
      {
        title: 'Crea una stanza Blind SOC come Instructor',
        detail:
          'Clicca "Modalità Aula (Blind SOC)" nella sidebar e premi "Crea Stanza Blind SOC": otterrai un codice SRN-XXXX da proiettare agli allievi.',
      },
      {
        title: 'Fai entrare i Trainee & orchestra attacchi',
        detail:
          'I Trainee entrano inserendo il codice SRN-XXXX (vedono solo alert sanitizzati senza MITRE ID né flag TP/FP e Network Lab in sola lettura). Attiva "Noise: HIGH" e avvia una chain o un attacco.',
      },
      {
        title: 'Rivela Debriefing & Esporta Report',
        detail:
          'Al termine dell’esercizio premi "Reveal Debriefing": si sblocca la Scorecard 0–100 (MTTD/MTTR, triage e collaterali) e puoi scaricare il report completo in Markdown (.md) o JSON.',
      },
    ],
    expectedOutcome:
      'Conduci lezioni pratiche realistiche dietro NAT condiviso (con WebSocket sincronizzati in tempo reale) e raccogli metriche oggettive di valutazione.',
    ctaTab: 'soc',
    ctaLabel: 'Prepara SOC Console →',
  },
];

export const BLIND_TRAINEE_GUIDE_STEPS: BlindTraineeGuideStep[] = [
  {
    step: 1,
    title: '1. Osserva Telemetria Live & Topologia in Sola Lettura',
    summary:
      'Usa Dashboard e Network Lab per capire quali zone e tenant esistono e verificare quali host mostrano degrado o disservizi.',
    details: [
      'Apri Network Lab e clicca sui nodi per leggere IP, VLAN, servizi esposti e dipendenze.',
      'Puoi usare liberamente "Test Raggiungibilità L2/L3" per verificare i percorsi di rete tra segmenti senza modificare la topologia.',
    ],
    targetTab: 'network-lab',
    ctaLabel: 'Ispeziona Network Lab',
  },
  {
    step: 2,
    title: '2. Triage SOC con Drawer Evidenze (TP vs FP)',
    summary:
      'Non tutti gli alert in coda sono malevoli: usa gli indizi tecnici per distinguere attività di manutenzione MSP da anomalie reali.',
    details: [
      'Clicca "Evidenze" su ogni alert e verifica change ticket (es. CHG-*), processo firmato, VLAN di origine ed esito MFA/PAM.',
      'Usa "Indaga", "Conferma TP" sui potenziali attacchi e "Archivia FP" sui falsi positivi; evita di sprecare azioni di contenimento sui falsi allarmi.',
    ],
    targetTab: 'soc',
    ctaLabel: 'Apri SOC Console',
  },
  {
    step: 3,
    title: '3. Contenimento Chirurgico & Rollback Immediato',
    summary:
      'Isolare risorse core sane (come dc-01 su VLAN 40, srv-dns, srv-rmm o ngfw-01) propaga downtime sui tenant clienti.',
    details: [
      'Se appare il banner giallo "Danno Collaterale Attivo", controlla subito i tenant coinvolti in Risk Analytics.',
      'Tutte le azioni di contenimento sono reversibili: usa "Rollback Isolamento", "Rimuovi Regola NGFW" o "Riabilita Account" appena rilevi un errore.',
    ],
    targetTab: 'risk',
    ctaLabel: 'Verifica SLA Tenant',
  },
  {
    step: 4,
    title: '4. Scorecard Finale & Debriefing con l’Instructor',
    summary:
      'Al termine della sessione l’Instructor sbloccherà la verità completa (attacco reale, MITRE ID, veri vs falsi positivi e pagella 0–100).',
    details: [
      'La Scorecard premia il rapido rilevamento (MTTD), il triage accurato dei True/False Positive e penalizza danni collaterali non revocati.',
      'Dopo il Reveal potrai scaricare l’Incident & Debriefing Report in formato Markdown o JSON direttamente dal pannello Debriefing.',
    ],
    targetTab: 'academy',
    ctaLabel: 'Ripassa in Academy',
  },
];

export const NODE_STATUS_LEGEND = [
  {
    status: 'healthy' as const,
    label: 'HEALTHY / ONLINE',
    meaning: 'Dispositivo operativo al 100%, nessun impatto rilevato e traffico di rete regolare.',
  },
  {
    status: 'exposed' as const,
    label: 'EXPOSED',
    meaning: 'Nodo raggiungibile con superficie/porte vulnerabili esposte o raggiunto indirettamente senza cifratura/down.',
  },
  {
    status: 'degraded' as const,
    label: 'DEGRADED (o Collaterale)',
    meaning: 'Servizio rallentato o parzialmente indisponibile per flood/saturazione oppure per Danno Collaterale da dipendenza (depends_on / hosted_on).',
  },
  {
    status: 'compromised' as const,
    label: 'COMPROMISED',
    meaning: 'Host violato con successo dall’attaccante (es. RCE, furto credenziali, movimento laterale attivo).',
  },
  {
    status: 'encrypted' as const,
    label: 'ENCRYPTED',
    meaning: 'Dati cifrati da Ransomware / Wiper; richiede ripristino da Backup Immutabile WORM o Rebuild.',
  },
  {
    status: 'isolated' as const,
    label: 'ISOLATED (SOC)',
    meaning: 'Host reciso dalla rete tramite azione EDR/NAC del SOC: blocca ogni propagazione da/verso il nodo (reversibile con unisolate).',
  },
  {
    status: 'down' as const,
    label: 'OFFLINE / DOWN',
    meaning: 'Nodo completamente irraggiungibile per arresto infrastrutturale, DDoS volumetrico o caduta dell’hypervisor sottostante.',
  },
];

export const MSP_VLANS_TABLE: VlanReferenceRow[] = [
  { vlanId: 10, name: 'Management & OOB', subnet: '10.10.0.0/24', gateway: '10.10.0.1', zone: 'Data Center', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'Bastion/RMM, Hypervisor e gestione MSP.' },
  { vlanId: 20, name: 'Corporate Users', subnet: '10.20.0.0/24', gateway: '10.20.0.1', zone: 'Corporate LAN', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'Workstation Admin, Finance & DevOps.' },
  { vlanId: 30, name: 'Application Servers', subnet: '10.30.0.0/24', gateway: '10.30.0.1', zone: 'Server Farm', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'ERP, File/Mail Server, Registry K8s.' },
  { vlanId: 40, name: 'Database & Core AD', subnet: '10.40.0.0/24', gateway: '10.40.0.1', zone: 'Active Directory', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'Domain Controller dc-01 & Core PostgreSQL.' },
  { vlanId: 50, name: 'DMZ Public Services', subnet: '10.50.0.0/24', gateway: '10.50.0.1', zone: 'DMZ', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'NGFW, WAF, Load Balancer, Portal Web & VPN.' },
  { vlanId: 60, name: 'Security Operations (SOC)', subnet: '10.60.0.0/24', gateway: '10.60.0.1', zone: 'SOC', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'SIEM, EDR Manager & Vulnerability Scanner.' },
  { vlanId: 70, name: 'Backup & Disaster Recovery', subnet: '10.70.0.0/24', gateway: '10.70.0.1', zone: 'Backup & DR', tenant: 'sorint-core', basePreset: 'Condivisa', hardenedPreset: 'Condivisa', notes: 'Ospita Backup Server e Immutable Vault (WORM).' },
  { vlanId: 80, name: 'Guest Wi-Fi & IoT', subnet: '10.80.0.0/24', gateway: '10.80.0.1', zone: 'Corporate LAN', tenant: 'sorint-core', basePreset: 'Isolata', hardenedPreset: 'Isolata', notes: 'Rete ospiti/IoT sempre isolata dal core aziendale.' },
  { vlanId: 100, name: 'Tenant Alpha (Retail Corp)', subnet: '172.16.100.0/24', gateway: '172.16.100.1', zone: 'Tenant Alpha', tenant: 'tenant-alpha', basePreset: 'Condivisa', hardenedPreset: 'Isolata', notes: 'Isolata automaticamente abilitando Network Segmentation.' },
  { vlanId: 200, name: 'Tenant Beta (FinTech SpA)', subnet: '172.16.200.0/24', gateway: '172.16.200.1', zone: 'Tenant Beta', tenant: 'tenant-beta', basePreset: 'Condivisa', hardenedPreset: 'Isolata', notes: 'Isolata su Hardened MSP contro pivot da Alpha/Core.' },
];

export const SOC_ACTIONS_MATRIX: SocActionGuideRow[] = [
  {
    action: 'Isola Endpoint (EDR/NAC)',
    effect: 'Imposta stato ISOLATED (avail 0%) e recide i link attivi del nodo fermando ogni pivot e propagazione.',
    collateralRisk: 'Alto se applicato a nodi sani/condivisi (dc-01, srv-dns, ngfw-01, srv-rmm): propaga degrado ai workload dipendenti.',
    rollback: '"Rimuovi Isolamento" in SOC Console / Banner Collaterale / DeviceInspector (riattiva i soli link disattivati dal SOC).',
  },
  {
    action: 'Blocco NGFW Emergenza (Priority 1)',
    effect: 'Inserisce in cima al NGFW una regola DENY (SOC-BLK-*) valutata dal NetworkEngine prima di FW-01..FW-99.',
    collateralRisk: 'Medio/Alto se blocca subnet interne ampie (es. 10.0.0.0/8) invece dell’IP attaccante specifico (es. 203.0.113.10).',
    rollback: '"Rimuovi Regola" in Contenimenti Reversibili / Banner Collaterale (POST /api/soc/unblock-ngfw).',
  },
  {
    action: 'IAM Disabilita Account',
    effect: 'Blocca l’utente sull’host e impedisce attacchi credential/brute-force quando tutti gli account target sono disabilitati.',
    collateralRisk: 'Degrada servizi critici se disabiliti un account privilegiato o service account sano (es. svc_sql_spn su dc-01).',
    rollback: '"Riabilita Account" nella strip Contenimenti Reversibili (POST /api/soc/enable-account).',
  },
  {
    action: 'Ripristina da Backup WORM',
    effect: 'Ripristina nodo HEALTHY al 100%, azzera compromised_via, ricollega la rete e revoca eventuali danni collaterali.',
    collateralRisk: 'Nessuno: verifica l’integrità tramite Immutable Backup se abilitato sulle difese o su vault-imm.',
    rollback: 'Stato pulito finale (per riportare l’intera infrastruttura a zero usa "Reset").',
  },
];

export const ROLE_MATRIX = [
  {
    role: 'Modalità Solo (Sandbox)',
    badge: 'Predefinito · Autonomia Totale',
    accent: 'border-cyan-500/40 bg-cyan-950/15 text-cyan-300',
    permissions: [
      'Crea ed edita topologie personalizzate nel Network Lab',
      'Avvia tutti gli 89 attacchi e le Attack Chain (Run/Stream/Step)',
      'Configura 16 difese, Alert Fatigue e confronta Config A vs B',
      'Esegue Reset Atomico e scarica Incident Report (.MD / .JSON)',
    ],
  },
  {
    role: 'Instructor (Red / Trainer)',
    badge: 'Modalità Aula · Regia Completa',
    accent: 'border-indigo-500/40 bg-indigo-950/15 text-indigo-300',
    permissions: [
      'Crea stanza condivisa con codice SRN-XXXX e segreto instructor_key',
      'Sceglie preset, lancia attacchi/chain, attiva Alert Fatigue deterministica',
      'Vede verità completa in tempo reale e controlla i progressi dei Trainee',
      'Sblocca "Reveal Debriefing" generando Scorecard 0–100 e Reset nuovo round',
    ],
  },
  {
    role: 'Trainee (Blue / SOC Analyst)',
    badge: 'Blind SOC · Zero Spoiler Lato Server',
    accent: 'border-amber-500/40 bg-amber-950/15 text-amber-300',
    permissions: [
      'Entra con codice SRN-XXXX; riceve alert sanitizzati senza MITRE ID né flag TP/FP',
      'Simulatore nascosto e Network Lab in sola lettura (Test L2/L3 consentito)',
      'Esegue triage TP/FP via Evidenze, isolamento host, blocchi NGFW e rollback',
      'API offensive/reset protette con 403; debrief & export sbloccati dopo Reveal',
    ],
  },
];

export const TUTORIAL_FAQS: TutorialFaqItem[] = [
  {
    id: 'faq-reset',
    question: 'Cosa fa esattamente il Reset Atomico?',
    answer:
      'Il Reset Atomico cancella e attende eventuali task live attivi, incrementa state_epoch (scartando vecchi pacchetti WebSocket in coda), ripristina tutti i nodi a healthy, elimina alert, incidenti, regole dinamiche NGFW (SOC-BLK-*), account disabilitati ed eventi collaterali riportando gli SLA tenant al 100%. Allo stesso tempo preserva le modifiche strutturali intenzionali (nuovi nodi, IP o link) che hai salvato nel Network Lab.',
  },
  {
    id: 'faq-auth',
    question: 'Differenza tra Modalità Ospite e Account & Cloud Sync?',
    answer:
      'La Modalità Ospite isola il tuo workspace in memoria sul server tramite identificativo browser X-Session-Id (zero configurazione richiesta, salvo REQUIRE_AUTH=true). Creando un Account ed effettuando il login, topologie custom, chain salvate, tab attiva e storico simulazioni/quiz vengono sincronizzati sul database PostgreSQL.',
  },
  {
    id: 'faq-safety',
    question: 'La piattaforma esegue malware reale o genera traffico verso reti esterne?',
    answer:
      'No. Enterprise Cyber Range è al 100% deterministico e sintetico: SimulationEngine e NetworkEngine valutano grafi NetworkX, regole CIDR/VLAN e prerequisiti di difesa interamente in memoria, senza mai eseguire exploit binari né contattare host esterni.',
  },
  {
    id: 'faq-nat',
    question: 'Come prepararsi per un’aula numerosa dietro lo stesso IP/NAT aziendale?',
    answer:
      'Quando più studenti si collegano dallo stesso laboratorio universitario o VPN aziendale con un unico IP pubblico, chi amministra il deploy Railway può impostare la variabile d’ambiente RATE_LIMIT_SCALE (es. 4.0 fino a 20.0, verificabile su /api/health) per moltiplicare le soglie anti-flooding, e attivare opzionalmente REQUIRE_AUTH=true per disabilitare la modalità ospite.',
  },
];
