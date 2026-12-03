import React, { useEffect, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Lock,
  Plus,
  Route,
  Server,
  Shield,
  Trash2,
  Unlock,
  Users,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { DeviceIcon, STATUS_STYLES } from '../../components/DeviceIcon';
import { useCyberStore } from '../../store/useCyberStore';
import type {
  Device,
  FirewallRule,
  RouteEntry,
  ServiceEntry,
  UserAccount,
  VlanConfig,
} from '../../types/cyber';

interface DeviceInspectorProps {
  device: Device;
  allDevices: Device[];
  vlans: VlanConfig[];
  tenants: string[];
  onChange: (updated: Device) => void;
  onDelete: (deviceId: string) => void;
  onClose: () => void;
  readOnly?: boolean;
}

export const DeviceInspector: React.FC<DeviceInspectorProps> = ({
  device,
  allDevices,
  vlans,
  tenants,
  onChange,
  onDelete,
  onClose,
  readOnly = false,
}) => {
  const { uiMode, applySimState, setToast, setError, setActiveTab } = useCyberStore();

  const [openSection, setOpenSection] = useState<'none' | 'svc' | 'sec' | 'acl'>(
    uiMode === 'expert' ? 'sec' : 'none'
  );

  useEffect(() => {
    setOpenSection(uiMode === 'expert' ? 'sec' : 'none');
  }, [uiMode]);

  // New Service form
  const [newSvcName, setNewSvcName] = useState('Custom-App');
  const [newSvcPort, setNewSvcPort] = useState(8080);
  const [newSvcProto, setNewSvcProto] = useState('TCP');

  // New Firewall Rule form
  const [newRuleAction, setNewRuleAction] = useState<'allow' | 'deny'>('deny');
  const [newRuleSrc, setNewRuleSrc] = useState('0.0.0.0/0');
  const [newRuleDst, setNewRuleDst] = useState('10.30.0.0/24');
  const [newRulePort, setNewRulePort] = useState('445');
  const [newRuleProto, setNewRuleProto] = useState('TCP');
  const [newRuleDesc, setNewRuleDesc] = useState('Regola personalizzata');

  // New Route form
  const [newRouteDst, setNewRouteDst] = useState('10.99.0.0/24');
  const [newRouteHop, setNewRouteHop] = useState('ngfw-01');

  // New User form
  const [newUser, setNewUser] = useState('');
  const [newUserRole, setNewUserRole] = useState('standard');

  const stStyle = STATUS_STYLES[device.status] || STATUS_STYLES.healthy;

  const updateField = <K extends keyof Device>(key: K, value: Device[K]) => {
    if (readOnly) return;
    onChange({ ...device, [key]: value });
  };

  const toggleProtection = (key: keyof Device['protections']) => {
    if (readOnly) return;
    onChange({
      ...device,
      protections: { ...device.protections, [key]: !device.protections[key] },
    });
  };

  const addService = () => {
    const entry: ServiceEntry = {
      name: newSvcName || 'Service',
      port: Number(newSvcPort) || 80,
      protocol: newSvcProto,
      version: '1.0',
      running: true,
      vulnerable: false,
    };
    updateField('services', [...device.services, entry]);
  };

  const addRule = () => {
    const rule: FirewallRule = {
      id: `ACL-${Math.floor(100 + Math.random() * 899)}`,
      priority: 5,
      action: newRuleAction,
      src_cidr: newRuleSrc,
      dst_cidr: newRuleDst,
      protocol: newRuleProto,
      port: newRulePort,
      enabled: true,
      description: newRuleDesc,
    };
    updateField('firewall_rules', [rule, ...device.firewall_rules]);
  };

  const addRoute = () => {
    const rt: RouteEntry = {
      destination: newRouteDst,
      next_hop: newRouteHop,
      interface: 'eth0',
      metric: 10,
    };
    updateField('routes', [...device.routes, rt]);
  };

  const addUser = () => {
    if (!newUser.trim()) return;
    const u: UserAccount = {
      username: newUser.trim(),
      role: newUserRole,
      mfa_enabled: device.protections.mfa,
      privileged: newUserRole !== 'standard',
      password_strength: 'medium',
      disabled: false,
      compromised: false,
      kerberoastable: false,
      asrep_roastable: false,
    };
    updateField('users', [...device.users, u]);
    setNewUser('');
  };

  const handleSocIsolateOrRestore = async () => {
    try {
      let nextState = null;
      if (device.status === 'isolated') {
        const res = await api.socUnisolate(device.id);
        setToast(res.message);
        nextState = res.state ?? null;
      } else {
        const res = await api.socIsolate(device.id);
        setToast(
          res.collateral_damage
            ? `${res.message} ⚠ Danno collaterale su ${res.collateral_damage.affected_device_ids.length} workload`
            : res.message
        );
        nextState = res.state ?? null;
      }
      applySimState(nextState ?? (await api.getState()), { forceEpoch: true });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Errore azione SOC');
    }
  };

  const isL3Router = ['router', 'switch_l3', 'ngfw', 'firewall'].includes(device.device_type);
  const isFw = ['firewall', 'ngfw', 'waf', 'vpn_gateway'].includes(device.device_type);
  const isSwitch = ['switch_l2', 'switch_l3'].includes(device.device_type);

  return (
    <div className="w-[420px] shrink-0 border-l border-slate-800 bg-[#091120] flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="p-4 border-b border-slate-800 flex items-start justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className={`p-2.5 rounded-xl border ${stStyle.border} ${stStyle.bg} shrink-0`}>
            <DeviceIcon deviceType={device.device_type} className={`w-5 h-5 ${stStyle.text}`} />
          </div>
          <div className="min-w-0">
            <h3 className="text-base font-bold text-white truncate">{device.name}</h3>
            <div className="flex flex-wrap items-center gap-2 mt-1">
              <span className="text-xs font-mono text-slate-300">{device.device_type}</span>
              <span className={`px-2 py-0.5 rounded text-xs font-mono border ${stStyle.badge}`}>
                {stStyle.label}
              </span>
            </div>
          </div>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Section 1: Stato & Azione Rapida */}
      <div className="p-4 border-b border-slate-800/80 bg-[#070d19] space-y-3">
        <div className="grid grid-cols-3 gap-2 text-xs font-mono">
          <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
            <div className="text-slate-400">AVAIL</div>
            <div
              className={`text-sm font-bold ${
                device.availability < 50 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {device.availability}%
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
            <div className="text-slate-400">LATENCY</div>
            <div className="text-sm font-bold text-slate-100">{device.latency_ms}ms</div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800">
            <div className="text-slate-400">CPU</div>
            <div
              className={`text-sm font-bold ${
                device.cpu_load > 85 ? 'text-orange-400' : 'text-cyan-400'
              }`}
            >
              {device.cpu_load}%
            </div>
          </div>
        </div>

        <div className={readOnly ? 'grid grid-cols-1 gap-2' : 'grid grid-cols-2 gap-2.5'}>
          <button
            onClick={handleSocIsolateOrRestore}
            className={`py-2 px-3 rounded-xl text-xs font-bold flex items-center justify-center gap-1.5 border transition ${
              device.status === 'isolated'
                ? 'bg-emerald-500/20 border-emerald-500/45 text-emerald-200 hover:bg-emerald-500/30'
                : 'bg-violet-500/20 border-violet-500/45 text-violet-200 hover:bg-violet-500/30'
            }`}
          >
            {device.status === 'isolated' ? (
              <>
                <Unlock className="w-4 h-4" /> Rimuovi Isolamento
              </>
            ) : (
              <>
                <Lock className="w-4 h-4" /> Isola via SOC
              </>
            )}
          </button>
          {!readOnly && (
            <button
              onClick={() => setActiveTab('simulator')}
              className="py-2 px-3 rounded-xl text-xs font-bold bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-200 transition"
            >
              Simula Attacco →
            </button>
          )}
        </div>
      </div>

      {/* Scrollable Body: Section 2 (Rete & VLAN) + Section 3 (Accordions Avanzati) */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4 text-sm">
        {readOnly && (
          <div className="px-3 py-2 rounded-xl bg-amber-500/15 border border-amber-500/40 text-xs text-amber-200 font-semibold">
            Sola Lettura (Blind SOC) — Solo azioni di contenimento SOC consentite
          </div>
        )}

        <fieldset disabled={readOnly} className="space-y-4 min-w-0">
          {/* Section 2: Rete & VLAN */}
          <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 space-y-3">
            <h4 className="text-sm font-bold text-white">Rete &amp; VLAN</h4>

            <div>
              <label className="text-xs font-semibold text-slate-300 block mb-1">
                Nome Dispositivo
              </label>
              <input
                value={device.name}
                onChange={(e) => updateField('name', e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Tenant</label>
                <input
                  list="tenant-options"
                  value={device.tenant_id}
                  onChange={(e) => updateField('tenant_id', e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                />
                <datalist id="tenant-options">
                  {tenants.map((t) => (
                    <option key={t} value={t} />
                  ))}
                </datalist>
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">VLAN ID</label>
                <input
                  type="number"
                  value={device.vlan_id}
                  onChange={(e) => updateField('vlan_id', Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                />
                {vlans.length > 0 && (
                  <div className="text-xs text-slate-400 mt-1 truncate">
                    {vlans.find((v) => v.vlan_id === device.vlan_id)?.name || 'VLAN Custom'}
                  </div>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Indirizzo IP</label>
                <input
                  value={device.ip || ''}
                  onChange={(e) => updateField('ip', e.target.value)}
                  placeholder="10.20.0.15"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-300 font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Subnet</label>
                <input
                  value={device.subnet}
                  onChange={(e) => updateField('subnet', e.target.value)}
                  placeholder="10.20.0.0/24"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Gateway</label>
                <input
                  value={device.gateway || ''}
                  onChange={(e) => updateField('gateway', e.target.value || null)}
                  placeholder="10.20.0.1"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">Zona</label>
                <input
                  value={device.zone}
                  onChange={(e) => updateField('zone', e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                />
              </div>
            </div>

            {isSwitch && (
              <div>
                <label className="text-xs font-semibold text-slate-300 block mb-1">
                  Allowed VLANs (Trunk)
                </label>
                <input
                  value={device.allowed_vlans.join(', ')}
                  onChange={(e) =>
                    updateField(
                      'allowed_vlans',
                      e.target.value
                        .split(',')
                        .map((x) => parseInt(x.trim(), 10))
                        .filter((n) => !Number.isNaN(n))
                    )
                  }
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                />
              </div>
            )}

            {uiMode === 'expert' && (
              <div className="space-y-3 pt-2 border-t border-slate-800">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs font-semibold text-slate-300 block mb-1">OS</label>
                    <input
                      value={device.os}
                      onChange={(e) => updateField('os', e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="text-xs font-semibold text-slate-300 block mb-1">DNS</label>
                    <input
                      value={device.dns_server || ''}
                      onChange={(e) => updateField('dns_server', e.target.value || null)}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs font-semibold text-slate-300 block mb-1">
                      Record Dati
                    </label>
                    <input
                      type="number"
                      value={device.data_records}
                      onChange={(e) => updateField('data_records', Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono"
                    />
                  </div>
                  <div>
                    <label className="text-xs font-semibold text-slate-300 block mb-1">
                      Ripristino (h)
                    </label>
                    <input
                      type="number"
                      step="0.5"
                      value={device.recovery_hours}
                      onChange={(e) => updateField('recovery_hours', Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-xs font-semibold text-slate-300 block mb-1">
                    Ospitato su (Hypervisor)
                  </label>
                  <select
                    value={device.hosted_on || ''}
                    onChange={(e) => updateField('hosted_on', e.target.value || null)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="">Nessuno (Hardware / Standalone)</option>
                    {allDevices
                      .filter((d) => d.id !== device.id)
                      .map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name} ({d.id})
                        </option>
                      ))}
                  </select>
                </div>
                <label className="flex items-center gap-2 text-xs text-slate-200">
                  <input
                    type="checkbox"
                    checked={device.dhcp_enabled}
                    onChange={(e) => updateField('dhcp_enabled', e.target.checked)}
                    className="accent-cyan-500"
                  />
                  <span>DHCP Client abilitato</span>
                </label>
              </div>
            )}
          </div>

          {/* Section 3: Collapsible Advanced Accordions */}
          {/* Accordion A: Servizi & Porte */}
          <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => setOpenSection(openSection === 'svc' ? 'none' : 'svc')}
              className="w-full px-4 py-3 flex items-center justify-between text-left hover:bg-slate-800/40"
            >
              <span className="text-sm font-bold text-white flex items-center gap-2">
                <Server className="w-4 h-4 text-cyan-400" />
                Porte &amp; Servizi ({device.services.length})
              </span>
              {openSection === 'svc' ? (
                <ChevronUp className="w-4 h-4 text-slate-400" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" />
              )}
            </button>

            {openSection === 'svc' && (
              <div className="p-4 pt-1 border-t border-slate-800 space-y-3 text-xs">
                <div className="space-y-2">
                  {device.services.map((svc, idx) => (
                    <div
                      key={`${svc.name}-${idx}`}
                      className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2"
                    >
                      <div>
                        <div className="font-semibold text-white text-sm">
                          {svc.name}{' '}
                          <span className="font-mono text-cyan-300">
                            :{svc.port}/{svc.protocol}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 mt-1">
                          <label className="flex items-center gap-1.5 text-slate-300">
                            <input
                              type="checkbox"
                              checked={svc.running}
                              onChange={() => {
                                const next = [...device.services];
                                next[idx] = { ...svc, running: !svc.running };
                                updateField('services', next);
                              }}
                            />
                            Attivo
                          </label>
                          <label className="flex items-center gap-1.5 text-amber-300">
                            <input
                              type="checkbox"
                              checked={svc.vulnerable}
                              onChange={() => {
                                const next = [...device.services];
                                next[idx] = { ...svc, vulnerable: !svc.vulnerable };
                                updateField('services', next);
                              }}
                            />
                            Vulnerabile {svc.cve ? `(${svc.cve})` : ''}
                          </label>
                        </div>
                      </div>
                      <button
                        onClick={() =>
                          updateField(
                            'services',
                            device.services.filter((_, i) => i !== idx)
                          )
                        }
                        className="p-1.5 text-slate-400 hover:text-red-400"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))}
                  {device.services.length === 0 && (
                    <div className="text-slate-400 italic py-2">Nessun servizio configurato.</div>
                  )}
                </div>

                <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2">
                  <div className="font-semibold text-slate-200">Aggiungi Servizio</div>
                  <div className="grid grid-cols-3 gap-2">
                    <input
                      value={newSvcName}
                      onChange={(e) => setNewSvcName(e.target.value)}
                      placeholder="Nome"
                      className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
                    />
                    <input
                      type="number"
                      value={newSvcPort}
                      onChange={(e) => setNewSvcPort(Number(e.target.value))}
                      placeholder="Porta"
                      className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono"
                    />
                    <select
                      value={newSvcProto}
                      onChange={(e) => setNewSvcProto(e.target.value)}
                      className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700"
                    >
                      <option value="TCP">TCP</option>
                      <option value="UDP">UDP</option>
                    </select>
                  </div>
                  <button
                    onClick={addService}
                    className="w-full py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/35 text-cyan-200 font-semibold flex items-center justify-center gap-1"
                  >
                    <Plus className="w-4 h-4" /> Aggiungi Porta
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Accordion B: Sicurezza & Account */}
          <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => setOpenSection(openSection === 'sec' ? 'none' : 'sec')}
              className="w-full px-4 py-3 flex items-center justify-between text-left hover:bg-slate-800/40"
            >
              <span className="text-sm font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                Protezioni, CVE &amp; Account ({device.users.length})
              </span>
              {openSection === 'sec' ? (
                <ChevronUp className="w-4 h-4 text-slate-400" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" />
              )}
            </button>

            {openSection === 'sec' && (
              <div className="p-4 pt-2 border-t border-slate-800 space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  {(
                    [
                      ['edr', 'EDR Agent'],
                      ['patched', 'OS Patched'],
                      ['mfa', 'MFA Enforced'],
                      ['pam_enforced', 'PAM Vault'],
                      ['firewall_enabled', 'Host Firewall'],
                      ['waf_enabled', 'WAF Protection'],
                      ['ips_enabled', 'IPS Inline'],
                      ['ids_enabled', 'IDS Sensor'],
                      ['immutable_backup', 'Immutable WORM'],
                      ['zero_trust_agent', 'Zero Trust'],
                      ['nac_compliant', 'NAC 802.1X'],
                      ['dns_security', 'DNS Security'],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className={`flex items-center gap-2 px-2.5 py-2 rounded-lg border cursor-pointer ${
                        device.protections[key]
                          ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
                          : 'bg-slate-950 border-slate-800 text-slate-300'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={device.protections[key]}
                        onChange={() => toggleProtection(key)}
                        className="accent-emerald-500"
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>

                {device.vulnerabilities.length > 0 && (
                  <div className="space-y-2">
                    <div className="font-semibold text-amber-300">Vulnerabilità Simulate</div>
                    {device.vulnerabilities.map((v, idx) => (
                      <div
                        key={v.id}
                        className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2"
                      >
                        <div>
                          <div className="font-semibold text-white">{v.name}</div>
                          <div className="font-mono text-amber-300">
                            {v.cve || v.id} · {v.severity.toUpperCase()}
                          </div>
                        </div>
                        <button
                          onClick={() => {
                            const next = [...device.vulnerabilities];
                            next[idx] = { ...v, patched: !v.patched };
                            updateField('vulnerabilities', next);
                          }}
                          className={`px-2.5 py-1 rounded-lg font-semibold ${
                            v.patched
                              ? 'bg-emerald-500/20 text-emerald-200'
                              : 'bg-red-500/20 text-red-200'
                          }`}
                        >
                          {v.patched ? 'Patched' : 'Patch Ora'}
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-2">
                  <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <Users className="w-4 h-4 text-cyan-400" /> Account ({device.users.length})
                  </div>
                  {device.users.map((u, idx) => (
                    <div
                      key={u.username}
                      className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2"
                    >
                      <div>
                        <div className="font-mono text-white">
                          {u.username}{' '}
                          {u.privileged && (
                            <span className="text-xs px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200">
                              PRIV
                            </span>
                          )}
                          {u.compromised && (
                            <span className="ml-1 text-xs px-1.5 py-0.5 rounded bg-red-500/20 text-red-200">
                              COMPROMISED
                            </span>
                          )}
                        </div>
                        <div className="text-slate-400">
                          {u.role} · MFA: {u.mfa_enabled ? 'Sì' : 'No'}
                        </div>
                      </div>
                      <button
                        onClick={() => {
                          const next = [...device.users];
                          next[idx] = { ...u, disabled: !u.disabled };
                          updateField('users', next);
                        }}
                        className={`px-2.5 py-1 rounded-lg font-semibold ${
                          u.disabled ? 'bg-slate-700 text-slate-200' : 'bg-cyan-500/20 text-cyan-200'
                        }`}
                      >
                        {u.disabled ? 'Disabilitato' : 'Attivo'}
                      </button>
                    </div>
                  ))}
                  <div className="flex gap-2">
                    <input
                      value={newUser}
                      onChange={(e) => setNewUser(e.target.value)}
                      placeholder="username"
                      className="flex-1 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono"
                    />
                    <select
                      value={newUserRole}
                      onChange={(e) => setNewUserRole(e.target.value)}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700"
                    >
                      <option value="standard">standard</option>
                      <option value="local_admin">local_admin</option>
                      <option value="domain_admin">domain_admin</option>
                    </select>
                    <button
                      onClick={addUser}
                      className="px-3 py-1.5 rounded-lg bg-cyan-600/25 text-cyan-200 border border-cyan-500/35 font-bold"
                    >
                      +
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Accordion C: Firewall ACL & Routing */}
          <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => setOpenSection(openSection === 'acl' ? 'none' : 'acl')}
              className="w-full px-4 py-3 flex items-center justify-between text-left hover:bg-slate-800/40"
            >
              <span className="text-sm font-bold text-white flex items-center gap-2">
                <Route className="w-4 h-4 text-amber-400" />
                {isFw ? 'Firewall & Routing' : 'Regole ACL & Routing'} ({device.firewall_rules.length + device.routes.length})
              </span>
              {openSection === 'acl' ? (
                <ChevronUp className="w-4 h-4 text-slate-400" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" />
              )}
            </button>

            {openSection === 'acl' && (
              <div className="p-4 pt-2 border-t border-slate-800 space-y-4 text-xs">
                <div className="space-y-2 max-h-48 overflow-y-auto">
                  {device.firewall_rules.map((r, idx) => (
                    <div
                      key={r.id}
                      className={`p-2.5 rounded-lg border ${
                        r.enabled ? 'bg-slate-950 border-slate-800' : 'bg-slate-950 border-slate-900 opacity-60'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-bold">
                          <span className={r.action === 'allow' ? 'text-emerald-400' : 'text-red-400'}>
                            {r.action.toUpperCase()}
                          </span>{' '}
                          · P{r.priority} · {r.id}
                        </span>
                        <div className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={r.enabled}
                            onChange={() => {
                              const next = [...device.firewall_rules];
                              next[idx] = { ...r, enabled: !r.enabled };
                              updateField('firewall_rules', next);
                            }}
                          />
                          <button
                            onClick={() =>
                              updateField(
                                'firewall_rules',
                                device.firewall_rules.filter((_, i) => i !== idx)
                              )
                            }
                            className="text-slate-400 hover:text-red-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                      <div className="font-mono text-slate-200 mt-1">
                        {r.src_cidr} → {r.dst_cidr} ({r.protocol}:{r.port})
                      </div>
                      {r.description && <div className="text-slate-400 mt-0.5">{r.description}</div>}
                    </div>
                  ))}
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
                  <div className="font-semibold text-slate-200">Nuova Regola ACL</div>
                  <div className="grid grid-cols-3 gap-1.5">
                    <select
                      value={newRuleAction}
                      onChange={(e) => setNewRuleAction(e.target.value as 'allow' | 'deny')}
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                    >
                      <option value="deny">DENY</option>
                      <option value="allow">ALLOW</option>
                    </select>
                    <select
                      value={newRuleProto}
                      onChange={(e) => setNewRuleProto(e.target.value)}
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                    >
                      <option value="TCP">TCP</option>
                      <option value="UDP">UDP</option>
                      <option value="ANY">ANY</option>
                    </select>
                    <input
                      value={newRulePort}
                      onChange={(e) => setNewRulePort(e.target.value)}
                      placeholder="Porta"
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <input
                      value={newRuleSrc}
                      onChange={(e) => setNewRuleSrc(e.target.value)}
                      placeholder="Src CIDR"
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono"
                    />
                    <input
                      value={newRuleDst}
                      onChange={(e) => setNewRuleDst(e.target.value)}
                      placeholder="Dst CIDR"
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 font-mono"
                    />
                  </div>
                  <input
                    value={newRuleDesc}
                    onChange={(e) => setNewRuleDesc(e.target.value)}
                    placeholder="Descrizione regola"
                    className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700"
                  />
                  <button
                    onClick={addRule}
                    className="w-full py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/35 text-cyan-200 font-semibold"
                  >
                    + Aggiungi Regola ACL
                  </button>
                </div>

                {/* Routing Table */}
                <div className="space-y-2 pt-2 border-t border-slate-800">
                  <div className="font-semibold text-slate-200">
                    Tabella di Routing ({device.routes.length})
                  </div>
                  {device.routes.map((rt, idx) => (
                    <div
                      key={`${rt.destination}-${idx}`}
                      className="px-2.5 py-2 rounded bg-slate-950 border border-slate-800 flex items-center justify-between font-mono"
                    >
                      <span>
                        {rt.destination} <span className="text-slate-400">via</span>{' '}
                        <span className="text-cyan-300">{rt.next_hop}</span>
                      </span>
                      <button
                        onClick={() =>
                          updateField(
                            'routes',
                            device.routes.filter((_, i) => i !== idx)
                          )
                        }
                        className="text-slate-400 hover:text-red-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                  {device.routes.length === 0 && (
                    <div className="text-slate-400 italic">
                      {isL3Router
                        ? 'Routing dinamico/diretto abilitato.'
                        : 'Usa Default Gateway configurato.'}
                    </div>
                  )}
                  <div className="flex gap-1.5">
                    <input
                      value={newRouteDst}
                      onChange={(e) => setNewRouteDst(e.target.value)}
                      placeholder="CIDR"
                      className="w-1/2 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono"
                    />
                    <input
                      value={newRouteHop}
                      onChange={(e) => setNewRouteHop(e.target.value)}
                      placeholder="Next hop"
                      className="w-1/2 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono"
                    />
                    <button
                      onClick={addRoute}
                      className="px-3 py-1.5 rounded bg-amber-500/20 text-amber-200 border border-amber-500/35 font-bold"
                    >
                      +
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </fieldset>
      </div>

      {/* Footer Delete Action */}
      {!readOnly && (
        <div className="p-3.5 border-t border-slate-800 bg-[#070d19]">
          <button
            onClick={() => onDelete(device.id)}
            className="w-full py-2 rounded-xl text-xs font-semibold bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-300 flex items-center justify-center gap-2 transition"
          >
            <Trash2 className="w-4 h-4" /> Elimina Dispositivo dalla Topologia
          </button>
        </div>
      )}
    </div>
  );
};
