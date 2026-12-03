import React, { useState } from 'react';
import {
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
  const { applySimState, setToast, setError, setActiveTab } = useCyberStore();
  const [tab, setTab] = useState<'net' | 'svc' | 'sec' | 'acl'>('net');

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
    <div className="w-[380px] shrink-0 border-l border-slate-800 bg-[#091120] flex flex-col h-full overflow-hidden">
      {/* Header */}
      <div className="p-3.5 border-b border-slate-800 flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className={`p-2 rounded-lg border ${stStyle.border} ${stStyle.bg}`}>
            <DeviceIcon deviceType={device.device_type} className={`w-5 h-5 ${stStyle.text}`} />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-bold text-white truncate">{device.name}</h3>
            <div className="flex items-center gap-2 mt-0.5">
              <span className="text-[10px] font-mono text-slate-400">{device.device_type}</span>
              <span className={`px-1.5 py-0.2 rounded text-[9px] font-mono border ${stStyle.badge}`}>
                {stStyle.label}
              </span>
            </div>
          </div>
        </div>
        <button onClick={onClose} className="p-1 text-slate-400 hover:text-white">
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Quick Telemetry */}
      <div className="grid grid-cols-3 gap-1.5 px-3.5 py-2 border-b border-slate-800/70 bg-[#070d19] text-[10px] font-mono">
        <div>
          <span className="text-slate-500">AVAIL:</span>{' '}
          <span className={device.availability < 50 ? 'text-red-400' : 'text-emerald-400'}>
            {device.availability}%
          </span>
        </div>
        <div>
          <span className="text-slate-500">LAT:</span>{' '}
          <span className="text-slate-200">{device.latency_ms}ms</span>
        </div>
        <div>
          <span className="text-slate-500">CPU:</span>{' '}
          <span className={device.cpu_load > 85 ? 'text-orange-400' : 'text-cyan-400'}>
            {device.cpu_load}%
          </span>
        </div>
      </div>

      {/* Tabs */}
      <div className="grid grid-cols-4 border-b border-slate-800 bg-[#080f1d] text-[11px] font-medium">
        {[
          { id: 'net', label: 'Rete & IP' },
          { id: 'svc', label: `Porte (${device.services.length})` },
          { id: 'sec', label: 'Sicurezza' },
          { id: 'acl', label: isFw ? 'Firewall' : 'Routing' },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id as typeof tab)}
            className={`py-2 text-center border-b-2 transition ${
              tab === t.id
                ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3 text-xs">
        {readOnly && (
          <div className="px-2.5 py-1.5 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] text-amber-300 font-semibold">
            Sola Lettura (Blind SOC) — Solo azioni di contenimento SOC consentite
          </div>
        )}
        <fieldset disabled={readOnly} className="space-y-3 min-w-0">
        {tab === 'net' && (
          <div className="space-y-2.5">
            <div>
              <label className="text-[10px] text-slate-400 uppercase">Nome Dispositivo</label>
              <input
                value={device.name}
                onChange={(e) => updateField('name', e.target.value)}
                className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Sistema Operativo</label>
                <input
                  value={device.os}
                  onChange={(e) => updateField('os', e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Zona</label>
                <input
                  value={device.zone}
                  onChange={(e) => updateField('zone', e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Tenant</label>
                <input
                  list="tenant-options"
                  value={device.tenant_id}
                  onChange={(e) => updateField('tenant_id', e.target.value)}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
                <datalist id="tenant-options">
                  {tenants.map((t) => (
                    <option key={t} value={t} />
                  ))}
                </datalist>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 uppercase">VLAN ID</label>
                <input
                  type="number"
                  value={device.vlan_id}
                  onChange={(e) => updateField('vlan_id', Number(e.target.value))}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
                {vlans.length > 0 && (
                  <div className="text-[9px] text-slate-500 mt-0.5 truncate">
                    {vlans.find((v) => v.vlan_id === device.vlan_id)?.name || 'VLAN Custom'}
                  </div>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Indirizzo IP</label>
                <input
                  value={device.ip || ''}
                  onChange={(e) => updateField('ip', e.target.value)}
                  placeholder="10.20.0.15"
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-cyan-300 font-mono"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Subnet (CIDR)</label>
                <input
                  value={device.subnet}
                  onChange={(e) => updateField('subnet', e.target.value)}
                  placeholder="10.20.0.0/24"
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Default Gateway</label>
                <input
                  value={device.gateway || ''}
                  onChange={(e) => updateField('gateway', e.target.value || null)}
                  placeholder="10.20.0.1"
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 uppercase">DNS Server</label>
                <input
                  value={device.dns_server || ''}
                  onChange={(e) => updateField('dns_server', e.target.value || null)}
                  placeholder="10.50.0.53"
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-slate-300 pt-1">
              <input
                type="checkbox"
                checked={device.dhcp_enabled}
                onChange={(e) => updateField('dhcp_enabled', e.target.checked)}
                className="accent-cyan-500"
              />
              <span>DHCP Client abilitato</span>
            </label>

            {isSwitch && (
              <div>
                <label className="text-[10px] text-slate-400 uppercase">
                  Allowed VLANs (Switch Trunk / Porte)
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
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
            )}

            <div className="grid grid-cols-2 gap-2 pt-1">
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Record Dati</label>
                <input
                  type="number"
                  value={device.data_records}
                  onChange={(e) => updateField('data_records', Number(e.target.value))}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 uppercase">Ore Ripristino</label>
                <input
                  type="number"
                  step="0.5"
                  value={device.recovery_hours}
                  onChange={(e) => updateField('recovery_hours', Number(e.target.value))}
                  className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="text-[10px] text-slate-400 uppercase">Ospitato su (Hypervisor/Node)</label>
              <select
                value={device.hosted_on || ''}
                onChange={(e) => updateField('hosted_on', e.target.value || null)}
                className="w-full mt-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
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
          </div>
        )}

        {tab === 'svc' && (
          <div className="space-y-3">
            <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-cyan-400" />
              <span>Servizi attivi e porte aperte simulate</span>
            </div>

            <div className="space-y-1.5">
              {device.services.map((svc, idx) => (
                <div
                  key={`${svc.name}-${idx}`}
                  className="p-2 rounded-lg bg-slate-900/90 border border-slate-800 flex items-center justify-between gap-2"
                >
                  <div>
                    <div className="font-semibold text-slate-100">
                      {svc.name}{' '}
                      <span className="font-mono text-cyan-400">
                        :{svc.port}/{svc.protocol}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 mt-1 text-[10px]">
                      <label className="flex items-center gap-1 text-slate-400">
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
                      <label className="flex items-center gap-1 text-amber-300">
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
                    className="p-1 text-slate-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
              {device.services.length === 0 && (
                <div className="text-slate-500 italic py-2">Nessun servizio configurato.</div>
              )}
            </div>

            <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 space-y-2">
              <div className="text-[10px] font-semibold text-slate-300 uppercase">Aggiungi Servizio</div>
              <div className="grid grid-cols-3 gap-1.5">
                <input
                  value={newSvcName}
                  onChange={(e) => setNewSvcName(e.target.value)}
                  placeholder="Nome"
                  className="px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100"
                />
                <input
                  type="number"
                  value={newSvcPort}
                  onChange={(e) => setNewSvcPort(Number(e.target.value))}
                  placeholder="Porta"
                  className="px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100 font-mono"
                />
                <select
                  value={newSvcProto}
                  onChange={(e) => setNewSvcProto(e.target.value)}
                  className="px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                </select>
              </div>
              <button
                onClick={addService}
                className="w-full py-1.5 rounded bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/30 text-cyan-300 font-semibold flex items-center justify-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" /> Aggiungi Porta / Servizio
              </button>
            </div>
          </div>
        )}

        {tab === 'sec' && (
          <div className="space-y-3.5">
            <div>
              <div className="text-[11px] font-semibold text-slate-300 mb-1.5 flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-emerald-400" />
                Protezioni Installate sul Dispositivo
              </div>
              <div className="grid grid-cols-2 gap-1.5">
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
                    className={`flex items-center gap-2 px-2 py-1.5 rounded border cursor-pointer text-[11px] ${
                      device.protections[key]
                        ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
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
            </div>

            {device.vulnerabilities.length > 0 && (
              <div>
                <div className="text-[11px] font-semibold text-amber-300 mb-1">Vulnerabilità Simulate</div>
                <div className="space-y-1.5">
                  {device.vulnerabilities.map((v, idx) => (
                    <div
                      key={v.id}
                      className="p-2 rounded bg-slate-900 border border-slate-800 flex items-center justify-between gap-2"
                    >
                      <div>
                        <div className="font-semibold text-slate-200">{v.name}</div>
                        <div className="text-[10px] font-mono text-amber-400">
                          {v.cve || v.id} • {v.severity.toUpperCase()}
                        </div>
                      </div>
                      <button
                        onClick={() => {
                          const next = [...device.vulnerabilities];
                          next[idx] = { ...v, patched: !v.patched };
                          updateField('vulnerabilities', next);
                        }}
                        className={`px-2 py-1 rounded text-[10px] font-semibold ${
                          v.patched
                            ? 'bg-emerald-500/20 text-emerald-300'
                            : 'bg-red-500/20 text-red-300'
                        }`}
                      >
                        {v.patched ? 'Patched' : 'Patch Ora'}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div className="text-[11px] font-semibold text-slate-300 mb-1 flex items-center gap-1.5">
                <Users className="w-3.5 h-3.5 text-cyan-400" />
                Utenti e Privilegi ({device.users.length})
              </div>
              <div className="space-y-1.5">
                {device.users.map((u, idx) => (
                  <div
                    key={u.username}
                    className="p-2 rounded bg-slate-900 border border-slate-800 flex items-center justify-between gap-2"
                  >
                    <div>
                      <div className="font-mono text-slate-100">
                        {u.username}{' '}
                        {u.privileged && (
                          <span className="text-[9px] px-1 rounded bg-amber-500/20 text-amber-300">
                            PRIV
                          </span>
                        )}
                        {u.compromised && (
                          <span className="ml-1 text-[9px] px-1 rounded bg-red-500/20 text-red-300">
                            COMPROMISED
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        Ruolo: {u.role} • MFA: {u.mfa_enabled ? 'Sì' : 'No'}
                      </div>
                    </div>
                    <button
                      onClick={() => {
                        const next = [...device.users];
                        next[idx] = { ...u, disabled: !u.disabled };
                        updateField('users', next);
                      }}
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        u.disabled ? 'bg-slate-700 text-slate-300' : 'bg-cyan-500/20 text-cyan-300'
                      }`}
                    >
                      {u.disabled ? 'Disabilitato' : 'Attivo'}
                    </button>
                  </div>
                ))}
              </div>
              <div className="flex gap-1.5 mt-2">
                <input
                  value={newUser}
                  onChange={(e) => setNewUser(e.target.value)}
                  placeholder="username"
                  className="flex-1 px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
                <select
                  value={newUserRole}
                  onChange={(e) => setNewUserRole(e.target.value)}
                  className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100"
                >
                  <option value="standard">standard</option>
                  <option value="local_admin">local_admin</option>
                  <option value="domain_admin">domain_admin</option>
                </select>
                <button
                  onClick={addUser}
                  className="px-2.5 py-1 rounded bg-cyan-600/25 text-cyan-300 border border-cyan-500/30 font-semibold"
                >
                  +
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === 'acl' && (
          <div className="space-y-4">
            {/* Firewall ACL section */}
            <div>
              <div className="text-[11px] font-semibold text-slate-200 mb-1.5 flex items-center gap-1.5">
                <Shield className="w-3.5 h-3.5 text-cyan-400" />
                Regole Firewall / ACL ({device.firewall_rules.length})
              </div>
              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {device.firewall_rules.map((r, idx) => (
                  <div
                    key={r.id}
                    className={`p-2 rounded border text-[10px] ${
                      r.enabled ? 'bg-slate-900 border-slate-800' : 'bg-slate-950 border-slate-900 opacity-60'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold">
                        <span className={r.action === 'allow' ? 'text-emerald-400' : 'text-red-400'}>
                          {r.action.toUpperCase()}
                        </span>{' '}
                        • P{r.priority} • {r.id}
                      </span>
                      <div className="flex items-center gap-1.5">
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
                          className="text-slate-500 hover:text-red-400"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    </div>
                    <div className="font-mono text-slate-300 mt-0.5">
                      {r.src_cidr} → {r.dst_cidr} ({r.protocol}:{r.port})
                    </div>
                    {r.description && <div className="text-slate-500 mt-0.5">{r.description}</div>}
                  </div>
                ))}
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1.5 mt-2">
                <div className="text-[10px] font-semibold text-slate-300">Nuova Regola ACL</div>
                <div className="grid grid-cols-3 gap-1">
                  <select
                    value={newRuleAction}
                    onChange={(e) => setNewRuleAction(e.target.value as 'allow' | 'deny')}
                    className="px-1.5 py-1 rounded bg-slate-950 border border-slate-700"
                  >
                    <option value="deny">DENY</option>
                    <option value="allow">ALLOW</option>
                  </select>
                  <select
                    value={newRuleProto}
                    onChange={(e) => setNewRuleProto(e.target.value)}
                    className="px-1.5 py-1 rounded bg-slate-950 border border-slate-700"
                  >
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ANY">ANY</option>
                  </select>
                  <input
                    value={newRulePort}
                    onChange={(e) => setNewRulePort(e.target.value)}
                    placeholder="Porta"
                    className="px-1.5 py-1 rounded bg-slate-950 border border-slate-700 font-mono"
                  />
                </div>
                <div className="grid grid-cols-2 gap-1">
                  <input
                    value={newRuleSrc}
                    onChange={(e) => setNewRuleSrc(e.target.value)}
                    placeholder="Src CIDR"
                    className="px-1.5 py-1 rounded bg-slate-950 border border-slate-700 font-mono"
                  />
                  <input
                    value={newRuleDst}
                    onChange={(e) => setNewRuleDst(e.target.value)}
                    placeholder="Dst CIDR"
                    className="px-1.5 py-1 rounded bg-slate-950 border border-slate-700 font-mono"
                  />
                </div>
                <input
                  value={newRuleDesc}
                  onChange={(e) => setNewRuleDesc(e.target.value)}
                  placeholder="Descrizione regola"
                  className="w-full px-1.5 py-1 rounded bg-slate-950 border border-slate-700"
                />
                <button
                  onClick={addRule}
                  className="w-full py-1.5 rounded bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/30 text-cyan-300 font-semibold"
                >
                  + Aggiungi Regola ACL
                </button>
              </div>
            </div>

            {/* Routing Table section */}
            <div>
              <div className="text-[11px] font-semibold text-slate-200 mb-1.5 flex items-center gap-1.5">
                <Route className="w-3.5 h-3.5 text-amber-400" />
                Tabella di Routing ({device.routes.length})
              </div>
              <div className="space-y-1 max-h-36 overflow-y-auto">
                {device.routes.map((rt, idx) => (
                  <div
                    key={`${rt.destination}-${idx}`}
                    className="px-2 py-1.5 rounded bg-slate-900 border border-slate-800 flex items-center justify-between text-[10px] font-mono"
                  >
                    <span>
                      {rt.destination} <span className="text-slate-500">via</span>{' '}
                      <span className="text-cyan-300">{rt.next_hop}</span>
                    </span>
                    <button
                      onClick={() =>
                        updateField(
                          'routes',
                          device.routes.filter((_, i) => i !== idx)
                        )
                      }
                      className="text-slate-500 hover:text-red-400"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                ))}
                {device.routes.length === 0 && (
                  <div className="text-[11px] text-slate-500 italic">
                    {isL3Router
                      ? 'Routing dinamico/diretto abilitato.'
                      : 'Dispositivo host (usa Default Gateway).'}
                  </div>
                )}
              </div>
              <div className="flex gap-1 mt-2">
                <input
                  value={newRouteDst}
                  onChange={(e) => setNewRouteDst(e.target.value)}
                  placeholder="CIDR"
                  className="w-1/2 px-2 py-1 rounded bg-slate-900 border border-slate-700 font-mono text-[10px]"
                />
                <input
                  value={newRouteHop}
                  onChange={(e) => setNewRouteHop(e.target.value)}
                  placeholder="Next hop"
                  className="w-1/2 px-2 py-1 rounded bg-slate-900 border border-slate-700 font-mono text-[10px]"
                />
                <button
                  onClick={addRoute}
                  className="px-2 py-1 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 font-semibold"
                >
                  +
                </button>
              </div>
            </div>
          </div>
        )}
        </fieldset>
      </div>

      {/* Footer Quick Actions */}
      <div className="p-3 border-t border-slate-800 bg-[#070d19] space-y-2">
        <div className={readOnly ? 'grid grid-cols-1 gap-2' : 'grid grid-cols-2 gap-2'}>
          <button
            onClick={handleSocIsolateOrRestore}
            className={`py-1.5 px-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 border ${
              device.status === 'isolated'
                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                : 'bg-violet-500/15 border-violet-500/40 text-violet-300 hover:bg-violet-500/25'
            }`}
          >
            {device.status === 'isolated' ? (
              <>
                <Unlock className="w-3.5 h-3.5" /> Rimuovi Isolamento
              </>
            ) : (
              <>
                <Lock className="w-3.5 h-3.5" /> Isola via SOC
              </>
            )}
          </button>
          {!readOnly && (
            <button
              onClick={() => setActiveTab('simulator')}
              className="py-1.5 px-2 rounded-lg text-xs font-semibold bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300"
            >
              Simula Attacco →
            </button>
          )}
        </div>
        {!readOnly && (
          <button
            onClick={() => onDelete(device.id)}
            className="w-full py-1.5 rounded-lg text-xs font-semibold bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-red-400 flex items-center justify-center gap-1.5"
          >
            <Trash2 className="w-3.5 h-3.5" /> Elimina Dispositivo dalla Topologia
          </button>
        )}
      </div>
    </div>
  );
};
