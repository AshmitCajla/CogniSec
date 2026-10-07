// Attack-class palette: benign is a quiet neutral so threats carry the colour.
export const CLASS_COLORS = {
  BENIGN: '#475569',
  DOS: '#f59e0b',
  DDOS: '#f97316',
  PORTSCAN: '#eab308',
  BRUTEFORCE: '#a855f7',
  WEB_ATTACK: '#ec4899',
  BOTNET_C2: '#ef4444',
  EXFILTRATION: '#dc2626',
  MALWARE_DELIVERY: '#b91c1c',
  ANOMALY: '#22d3ee',
  RULE_MATCH: '#64748b',
}
export const ATTACKS = ['DOS', 'DDOS', 'PORTSCAN', 'BRUTEFORCE', 'WEB_ATTACK', 'BOTNET_C2', 'EXFILTRATION', 'MALWARE_DELIVERY', 'ANOMALY']
export const SEGMENT_COLORS = {
  corp: '#38bdf8', dev: '#818cf8', finance: '#34d399', servers: '#fbbf24', db: '#f472b6', iot: '#a3e635', internet: '#94a3b8',
}
export const SEV_COLORS = { info: '#64748b', low: '#38bdf8', medium: '#eab308', high: '#f97316', critical: '#ef4444' }
export const ACTION_COLORS = { ALLOW: '#22c55e', MONITOR: '#38bdf8', RATE_LIMIT: '#eab308', BLOCK: '#ef4444', ISOLATE: '#dc2626' }
export const label = (s) => (s || '').replace(/_/g, ' ')
