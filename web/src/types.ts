export interface OpsSummary {
  nas_total: number;
  nas_enabled: number;
  profile_total: number;
  subscriber_total: number;
  subscriber_active: number;
  active_sessions: number;
  vouchers_available: number;
  vouchers_redeemed: number;
  fttx_nodes: number;
  fttx_alarming: number;
  active_outages: number;
  total_octets_in: number;
  total_octets_out: number;
}

export interface NasDevice {
  id: number;
  name: string;
  ip_address: string;
  vendor: string;
  coa_port: number;
  tower_id: string;
  enabled: boolean;
  created_at: string;
}

export interface BandwidthProfile {
  id: number;
  name: string;
  download_kbps: number;
  upload_kbps: number;
  burst_dl_kbps: number;
  burst_ul_kbps: number;
  burst_time_sec: number;
  priority: number;
  fup_quota_bytes: number;
  fup_throttle_pct: number;
}

export interface Subscriber {
  id: number;
  username: string;
  profile_id?: number;
  connection_type: string;
  framed_ip?: string;
  download_kbps: number;
  upload_kbps: number;
  quota_bytes: number;
  quota_used_bytes: number;
  max_concurrency: number;
  status: string;
  billing_state: string;
}

export interface ActiveSession {
  id: number;
  session_id: string;
  username: string;
  nas_ip: string;
  framed_ip?: string;
  acct_input_octets: number;
  acct_output_octets: number;
  acct_session_time: number;
  status: string;
  started_at: string;
}

export interface SessionAudit {
  id: number;
  event_kind: string;
  username: string;
  nas_ip: string;
  session_id?: string;
  action: string;
  success: boolean;
  detail?: string;
  created_at: string;
}

export interface Voucher {
  code: string;
  package_name: string;
  time_limit_secs: number;
  quota_bytes: number;
  mikrotik_rate_limit: string;
  amount_idr: number;
  status: string;
  redeemed: boolean;
  redeemed_by?: string;
  created_at: string;
}

export interface FttxNode {
  id: number;
  serial_number: string;
  oui: string;
  product_class?: string;
  firmware_version?: string;
  optical_rx_dbm?: number;
  lan_ip?: string;
  wan_ip?: string;
  olt_name?: string;
  pon_port?: string;
  status: string;
  last_inform_at: string;
}

export interface OutageEvent {
  id: number;
  incident_id: string;
  nas_ip: string;
  tower_id?: string;
  event_type: string;
  suppressed: boolean;
  notified_subscribers: number;
  message_rendered: string;
  observed_at_epoch_secs: number;
}

export interface NotificationTemplate {
  id: number;
  event_key: string;
  locale: string;
  body: string;
  updated_at: string;
}
