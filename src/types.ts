// Wazuh API response wrapper
export interface WazuhApiResponse<T> {
  data: T;
  error: number;
  message?: string;
}

// Wazuh paginated data wrapper
export interface WazuhPaginatedData<T> {
  affected_items: T[];
  total_affected_items: number;
  failed_items: unknown[];
  total_failed_items: number;
}

// Authentication
export interface WazuhTokenData {
  token: string;
}

// Version
export interface WazuhVersionInfo {
  title: string;
  api_version: string;
  revision: number;
  license_name: string;
  license_url: string;
  hostname: string;
  timestamp: string;
}

export type WazuhManagerStatus = Record<string, string>;

export interface WazuhManagerInfo {
  path?: string;
  version?: string;
  compilation_date?: string;
  type?: string;
  max_agents?: string;
  openssl_support?: string;
  [key: string]: unknown;
}

export interface WazuhClusterStatus {
  enabled: string | boolean;
  running: string | boolean;
  [key: string]: unknown;
}

export interface WazuhClusterNode {
  name: string;
  type?: string;
  version?: string;
  ip?: string;
  [key: string]: unknown;
}

export interface WazuhClusterHealthcheck {
  info: {
    name: string;
    type: string;
    version: string;
    ip: string;
    n_active_agents: number;
    [key: string]: unknown;
  };
  status: Record<string, unknown>;
}

// Agent
export interface WazuhAgent {
  id: string;
  name: string;
  ip: string;
  status: string;
  group?: string[];
  os?: {
    name?: string;
    version?: string;
    platform?: string;
    arch?: string;
    codename?: string;
  };
  version?: string;
  manager?: string;
  node_name?: string;
  dateAdd?: string;
  lastKeepAlive?: string;
  registerIP?: string;
  status_code?: number;
}

export interface WazuhAgentsOverview {
  agent_status?: {
    connection?: Record<string, number> | null;
    configuration?: Record<string, number> | null;
  } | null;
  agent_os?: Array<{
    os?: {
      name?: string;
      platform?: string;
      version?: string;
    } | null;
    count: number;
  }> | null;
  last_registered_agent?: unknown;
}

// Agent stats
export interface WazuhAgentStats {
  cpu?: {
    usage_percent?: number;
    load_average?: number[];
    cores?: number;
  };
  memory?: {
    total_bytes?: number;
    used_bytes?: number;
    free_bytes?: number;
    usage_percent?: number;
  };
  disk?: Array<{
    path?: string;
    total_bytes?: number;
    used_bytes?: number;
    free_bytes?: number;
    usage_percent?: number;
  }>;
}

// Alert
export interface WazuhAlert {
  id?: string;
  timestamp: string;
  rule?: {
    id?: string;
    level?: number;
    description?: string;
    groups?: string[];
    pci_dss?: string[];
    gdpr?: string[];
    hipaa?: string[];
    nist_800_53?: string[];
    mitre?: {
      id?: string[];
      tactic?: string[];
      technique?: string[];
    };
  };
  agent?: {
    id?: string;
    name?: string;
    ip?: string;
  };
  manager?: {
    name?: string;
  };
  location?: string;
  decoder?: {
    name?: string;
  };
  full_log?: string;
  data?: Record<string, unknown>;
}

// Vulnerability inventory
export interface WazuhVulnerability {
  id?: string;
  agent?: {
    id?: string;
    name?: string;
    version?: string;
  };
  host?: {
    os?: {
      full?: string;
      kernel?: string;
      name?: string;
      platform?: string;
      type?: string;
      version?: string;
    };
  };
  package?: {
    architecture?: string;
    description?: string;
    installed?: string;
    name?: string;
    size?: number;
    type?: string;
    version?: string;
  };
  vulnerability?: {
    category?: string;
    classification?: string;
    description?: string;
    detected_at?: string;
    enumeration?: string;
    id?: string;
    published_at?: string;
    reference?: string;
    score?: {
      base?: number;
      version?: string;
    };
    severity?: string;
  };
}

// Rule
export interface WazuhRule {
  id: number;
  description: string;
  level: number;
  groups?: string[];
  pci_dss?: string[];
  gdpr?: string[];
  gpg13?: string[];
  hipaa?: string[];
  nist_800_53?: string[];
  tsc?: string[];
  mitre?: {
    id?: string[];
    tactic?: string[];
    technique?: string[];
  };
  details?: Record<string, unknown>;
  filename?: string;
  relative_dirname?: string;
  status?: string;
}

// Decoder
export interface WazuhDecoder {
  name: string;
  details?: Record<string, unknown>;
  filename?: string;
  relative_dirname?: string;
  status?: string;
  position?: number;
}

// SCA
export interface WazuhScaPolicy {
  policy_id: string;
  name: string;
  description?: string;
  references?: string;
  hash_file?: string;
  score?: number;
  pass?: number;
  fail?: number;
  invalid?: number;
  total_checks?: number;
  end_scan?: string;
  start_scan?: string;
}

export interface WazuhScaCheck {
  id: number;
  title: string;
  description?: string;
  rationale?: string;
  remediation?: string;
  result: string;
  condition?: string;
  command?: string[];
  references?: string;
  compliance?: Record<string, string[]>;
  rules?: string[];
  file?: string[];
  process?: string[];
  registry?: string[];
  reason?: string;
}

// Syscollector
export interface WazuhOsInfo {
  agent_id?: string;
  name?: string;
  version?: string;
  codename?: string;
  major?: string;
  minor?: string;
  patch?: string;
  build?: string;
  platform?: string;
  sysname?: string;
  hostname?: string;
  release?: string;
  architecture?: string;
  os_name?: string;
  os_version?: string;
}

export interface WazuhPackage {
  name: string;
  version?: string;
  architecture?: string;
  description?: string;
  format?: string;
  vendor?: string;
  install_time?: string;
  location?: string;
  size?: number;
  priority?: string;
  source?: string;
  section?: string;
  multiarch?: string;
}

export interface WazuhProcess {
  pid?: number;
  name?: string;
  state?: string;
  ppid?: number;
  utime?: number;
  stime?: number;
  cmd?: string;
  argvs?: string[];
  euser?: string;
  ruser?: string;
  suser?: string;
  egroup?: string;
  rgroup?: string;
  sgroup?: string;
  fgroup?: string;
  priority?: number;
  nice?: number;
  size?: number;
  vm_size?: number;
  resident?: number;
  share?: number;
  start_time?: number;
  pgrp?: number;
  session?: number;
  nlwp?: number;
  tgid?: number;
  tty?: number;
  processor?: number;
}

export interface WazuhPort {
  protocol?: string;
  local_ip?: string;
  local_port?: number;
  remote_ip?: string;
  remote_port?: number;
  tx_queue?: number;
  rx_queue?: number;
  state?: string;
  pid?: number;
  process?: string;
  inode?: number;
}

export interface WazuhNetIface {
  name?: string;
  adapter?: string;
  type?: string;
  state?: string;
  mtu?: number;
  mac?: string;
  tx_packets?: number;
  rx_packets?: number;
  tx_bytes?: number;
  rx_bytes?: number;
  tx_errors?: number;
  rx_errors?: number;
  tx_dropped?: number;
  rx_dropped?: number;
  ipv4?: Record<string, unknown>;
  ipv6?: Record<string, unknown>;
}

export interface WazuhHotfix {
  hotfix?: string;
}

export interface WazuhHardware {
  cpu?: Record<string, unknown>;
  ram?: Record<string, unknown>;
  scan?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface WazuhNetaddr {
  [key: string]: unknown;
}

export interface WazuhSyscollectorUser {
  user?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface WazuhSyscollectorGroup {
  group?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface WazuhService {
  [key: string]: unknown;
}

export interface WazuhLastScan {
  start?: string | null;
  end?: string | null;
}

// Rootcheck
// Fields of GET /rootcheck/{agent_id} in Wazuh 4.x (framework/wazuh/core/rootcheck.py).
export interface WazuhRootcheckResult {
  status?: string;
  log?: string;
  date_first?: string;
  date_last?: string;
  cis?: string;
  pci_dss?: string;
}

// Syscheck / FIM
export interface WazuhFimFile {
  file?: string;
  type?: string;
  date?: string;
  mtime?: string;
  size?: number;
  perm?: string;
  uname?: string;
  gname?: string;
  uid?: string;
  gid?: string;
  inode?: number;
  md5?: string;
  sha1?: string;
  sha256?: string;
  changed_attributes?: string[];
  win_attributes?: string;
  attrs?: string;
}

// Manager
export interface WazuhManagerLog {
  timestamp?: string;
  tag?: string;
  level?: string;
  description?: string;
}

export type WazuhManagerStats = Record<string, number>;

export type WazuhManagerLogSummary = Record<string, Record<string, number>>;

// Groups
export interface WazuhGroup {
  name: string;
  count?: number;
  configSum?: string;
  mergedSum?: string;
}
