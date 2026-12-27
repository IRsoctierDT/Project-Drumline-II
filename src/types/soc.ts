export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type LogSource = 'nginx_access.log' | 'auth.log' | 'sysmon_edr.json' | 'zeek_dns.log' | 'custom_ingest.log';

export type ScreenId = 'overview' | 'logs' | 'report' | 'repository' | 'rules' | 'operations';

export type RuleEngineType = 'builtin' | 'sigma' | 'yara';

export type KillChainPhase =
  | 'Reconnaissance'
  | 'Initial Access'
  | 'Execution'
  | 'Persistence'
  | 'Privilege Escalation'
  | 'Lateral Movement'
  | 'Exfiltration'
  | 'Normal Operations';

export interface LogEvent {
  id: string;
  timestamp: string;
  source: LogSource;
  host: string;
  srcIp: string;
  destIp: string;
  user: string;
  severity: SeverityLevel;
  phase: KillChainPhase;
  mitreId?: string;
  ruleId?: string;
  summary: string;
  raw: string;
  analystNote?: string;
  iocs?: string[];
  bytesOut?: number;
}

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  severity: SeverityLevel;
  mitreId: string;
  mitreName: string;
  phase: KillChainPhase;
  sourceFilter: LogSource | 'all';
  pattern: string;
  enabled: boolean;
  falsePositiveRate: string;
  engine?: RuleEngineType;
  rawDefinition?: string;
  customMatcher?: (raw: string, summary: string) => boolean;
}

export interface TimelineEntry {
  id: string;
  timestamp: string;
  phase: KillChainPhase;
  title: string;
  executiveSummary: string;
  technicalDetail: string;
  evidenceIds: string[];
  mitreId: string;
  host: string;
  severity: SeverityLevel;
}

export interface AffectedSystem {
  hostname: string;
  ip: string;
  role: string;
  os: string;
  impactLevel: 'Critical' | 'High' | 'Medium';
  containmentStatus: 'Isolated' | 'Rebuilt' | 'Monitoring';
  compromiseVector: string;
}

export interface AffectedAccount {
  username: string;
  privilegeLevel: string;
  hostScope: string;
  abuseObserved: string;
  remediationAction: string;
}

export interface MitreTechnique {
  id: string;
  tactic: string;
  name: string;
  observedBehavior: string;
  evidenceCount: number;
  detectionRuleId: string;
}

export interface RecommendationItem {
  id: string;
  horizon: 'Immediate (0–24h)' | 'Short-Term (1–14d)' | 'Long-Term (30–90d)';
  priority: 'P0' | 'P1' | 'P2';
  title: string;
  executiveRationale: string;
  technicalImplementation: string;
  owner: string;
  completed: boolean;
}

export interface FindingItem {
  id: string;
  title: string;
  severity: SeverityLevel;
  executiveImpact: string;
  technicalAnalysis: string;
  evidenceIds: string[];
  mitreIds: string[];
}

export interface RepoFile {
  path: string;
  name: string;
  folder: string;
  language: 'markdown' | 'python' | 'log' | 'yaml' | 'sql' | 'json';
  description: string;
  content: string;
}

export interface ThreatIntelAdvisory {
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate: string;
  shortDescription: string;
  requiredAction: string;
  knownRansomwareCampaignUse: string;
  cwes: string[];
  referenceUrl: string;
}

export interface ThreatIntelTechniqueFeed {
  techniqueId: string;
  name: string;
  tactic: string;
  mitreUrl: string;
  liveSummary: string;
  mitigations: string[];
  dataSources: string[];
  advisoryCount: number;
  ransomwareLinkedCount: number;
  recentAdvisories: ThreatIntelAdvisory[];
  feedSource: string;
  lastUpdated: string;
}

export interface ThreatIntelResponse {
  fetchedAtUtc: string;
  cached: boolean;
  sources: {
    cisaKevVersion: string;
    cisaKevReleased: string;
    cisaKevTotalCount: number;
    mitreAttackVersion: string;
    mitreAttackModified: string;
  };
  techniques: ThreatIntelTechniqueFeed[];
}

export interface IocProviderResult {
  provider: 'VirusTotal' | 'AbuseIPDB' | 'GreyNoise' | 'MISP';
  status: 'ok' | 'unconfigured' | 'not_applicable' | 'error';
  score: number | null;
  summary: string;
  link?: string;
}

export interface IocEnrichmentResult {
  indicator: string;
  iocType: 'ip' | 'domain';
  riskScore: number;
  verdict: 'malicious' | 'suspicious' | 'low_risk' | 'unscored';
  cached: boolean;
  enrichedAtUtc: string;
  providers: IocProviderResult[];
}

export interface EnrichmentResponse {
  results: IocEnrichmentResult[];
  cacheSize: number;
  cacheTtlSeconds: number;
  providerStatus: Record<'VirusTotal' | 'AbuseIPDB' | 'GreyNoise' | 'MISP', boolean>;
}

export type SoarActionType = 'edr_isolate_host' | 'firewall_block_ioc' | 'create_ticket';
export type SoarActionStatus =
  | 'pending_approval'
  | 'dispatched_live'
  | 'dispatched_dry_run'
  | 'rejected';

export interface SoarActionItem {
  actionId: string;
  ruleId: 'DRL-003' | 'DRL-007' | 'DRL-008';
  actionType: SoarActionType;
  targetSystem: string;
  title: string;
  rationale: string;
  target: string;
  evidenceId: string;
  webhookEnvVar: string;
  webhookConfigured: boolean;
  status: SoarActionStatus;
  createdAtUtc: string;
  decidedAtUtc?: string;
  decidedBy?: string;
  decisionNote?: string;
  hmacSignature?: string;
  httpStatus?: number;
  payloadPreview: Record<string, unknown>;
}

export interface SoarQueueResponse {
  approvalGate: 'human_in_the_loop';
  wiredRules: string[];
  webhooksConfigured: Record<string, boolean>;
  actions: SoarActionItem[];
}

export interface StreamingIngestedRecord {
  id: string;
  ingestedAtUtc: string;
  collector: string;
  host: string;
  source: string;
  raw: string;
}

export interface StreamingStatusResponse {
  ingestEndpoint: string;
  tokenAuthEnabled: boolean;
  kafka: {
    bootstrapServers: string;
    topic: string;
    configured: boolean;
  };
  vector: {
    collectorConfigPath: string;
    status: string;
  };
  backends: {
    opensearch: {
      url: string;
      indexPrefix: string;
      configured: boolean;
    };
    clickhouse: {
      url: string;
      database: string;
      configured: boolean;
    };
  };
  metrics: {
    totalStreamedEvents: number;
    batchesReceived: number;
    lastIngestUtc: string | null;
    bufferedCount: number;
  };
  recentEvents: StreamingIngestedRecord[];
}

