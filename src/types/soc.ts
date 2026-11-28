export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type LogSource = 'nginx_access.log' | 'auth.log' | 'sysmon_edr.json' | 'zeek_dns.log' | 'custom_ingest.log';

export type ScreenId = 'overview' | 'logs' | 'report' | 'repository' | 'rules';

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
  language: 'markdown' | 'python' | 'log';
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

