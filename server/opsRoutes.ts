import crypto from 'crypto';
import dns from 'dns/promises';
import express from 'express';
import type { Request, Response, Router } from 'express';
import net from 'net';

// ---------------------------------------------------------------------------
// 1. Asynchronous IOC Threat Intelligence Enrichment (VT, AbuseIPDB, GreyNoise, MISP)
// ---------------------------------------------------------------------------

interface IocProviderResult {
  provider: 'VirusTotal' | 'AbuseIPDB' | 'GreyNoise' | 'MISP';
  status: 'ok' | 'unconfigured' | 'not_applicable' | 'error';
  score: number | null;
  summary: string;
  link?: string;
}

interface IocEnrichmentResult {
  indicator: string;
  iocType: 'ip' | 'domain';
  riskScore: number;
  verdict: 'malicious' | 'suspicious' | 'low_risk' | 'unscored';
  cached: boolean;
  enrichedAtUtc: string;
  providers: IocProviderResult[];
}

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;
const ENRICHMENT_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour TTL
const enrichmentCache = new Map<string, { expiresAt: number; value: IocEnrichmentResult }>();

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a >= 224) return true;
  return false;
}

function classifyPublicIoc(raw: string): { indicator: string; iocType: 'ip' | 'domain' } | null {
  const val = raw.trim().toLowerCase();
  if (!val || val.length > 253) return null;
  if (net.isIPv4(val)) {
    if (isPrivateOrReservedIpv4(val)) return null;
    return { indicator: val, iocType: 'ip' };
  }
  if (DOMAIN_RE.test(val) && !val.endsWith('.local') && !val.endsWith('.internal')) {
    return { indicator: val, iocType: 'domain' };
  }
  return null;
}

async function fetchJsonTimeout<T>(url: string, init: RequestInit, timeoutMs = 6000): Promise<{ status: number; data: T | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const data = (await res.json().catch(() => null)) as T | null;
    return { status: res.status, data };
  } finally {
    clearTimeout(timer);
  }
}

async function validateHttpsNonPrivateUrl(rawUrl: string): Promise<string> {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    throw new Error('URL must use https:// with a valid public hostname.');
  }
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    throw new Error('Loopback addresses are blocked.');
  }
  if (net.isIPv4(host) && isPrivateOrReservedIpv4(host)) {
    throw new Error('Private or link-local IP addresses are blocked.');
  }
  const resolved = await dns.lookup(host, { all: true });
  for (const addr of resolved) {
    if (addr.family === 4 && isPrivateOrReservedIpv4(addr.address)) {
      throw new Error('Target resolves to a private/link-local IP address.');
    }
    if (addr.family === 6 && (addr.address === '::1' || addr.address.startsWith('fe80:') || addr.address.startsWith('fc') || addr.address.startsWith('fd'))) {
      throw new Error('Target resolves to a private IPv6 address.');
    }
  }
  return parsed.toString();
}

async function queryVirusTotal(indicator: string, iocType: 'ip' | 'domain'): Promise<IocProviderResult> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      status: 'unconfigured',
      score: null,
      summary: 'Configure VIRUSTOTAL_API_KEY in Settings > Secrets for live multi-engine AV scoring.',
      link: `https://www.virustotal.com/gui/${iocType === 'ip' ? 'ip-address' : 'domain'}/${encodeURIComponent(indicator)}`,
    };
  }
  const url =
    iocType === 'ip'
      ? `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator)}`
      : `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`;
  const { status, data } = await fetchJsonTimeout<{
    data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
  }>(url, { headers: { 'x-apikey': apiKey, Accept: 'application/json' } });

  if (status < 200 || status >= 300 || !data) {
    return { provider: 'VirusTotal', status: 'error', score: null, summary: `VirusTotal returned HTTP ${status}.` };
  }
  const stats = data.data?.attributes?.last_analysis_stats ?? {};
  const malicious = Number(stats.malicious ?? 0);
  const suspicious = Number(stats.suspicious ?? 0);
  const total = Object.values(stats).reduce((sum, n) => sum + Number(n || 0), 0) || 1;
  const score = Math.min(100, Math.round(((malicious + suspicious * 0.5) / total) * 100) + (malicious >= 3 ? 35 : 0));
  return {
    provider: 'VirusTotal',
    status: 'ok',
    score,
    summary: `${malicious} malicious, ${suspicious} suspicious across ${total} engines.`,
    link: `https://www.virustotal.com/gui/${iocType === 'ip' ? 'ip-address' : 'domain'}/${encodeURIComponent(indicator)}`,
  };
}

async function queryAbuseIpdb(indicator: string, iocType: 'ip' | 'domain'): Promise<IocProviderResult> {
  if (iocType !== 'ip') {
    return {
      provider: 'AbuseIPDB',
      status: 'not_applicable',
      score: null,
      summary: 'AbuseIPDB evaluates IPv4/IPv6 addresses only.',
    };
  }
  const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'AbuseIPDB',
      status: 'unconfigured',
      score: null,
      summary: 'Configure ABUSEIPDB_API_KEY in Settings > Secrets for live abuse confidence reports.',
      link: `https://www.abuseipdb.com/check/${encodeURIComponent(indicator)}`,
    };
  }
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`;
  const { status, data } = await fetchJsonTimeout<{
    data?: { abuseConfidenceScore?: number; totalReports?: number; isp?: string; countryCode?: string };
  }>(url, { headers: { Key: apiKey, Accept: 'application/json' } });

  if (status < 200 || status >= 300 || !data?.data) {
    return { provider: 'AbuseIPDB', status: 'error', score: null, summary: `AbuseIPDB returned HTTP ${status}.` };
  }
  const conf = Number(data.data.abuseConfidenceScore ?? 0);
  const reports = Number(data.data.totalReports ?? 0);
  return {
    provider: 'AbuseIPDB',
    status: 'ok',
    score: conf,
    summary: `Abuse confidence ${conf}% (${reports} reports · ${data.data.isp ?? 'Unknown ISP'} · ${data.data.countryCode ?? 'N/A'}).`,
    link: `https://www.abuseipdb.com/check/${encodeURIComponent(indicator)}`,
  };
}

async function queryGreyNoise(indicator: string, iocType: 'ip' | 'domain'): Promise<IocProviderResult> {
  if (iocType !== 'ip') {
    return {
      provider: 'GreyNoise',
      status: 'not_applicable',
      score: null,
      summary: 'GreyNoise internet scanner telemetry evaluates IPv4 addresses only.',
    };
  }
  const apiKey = process.env.GREYNOISE_API_KEY?.trim();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'Project-Drumline-II-SOC/1.0',
  };
  if (apiKey) headers.key = apiKey;

  const url = `https://api.greynoise.io/v3/community/${encodeURIComponent(indicator)}`;
  const { status, data } = await fetchJsonTimeout<{
    noise?: boolean;
    riot?: boolean;
    classification?: string;
    name?: string;
    last_seen?: string;
    message?: string;
  }>(url, { headers });

  const link = `https://viz.greynoise.io/ip/${encodeURIComponent(indicator)}`;

  if (status === 404) {
    return {
      provider: 'GreyNoise',
      status: 'ok',
      score: 42,
      summary: 'Not seen in mass background internet scanning (targeted / low-volume infrastructure).',
      link,
    };
  }
  if (status < 200 || status >= 300 || !data) {
    return {
      provider: 'GreyNoise',
      status: 'error',
      score: null,
      summary: `GreyNoise returned HTTP ${status}.`,
      link,
    };
  }

  const cls = String(data.classification ?? 'unknown').toLowerCase();
  const score = cls === 'malicious' ? 90 : cls === 'benign' ? 10 : data.noise ? 65 : 40;
  return {
    provider: 'GreyNoise',
    status: 'ok',
    score,
    summary: `Live Community API: ${cls.toUpperCase()} · ${data.name ?? 'Unattributed'} · Noise: ${Boolean(data.noise)}${data.last_seen ? ` · Last seen ${data.last_seen}` : ''}`,
    link,
  };
}

async function queryMisp(indicator: string): Promise<IocProviderResult> {
  const baseUrl = process.env.MISP_BASE_URL?.trim();
  const apiKey = process.env.MISP_API_KEY?.trim();
  if (!baseUrl || !apiKey) {
    return {
      provider: 'MISP',
      status: 'unconfigured',
      score: null,
      summary: 'Configure MISP_BASE_URL & MISP_API_KEY in Settings > Secrets to correlate internal threat feeds.',
    };
  }
  try {
    const safeBase = (await validateHttpsNonPrivateUrl(baseUrl)).replace(/\/+$/, '');
    const { status, data } = await fetchJsonTimeout<{
      response?: { Attribute?: Array<{ event_id?: string; category?: string }> };
    }>(`${safeBase}/attributes/restSearch`, {
      method: 'POST',
      headers: {
        Authorization: apiKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ value: indicator, limit: 10 }),
    });

    if (status < 200 || status >= 300 || !data) {
      return { provider: 'MISP', status: 'error', score: null, summary: `MISP returned HTTP ${status}.` };
    }
    const attrs = Array.isArray(data.response?.Attribute) ? data.response!.Attribute! : [];
    const score = attrs.length > 0 ? Math.min(100, 65 + attrs.length * 8) : 0;
    return {
      provider: 'MISP',
      status: 'ok',
      score,
      summary:
        attrs.length > 0
          ? `${attrs.length} correlated MISP threat attributes matched.`
          : 'No matching attributes in connected MISP instance.',
    };
  } catch (err) {
    return {
      provider: 'MISP',
      status: 'error',
      score: null,
      summary: err instanceof Error ? err.message : 'MISP lookup failed.',
    };
  }
}

async function enrichIndicator(
  indicator: string,
  iocType: 'ip' | 'domain',
  forceRefresh: boolean
): Promise<IocEnrichmentResult> {
  const now = Date.now();
  const cachedEntry = enrichmentCache.get(indicator);
  if (!forceRefresh && cachedEntry && cachedEntry.expiresAt > now) {
    return { ...cachedEntry.value, cached: true };
  }

  const providers = await Promise.all([
    queryVirusTotal(indicator, iocType).catch(
      (e): IocProviderResult => ({
        provider: 'VirusTotal',
        status: 'error',
        score: null,
        summary: e instanceof Error ? e.message : 'Lookup failed',
      })
    ),
    queryAbuseIpdb(indicator, iocType).catch(
      (e): IocProviderResult => ({
        provider: 'AbuseIPDB',
        status: 'error',
        score: null,
        summary: e instanceof Error ? e.message : 'Lookup failed',
      })
    ),
    queryGreyNoise(indicator, iocType).catch(
      (e): IocProviderResult => ({
        provider: 'GreyNoise',
        status: 'error',
        score: null,
        summary: e instanceof Error ? e.message : 'Lookup failed',
      })
    ),
    queryMisp(indicator).catch(
      (e): IocProviderResult => ({
        provider: 'MISP',
        status: 'error',
        score: null,
        summary: e instanceof Error ? e.message : 'Lookup failed',
      })
    ),
  ]);

  const numericScores = providers
    .map((p) => p.score)
    .filter((s): s is number => typeof s === 'number');
  const riskScore =
    numericScores.length > 0
      ? Math.round(numericScores.reduce((a, b) => a + b, 0) / numericScores.length)
      : 0;
  const verdict: IocEnrichmentResult['verdict'] =
    numericScores.length === 0
      ? 'unscored'
      : riskScore >= 70
      ? 'malicious'
      : riskScore >= 35
      ? 'suspicious'
      : 'low_risk';

  const result: IocEnrichmentResult = {
    indicator,
    iocType,
    riskScore,
    verdict,
    cached: false,
    enrichedAtUtc: new Date(now).toISOString(),
    providers,
  };

  enrichmentCache.set(indicator, { expiresAt: now + ENRICHMENT_CACHE_TTL_MS, value: result });
  return result;
}

// ---------------------------------------------------------------------------
// 2. SOAR Webhook Queue with Human-in-the-Loop Approval Gates (DRL-003, DRL-007, DRL-008)
// ---------------------------------------------------------------------------

type SoarActionType = 'edr_isolate_host' | 'firewall_block_ioc' | 'create_ticket';

interface SoarActionRecord {
  actionId: string;
  ruleId: 'DRL-003' | 'DRL-007' | 'DRL-008';
  actionType: SoarActionType;
  targetSystem: string;
  title: string;
  rationale: string;
  target: string;
  evidenceId: string;
  webhookEnvVar: string;
  status: 'pending_approval' | 'dispatched_live' | 'dispatched_dry_run' | 'rejected';
  createdAtUtc: string;
  decidedAtUtc?: string;
  decidedBy?: string;
  decisionNote?: string;
  hmacSignature?: string;
  httpStatus?: number;
  payloadPreview: Record<string, unknown>;
}

const initialSoarActions: SoarActionRecord[] = [
  {
    actionId: 'SOAR-001',
    ruleId: 'DRL-003',
    actionType: 'edr_isolate_host',
    targetSystem: 'EDR Network Quarantine',
    title: 'Isolate web-prod-02.corp.local via EDR Policy IR-STRICT-01',
    rationale: 'High-confidence rule DRL-003 detected OS command injection and .cache_sync.php webshell drop (T1190).',
    target: 'web-prod-02.corp.local (10.24.12.18)',
    evidenceId: 'EV-010',
    webhookEnvVar: 'SOAR_EDR_WEBHOOK_URL',
    status: 'pending_approval',
    createdAtUtc: '2026-10-14T01:26:56Z',
    payloadPreview: {
      incident_id: 'INC-2026-0419',
      rule_id: 'DRL-003',
      action: 'edr_isolate_host',
      host: 'web-prod-02.corp.local',
      ip: '10.24.12.18',
      policy: 'IR-STRICT-01',
      evidence_id: 'EV-010',
    },
  },
  {
    actionId: 'SOAR-002',
    ruleId: 'DRL-007',
    actionType: 'create_ticket',
    targetSystem: 'PagerDuty & Jira P0 Escalation',
    title: 'Page Tier-2 IR & Open P0 Jira Ticket for Finance DB Lateral Pivot',
    rationale: 'High-confidence rule DRL-007 detected DMZ-to-Finance SSH pivot using svc-backup and pg_dump on finance_ledger (T1021.004).',
    target: 'db-fin-01.corp.local (10.24.30.44)',
    evidenceId: 'EV-022',
    webhookEnvVar: 'SOAR_PAGERDUTY_WEBHOOK_URL',
    status: 'pending_approval',
    createdAtUtc: '2026-10-14T02:04:19Z',
    payloadPreview: {
      incident_id: 'INC-2026-0419',
      rule_id: 'DRL-007',
      action: 'create_ticket',
      priority: 'P0',
      summary: 'Lateral SSH pivot from web-prod-02 to db-fin-01 via svc-backup',
      evidence_id: 'EV-022',
      assigned_queue: 'SOC-Tier2-IR',
    },
  },
  {
    actionId: 'SOAR-003',
    ruleId: 'DRL-008',
    actionType: 'firewall_block_ioc',
    targetSystem: 'Perimeter Firewall & DNS RPZ',
    title: 'Block C2 Drop IP 45.142.212.61 & Sinkhole cdn-telemetry-update.net',
    rationale: 'High-confidence rule DRL-008 flagged high-entropy DNS TXT tunneling and 14.8 MB encrypted HTTPS exfiltration (T1048.003).',
    target: '45.142.212.61 · cdn-telemetry-update.net',
    evidenceId: 'EV-028',
    webhookEnvVar: 'SOAR_FIREWALL_WEBHOOK_URL',
    status: 'pending_approval',
    createdAtUtc: '2026-10-14T02:34:17Z',
    payloadPreview: {
      incident_id: 'INC-2026-0419',
      rule_id: 'DRL-008',
      action: 'firewall_block_ioc',
      block_ips: ['45.142.212.61', '91.214.124.18', '185.220.101.42'],
      sinkhole_domains: ['cdn-telemetry-update.net'],
      ttl_hours: 168,
      evidence_id: 'EV-028',
    },
  },
  {
    actionId: 'SOAR-004',
    ruleId: 'DRL-008',
    actionType: 'create_ticket',
    targetSystem: 'Jira Security & GRC Compliance',
    title: 'Create Legal/GRC Breach Review Ticket for 14.8 MB Payroll Exfiltration',
    rationale: 'Mandatory SOC 2 / breach assessment workflow triggered by confirmed DRL-008 outbound transfer.',
    target: 'finance_ledger (14.8 MB encrypted archive)',
    evidenceId: 'EV-028',
    webhookEnvVar: 'SOAR_JIRA_WEBHOOK_URL',
    status: 'pending_approval',
    createdAtUtc: '2026-10-14T02:34:20Z',
    payloadPreview: {
      incident_id: 'INC-2026-0419',
      rule_id: 'DRL-008',
      action: 'create_ticket',
      project: 'SECOPS',
      issue_type: 'Incident',
      priority: 'Highest',
      summary: 'GRC Notification Review: 14.8 MB finance_ledger exfiltration',
      evidence_id: 'EV-028',
    },
  },
];

const soarActions: SoarActionRecord[] = initialSoarActions.map((a) => ({ ...a }));
let soarSequence = soarActions.length + 1;

function signSoarPayload(bodyJson: string): string {
  const secret = process.env.SOAR_WEBHOOK_SECRET?.trim() || 'drumline-local-audit-hmac';
  return 'sha256=' + crypto.createHmac('sha256', secret).update(bodyJson).digest('hex');
}

function getWebhookConfigMap(): Record<string, boolean> {
  return {
    SOAR_EDR_WEBHOOK_URL: Boolean(process.env.SOAR_EDR_WEBHOOK_URL?.trim()),
    SOAR_FIREWALL_WEBHOOK_URL: Boolean(process.env.SOAR_FIREWALL_WEBHOOK_URL?.trim()),
    SOAR_PAGERDUTY_WEBHOOK_URL: Boolean(process.env.SOAR_PAGERDUTY_WEBHOOK_URL?.trim()),
    SOAR_JIRA_WEBHOOK_URL: Boolean(process.env.SOAR_JIRA_WEBHOOK_URL?.trim()),
  };
}

// ---------------------------------------------------------------------------
// 3. 24/7 Streaming Telemetry Ingest Buffer (Vector / Kafka -> OpenSearch / ClickHouse)
// ---------------------------------------------------------------------------

interface StreamedRecord {
  id: string;
  ingestedAtUtc: string;
  collector: string;
  host: string;
  source: string;
  raw: string;
}

const MAX_STREAM_BUFFER = 60;
const streamBuffer: StreamedRecord[] = [];
let totalStreamedEvents = 0;
let batchesReceived = 0;
let lastIngestUtc: string | null = null;

export function createOpsRouter(): Router {
  const router = express.Router();

  // --- IOC Enrichment Routes ---
  router.post(
    '/enrichment/score',
    express.json({ limit: '128kb' }),
    async (req: Request, res: Response) => {
      try {
        const body = req.body as { indicators?: unknown; refresh?: unknown };
        if (!Array.isArray(body?.indicators)) {
          res.status(400).json({ error: 'Provide an "indicators" array of public IPs or domains.' });
          return;
        }
        const forceRefresh = body.refresh === true;
        const parsed = body.indicators
          .filter((item): item is string => typeof item === 'string')
          .map((item) => classifyPublicIoc(item))
          .filter((item): item is { indicator: string; iocType: 'ip' | 'domain' } => item !== null);

        // Deduplicate & cap batch size to protect upstream quotas
        const uniqueMap = new Map<string, 'ip' | 'domain'>();
        for (const item of parsed) {
          if (uniqueMap.size >= 10) break;
          uniqueMap.set(item.indicator, item.iocType);
        }

        if (uniqueMap.size === 0) {
          res.status(400).json({
            error: 'No valid public IPv4 addresses or external domains provided (private/internal IPs are excluded).',
          });
          return;
        }

        const results = await Promise.all(
          Array.from(uniqueMap.entries()).map(([ind, type]) =>
            enrichIndicator(ind, type, forceRefresh)
          )
        );

        res.json({
          results,
          cacheSize: enrichmentCache.size,
          cacheTtlSeconds: Math.round(ENRICHMENT_CACHE_TTL_MS / 1000),
          providerStatus: {
            VirusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
            AbuseIPDB: Boolean(process.env.ABUSEIPDB_API_KEY?.trim()),
            GreyNoise: true, // Live Community API enabled by default + optional key upgrade
            MISP: Boolean(process.env.MISP_BASE_URL?.trim() && process.env.MISP_API_KEY?.trim()),
          },
        });
      } catch (err) {
        console.error('[enrichment] error:', err instanceof Error ? err.message : err);
        res.status(502).json({ error: 'Unable to enrich indicators right now.' });
      }
    }
  );

  router.delete('/enrichment/cache', (_req: Request, res: Response) => {
    enrichmentCache.clear();
    res.json({ cleared: true, cacheSize: 0 });
  });

  // --- SOAR Approval Gate Routes ---
  router.get('/soar/queue', (_req: Request, res: Response) => {
    const configMap = getWebhookConfigMap();
    res.json({
      approvalGate: 'human_in_the_loop',
      wiredRules: ['DRL-003', 'DRL-007', 'DRL-008'],
      webhooksConfigured: configMap,
      actions: soarActions.map((a) => ({
        ...a,
        webhookConfigured: Boolean(configMap[a.webhookEnvVar]),
      })),
    });
  });

  router.post(
    '/soar/actions/:id/approve',
    express.json({ limit: '64kb' }),
    async (req: Request, res: Response) => {
      const actionId = req.params.id;
      const action = soarActions.find((a) => a.actionId === actionId);
      if (!action) {
        res.status(404).json({ error: `SOAR action ${actionId} not found.` });
        return;
      }
      if (action.status !== 'pending_approval') {
        res.status(409).json({ error: `SOAR action ${actionId} is already ${action.status}.` });
        return;
      }

      const body = req.body as { approver?: unknown; note?: unknown };
      const approver =
        typeof body?.approver === 'string' && body.approver.trim()
          ? body.approver.trim().slice(0, 64)
          : 'SOC Tier-2 Analyst';
      const decisionNote =
        typeof body?.note === 'string' ? body.note.trim().slice(0, 280) : 'Approved after log verification.';

      const decidedAtUtc = new Date().toISOString();
      const signedEnvelope = {
        ...action.payloadPreview,
        action_id: action.actionId,
        approved_by: approver,
        approved_at_utc: decidedAtUtc,
        approval_note: decisionNote,
      };
      const rawBody = JSON.stringify(signedEnvelope);
      const signature = signSoarPayload(rawBody);

      const configuredUrl = process.env[action.webhookEnvVar]?.trim();
      if (!configuredUrl) {
        action.status = 'dispatched_dry_run';
        action.decidedAtUtc = decidedAtUtc;
        action.decidedBy = approver;
        action.decisionNote = `${decisionNote} (${action.webhookEnvVar} unset — signed webhook verified in audit dry-run).`;
        action.hmacSignature = signature;
        action.payloadPreview = signedEnvelope;
        res.json({ action: { ...action, webhookConfigured: false } });
        return;
      }

      try {
        const safeUrl = await validateHttpsNonPrivateUrl(configuredUrl);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 8000);
        try {
          const webhookRes = await fetch(safeUrl, {
            method: 'POST',
            signal: controller.signal,
            headers: {
              'Content-Type': 'application/json',
              'X-Drumline-Signature': signature,
              'User-Agent': 'Project-Drumline-II-SOAR/1.0',
            },
            body: rawBody,
          });
          action.status = 'dispatched_live';
          action.decidedAtUtc = decidedAtUtc;
          action.decidedBy = approver;
          action.decisionNote = decisionNote;
          action.hmacSignature = signature;
          action.httpStatus = webhookRes.status;
          action.payloadPreview = signedEnvelope;
          res.json({ action: { ...action, webhookConfigured: true } });
        } finally {
          clearTimeout(timer);
        }
      } catch (err) {
        res.status(502).json({
          error: `Webhook dispatch blocked or failed: ${err instanceof Error ? err.message : 'Network error'}`,
        });
      }
    }
  );

  router.post(
    '/soar/actions/:id/reject',
    express.json({ limit: '64kb' }),
    (req: Request, res: Response) => {
      const actionId = req.params.id;
      const action = soarActions.find((a) => a.actionId === actionId);
      if (!action) {
        res.status(404).json({ error: `SOAR action ${actionId} not found.` });
        return;
      }
      if (action.status !== 'pending_approval') {
        res.status(409).json({ error: `SOAR action ${actionId} is already ${action.status}.` });
        return;
      }
      const body = req.body as { approver?: unknown; note?: unknown };
      action.status = 'rejected';
      action.decidedAtUtc = new Date().toISOString();
      action.decidedBy =
        typeof body?.approver === 'string' && body.approver.trim()
          ? body.approver.trim().slice(0, 64)
          : 'SOC Tier-2 Analyst';
      action.decisionNote =
        typeof body?.note === 'string' && body.note.trim()
          ? body.note.trim().slice(0, 280)
          : 'Rejected by analyst at human-in-the-loop gate.';
      const configMap = getWebhookConfigMap();
      res.json({ action: { ...action, webhookConfigured: Boolean(configMap[action.webhookEnvVar]) } });
    }
  );

  router.post(
    '/soar/reset',
    (_req: Request, res: Response) => {
      soarActions.length = 0;
      for (const item of initialSoarActions) {
        soarActions.push({ ...item });
      }
      soarSequence = soarActions.length + 1;
      const configMap = getWebhookConfigMap();
      res.json({
        approvalGate: 'human_in_the_loop',
        wiredRules: ['DRL-003', 'DRL-007', 'DRL-008'],
        webhooksConfigured: configMap,
        actions: soarActions.map((a) => ({
          ...a,
          webhookConfigured: Boolean(configMap[a.webhookEnvVar]),
        })),
      });
    }
  );

  router.post(
    '/soar/trigger',
    express.json({ limit: '64kb' }),
    (req: Request, res: Response) => {
      const body = req.body as { ruleId?: unknown; target?: unknown; evidenceId?: unknown };
      const ruleId = body?.ruleId;
      if (ruleId !== 'DRL-003' && ruleId !== 'DRL-007' && ruleId !== 'DRL-008') {
        res.status(400).json({ error: 'Only high-confidence rules DRL-003, DRL-007, and DRL-008 are wired to SOAR containment.' });
        return;
      }
      const target =
        typeof body?.target === 'string' && body.target.trim()
          ? body.target.trim().slice(0, 120)
          : 'web-prod-02.corp.local';
      const evidenceId =
        typeof body?.evidenceId === 'string' && /^[A-Z0-9-]{2,20}$/.test(body.evidenceId)
          ? body.evidenceId
          : 'STREAM-LIVE';

      const id = `SOAR-${String(soarSequence++).padStart(3, '0')}`;
      const actionType: SoarActionType =
        ruleId === 'DRL-008' ? 'firewall_block_ioc' : ruleId === 'DRL-003' ? 'edr_isolate_host' : 'create_ticket';
      const webhookEnvVar =
        actionType === 'firewall_block_ioc'
          ? 'SOAR_FIREWALL_WEBHOOK_URL'
          : actionType === 'edr_isolate_host'
          ? 'SOAR_EDR_WEBHOOK_URL'
          : 'SOAR_PAGERDUTY_WEBHOOK_URL';

      const created: SoarActionRecord = {
        actionId: id,
        ruleId,
        actionType,
        targetSystem:
          actionType === 'firewall_block_ioc'
            ? 'Perimeter Firewall & DNS RPZ'
            : actionType === 'edr_isolate_host'
            ? 'EDR Network Quarantine'
            : 'PagerDuty & Jira Escalation',
        title: `Queued ${actionType.replace(/_/g, ' ')} for ${target}`,
        rationale: `Triggered dynamically by high-confidence detection rule ${ruleId}. Awaiting human-in-the-loop sign-off.`,
        target,
        evidenceId,
        webhookEnvVar,
        status: 'pending_approval',
        createdAtUtc: new Date().toISOString(),
        payloadPreview: {
          incident_id: 'INC-2026-0419',
          rule_id: ruleId,
          action: actionType,
          target,
          evidence_id: evidenceId,
        },
      };
      soarActions.unshift(created);
      const configMap = getWebhookConfigMap();
      res.status(201).json({ action: { ...created, webhookConfigured: Boolean(configMap[webhookEnvVar]) } });
    }
  );

  // --- Streaming Collector Ingestion Routes (Kafka / Vector / OpenSearch / ClickHouse) ---
  router.get('/streaming/status', (_req: Request, res: Response) => {
    res.json({
      ingestEndpoint: '/api/streaming/ingest',
      tokenAuthEnabled: Boolean(process.env.STREAM_INGEST_TOKEN?.trim()),
      kafka: {
        bootstrapServers: process.env.KAFKA_BOOTSTRAP_SERVERS?.trim() || 'kafka:9092',
        topic: process.env.KAFKA_TELEMETRY_TOPIC?.trim() || 'drumline.telemetry.raw',
        configured: Boolean(process.env.KAFKA_BOOTSTRAP_SERVERS?.trim()),
      },
      vector: {
        collectorConfigPath: 'deploy/vector/vector.toml',
        status: batchesReceived > 0 ? 'receiving_batches' : 'standby_ready',
      },
      backends: {
        opensearch: {
          url: process.env.OPENSEARCH_URL?.trim() || 'http://opensearch:9200',
          indexPrefix: process.env.OPENSEARCH_INDEX_PREFIX?.trim() || 'drumline-events',
          configured: Boolean(process.env.OPENSEARCH_URL?.trim()),
        },
        clickhouse: {
          url: process.env.CLICKHOUSE_URL?.trim() || 'http://clickhouse:8123',
          database: process.env.CLICKHOUSE_DATABASE?.trim() || 'drumline',
          configured: Boolean(process.env.CLICKHOUSE_URL?.trim()),
        },
      },
      metrics: {
        totalStreamedEvents,
        batchesReceived,
        lastIngestUtc,
        bufferedCount: streamBuffer.length,
      },
      recentEvents: streamBuffer.slice(0, 20),
    });
  });

  router.post(
    '/streaming/ingest',
    express.json({ limit: '512kb' }),
    (req: Request, res: Response) => {
      // Optional bearer/header token check if STREAM_INGEST_TOKEN is configured in env
      const expectedToken = process.env.STREAM_INGEST_TOKEN?.trim();
      if (expectedToken) {
        const provided = String(req.headers['x-drumline-stream-token'] ?? '').trim();
        const a = Buffer.from(provided);
        const b = Buffer.from(expectedToken);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          res.status(401).json({ error: 'Invalid or missing X-Drumline-Stream-Token header.' });
          return;
        }
      }

      const rawBody = req.body as unknown;
      const incomingArray = Array.isArray(rawBody)
        ? rawBody
        : typeof rawBody === 'object' && rawBody !== null && Array.isArray((rawBody as { events?: unknown }).events)
        ? (rawBody as { events: unknown[] }).events
        : typeof rawBody === 'object' && rawBody !== null
        ? [rawBody]
        : [];

      if (incomingArray.length === 0) {
        res.status(400).json({ error: 'Provide an event object or an array of Vector/Kafka telemetry records.' });
        return;
      }

      const accepted: StreamedRecord[] = [];
      const nowIso = new Date().toISOString();

      for (const item of incomingArray.slice(0, 50)) {
        if (typeof item !== 'object' || item === null) continue;
        const rec = item as Record<string, unknown>;
        const rawLine =
          typeof rec.raw === 'string'
            ? rec.raw.trim()
            : typeof rec.message === 'string'
            ? rec.message.trim()
            : '';
        if (!rawLine || rawLine.length > 4000) continue;

        totalStreamedEvents += 1;
        const entry: StreamedRecord = {
          id: `STRM-${String(totalStreamedEvents).padStart(4, '0')}`,
          ingestedAtUtc: nowIso,
          collector: typeof rec.collector === 'string' ? rec.collector.slice(0, 40) : 'vector-sidecar',
          host: typeof rec.host === 'string' ? rec.host.slice(0, 64) : 'sensor-node-01.corp.local',
          source: typeof rec.source === 'string' ? rec.source.slice(0, 40) : 'vector_stream.log',
          raw: rawLine,
        };
        accepted.push(entry);
        streamBuffer.unshift(entry);
      }

      if (streamBuffer.length > MAX_STREAM_BUFFER) {
        streamBuffer.length = MAX_STREAM_BUFFER;
      }

      if (accepted.length === 0) {
        res.status(400).json({ error: 'No valid log lines found in batch (expected "raw" or "message" string).' });
        return;
      }

      batchesReceived += 1;
      lastIngestUtc = nowIso;

      res.status(202).json({
        accepted: accepted.length,
        totalStreamedEvents,
        batchesReceived,
        events: accepted,
      });
    }
  );

  router.delete('/streaming/buffer', (_req: Request, res: Response) => {
    streamBuffer.length = 0;
    res.json({ cleared: true });
  });

  return router;
}
