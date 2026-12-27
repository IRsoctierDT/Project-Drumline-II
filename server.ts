import 'dotenv/config';
import http from 'http';
import express from 'express';
import type { Request, Response } from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';
import { createOpsRouter } from './server/opsRoutes';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ALLOWED_AUDIO_MIMES = new Set([
  'audio/webm',
  'audio/mp4',
  'audio/mpeg',
  'audio/mp3',
  'audio/ogg',
  'audio/wav',
  'audio/x-wav',
  'audio/aac',
  'audio/flac',
]);

const MAX_AUDIO_BASE64_LENGTH = 14_000_000; // ~10 MB decoded audio cap

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Strict allowlist regex for MITRE ATT&CK technique IDs (e.g., T1190, T1059.004)
const MITRE_ID_RE = /^T\d{4}(?:\.\d{3})?$/;

// Curated correlation profiles linking MITRE ATT&CK techniques to CISA KEV CWEs & keywords
interface TechniqueCorrelationProfile {
  name: string;
  tactic: string;
  cwes: string[];
  keywords: string[];
  mitigations: string[];
  dataSources: string[];
}

const TECHNIQUE_PROFILES: Record<string, TechniqueCorrelationProfile> = {
  'T1595.003': {
    name: 'Active Scanning: Wordlist Scanning',
    tactic: 'Reconnaissance',
    cwes: ['CWE-200', 'CWE-22', 'CWE-538', 'CWE-284'],
    keywords: ['information disclosure', 'path traversal', 'exposed', 'configuration', 'unauthenticated'],
    mitigations: [
      'Deploy WAF rate limiting and automated scanner fingerprinting',
      'Remove sensitive dotfiles (.env, .git) from public web roots',
      'Disable verbose HTTP 500 stack traces in production',
    ],
    dataSources: ['Web Application Logs', 'Network Traffic Flow', 'WAF Telemetry'],
  },
  'T1110.004': {
    name: 'Brute Force: Credential Stuffing',
    tactic: 'Credential Access',
    cwes: ['CWE-287', 'CWE-307', 'CWE-798', 'CWE-306'],
    keywords: ['authentication', 'credential', 'password', 'hard-coded', 'brute', 'bypass'],
    mitigations: [
      'Disable SSH password authentication in favor of hardware-backed keys or short-lived certs',
      'Enforce adaptive lockout and fail2ban/IP reputation blocking',
      'Require MFA on all external administrative entry points',
    ],
    dataSources: ['Authentication Logs (auth.log)', 'Identity Provider Events', 'VPN Telemetry'],
  },
  'T1190': {
    name: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    cwes: ['CWE-78', 'CWE-89', 'CWE-94', 'CWE-502', 'CWE-434'],
    keywords: ['os command injection', 'sql injection', 'remote code execution', 'code injection', 'unrestricted upload'],
    mitigations: [
      'Eliminate shell_exec wrappers; enforce strict parameterized queries and input schemas',
      'Disable script execution inside user-writable upload directories',
      'Prioritize patching internet-facing CISA KEV assets within 48 hours',
    ],
    dataSources: ['Application Logs', 'Web Proxy / Nginx Access Logs', 'Network Intrusion Detection'],
  },
  'T1059.004': {
    name: 'Command & Scripting Interpreter: Unix Shell',
    tactic: 'Execution',
    cwes: ['CWE-78', 'CWE-77', 'CWE-94'],
    keywords: ['command injection', 'arbitrary commands', 'shell', 'os command', 'bash'],
    mitigations: [
      'Run web workers inside minimal distroless or read-only containers without interactive shells',
      'Alert via Sysmon/eBPF when web service UIDs spawn /bin/sh or /bin/bash',
      'Enforce AppArmor/SELinux execution profiles on nginx and php-fpm',
    ],
    dataSources: ['Sysmon Process Creation', 'Linux Auditd (execve)', 'EDR Behavioral Telemetry'],
  },
  'T1548.001': {
    name: 'Abuse Elevation Control: Setuid and Setgid',
    tactic: 'Privilege Escalation',
    cwes: ['CWE-269', 'CWE-250', 'CWE-732', 'CWE-276'],
    keywords: ['privilege escalation', 'root', 'permissions', 'incorrect default permissions', 'elevation'],
    mitigations: [
      'Enforce 0700 root:root ownership on all root cron scripts via CIS compliance checks',
      'Mount /tmp and /dev/shm with nosuid, noexec, nodev flags',
      'Monitor chmod SUID bit modifications in real time via FIM',
    ],
    dataSources: ['File Integrity Monitoring', 'Process Creation', 'Linux Auditd'],
  },
  'T1543.002': {
    name: 'Create or Modify System Process: Systemd Service',
    tactic: 'Persistence',
    cwes: ['CWE-269', 'CWE-732', 'CWE-284'],
    keywords: ['persistence', 'service', 'arbitrary file write', 'local privilege', 'backdoor'],
    mitigations: [
      'Alert on any write to /etc/systemd/system/ or authorized_keys outside CI/CD windows',
      'Enforce immutable infrastructure builds with automated drift detection',
      'Audit enabled systemd units against golden baseline manifests',
    ],
    dataSources: ['File Modification Telemetry', 'Service Creation Logs', 'OS Configuration Snapshots'],
  },
  'T1021.004': {
    name: 'Remote Services: SSH',
    tactic: 'Lateral Movement',
    cwes: ['CWE-287', 'CWE-522', 'CWE-798', 'CWE-863'],
    keywords: ['ssh', 'remote', 'credential', 'authentication bypass', 'improper access control'],
    mitigations: [
      'Segment DMZ VLANs from internal database tiers with explicit deny on TCP/22',
      'Replace static service SSH keys with ephemeral short-lived CA certificates',
      'Restrict service accounts via forced commands and source-IP Match blocks in sshd_config',
    ],
    dataSources: ['OpenSSH auth.log', 'Network Flow Telemetry', 'Bastion Session Recordings'],
  },
  'T1048.003': {
    name: 'Exfiltration Over Alternative Protocol',
    tactic: 'Exfiltration',
    cwes: ['CWE-200', 'CWE-319', 'CWE-918'],
    keywords: ['exfiltrat', 'data exposure', 'sensitive information', 'dns', 'unauthorized access'],
    mitigations: [
      'Enforce strict outbound egress allow-lists and block direct raw-IP HTTPS from DMZ hosts',
      'Deploy DNS RPZ sinkholing and Shannon entropy alerting on TXT/subdomain queries',
      'Apply DLP inspection on database dump staging directories and outbound proxies',
    ],
    dataSources: ['Zeek DNS Logs', 'Firewall Egress Telemetry', 'Network Connection Events'],
  },
};

interface CisaKevVulnerability {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  notes?: string;
  cwes?: string[];
}

interface CisaKevCatalog {
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: CisaKevVulnerability[];
}

interface CachedFeedData {
  fetchedAtMs: number;
  kevCatalog: CisaKevCatalog;
  mitreVersion: string;
  mitreModified: string;
  techniqueDescriptions: Map<string, string>;
}

const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
let feedCache: CachedFeedData | null = null;
let inflightUpstream: Promise<CachedFeedData> | null = null;

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&rsquo;/g, "'")
    .replace(/&ldquo;/g, '"')
    .replace(/&rdquo;/g, '"')
    .replace(/&mdash;/g, '—')
    .replace(/&ndash;/g, '–')
    .replace(/\[\d+\]/g, '');
}

function sanitizePlainText(htmlFragment: string): string {
  const stripped = htmlFragment.replace(/<[^>]+>/g, ' ');
  return decodeHtmlEntities(stripped).replace(/\s+/g, ' ').trim();
}

function buildMitreTechniqueUrl(techniqueId: string): string {
  if (!MITRE_ID_RE.test(techniqueId)) {
    return 'https://attack.mitre.org/techniques/enterprise/';
  }
  const parts = techniqueId.split('.');
  if (parts.length === 2) {
    return `https://attack.mitre.org/techniques/${parts[0]}/${parts[1]}/`;
  }
  return `https://attack.mitre.org/techniques/${parts[0]}/`;
}

async function fetchJsonWithTimeout<T>(url: string, timeoutMs = 8000): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Project-Drumline-II-SOC-Dashboard/1.0',
        Accept: 'application/json',
      },
    });
    if (!res.ok) {
      throw new Error(`Upstream HTTP ${res.status}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchMitreDescription(techniqueId: string): Promise<string | null> {
  if (!MITRE_ID_RE.test(techniqueId)) return null;
  const url = buildMitreTechniqueUrl(techniqueId);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6500);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Project-Drumline-II-SOC-Dashboard/1.0',
        Accept: 'text/html',
      },
    });
    if (!res.ok) return null;
    const html = await res.text();
    const match = html.match(/<div class="description-body">([\s\S]*?)<\/div>/i);
    if (!match) return null;
    const plain = sanitizePlainText(match[1]);
    return plain.length > 520 ? `${plain.slice(0, 517).trim()}...` : plain;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function loadUpstreamFeeds(techniqueIds: string[], forceRefresh: boolean): Promise<{
  data: CachedFeedData;
  cached: boolean;
}> {
  const now = Date.now();
  const missingDescriptions = feedCache
    ? techniqueIds.filter((id) => !feedCache!.techniqueDescriptions.has(id))
    : techniqueIds;

  if (
    !forceRefresh &&
    feedCache &&
    now - feedCache.fetchedAtMs < CACHE_TTL_MS &&
    missingDescriptions.length === 0
  ) {
    return { data: feedCache, cached: true };
  }

  if (!forceRefresh && inflightUpstream) {
    const data = await inflightUpstream;
    return { data, cached: false };
  }

  const fetchPromise = (async (): Promise<CachedFeedData> => {
    const [kevCatalog, mitreIndex] = await Promise.all([
      fetchJsonWithTimeout<CisaKevCatalog>(
        'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
      ),
      fetchJsonWithTimeout<{
        collections?: Array<{
          name?: string;
          versions?: Array<{ version?: string; modified?: string }>;
        }>;
      }>('https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json').catch(
        () => ({ collections: [] })
      ),
    ]);

    const enterpriseCollection = (mitreIndex.collections ?? []).find((c) =>
      (c.name ?? '').toLowerCase().includes('enterprise')
    );
    const latestMitre = enterpriseCollection?.versions?.[0];
    const mitreVersion = latestMitre?.version ?? 'Latest';
    const mitreModified = latestMitre?.modified ?? new Date().toISOString();

    const descriptions = new Map<string, string>(
      feedCache ? Array.from(feedCache.techniqueDescriptions.entries()) : []
    );

    const idsToFetch = techniqueIds.filter((id) => forceRefresh || !descriptions.has(id));
    await Promise.all(
      idsToFetch.map(async (id) => {
        const desc = await fetchMitreDescription(id);
        if (desc) {
          descriptions.set(id, desc);
        }
      })
    );

    const updated: CachedFeedData = {
      fetchedAtMs: Date.now(),
      kevCatalog,
      mitreVersion,
      mitreModified,
      techniqueDescriptions: descriptions,
    };
    feedCache = updated;
    return updated;
  })();

  inflightUpstream = fetchPromise;
  try {
    const data = await fetchPromise;
    return { data, cached: false };
  } finally {
    inflightUpstream = null;
  }
}

function correlateKevAdvisories(
  techniqueId: string,
  catalog: CisaKevCatalog
): {
  totalMatches: number;
  ransomwareLinkedCount: number;
  recentAdvisories: Array<{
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
  }>;
} {
  const profile = TECHNIQUE_PROFILES[techniqueId];
  const targetCwes = new Set(profile?.cwes ?? ['CWE-78', 'CWE-287']);
  const keywords = (profile?.keywords ?? ['remote code execution', 'injection']).map((k) =>
    k.toLowerCase()
  );

  const matched = catalog.vulnerabilities.filter((v) => {
    const vCwes = v.cwes ?? [];
    if (vCwes.some((cwe) => targetCwes.has(cwe))) {
      return true;
    }
    const haystack = `${v.vulnerabilityName} ${v.shortDescription}`.toLowerCase();
    return keywords.some((kw) => haystack.includes(kw));
  });

  // Sort newest CISA KEV additions first
  matched.sort((a, b) => (b.dateAdded ?? '').localeCompare(a.dateAdded ?? ''));

  const ransomwareLinkedCount = matched.filter(
    (v) => (v.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known'
  ).length;

  const recentAdvisories = matched.slice(0, 4).map((v) => {
    const cveSafe = /^CVE-\d{4}-\d{4,}$/i.test(v.cveID) ? v.cveID : '';
    const referenceUrl = cveSafe
      ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveSafe)}`
      : 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
    return {
      cveId: v.cveID,
      vendorProject: v.vendorProject,
      product: v.product,
      vulnerabilityName: v.vulnerabilityName,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate,
      shortDescription: v.shortDescription,
      requiredAction: v.requiredAction,
      knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || 'Unknown',
      cwes: v.cwes ?? [],
      referenceUrl,
    };
  });

  return {
    totalMatches: matched.length,
    ransomwareLinkedCount,
    recentAdvisories,
  };
}

async function startServer(): Promise<void> {
  const app = express();
  app.use('/api', createOpsRouter());

  app.post(
    '/api/transcribe',
    express.json({ limit: '16mb' }),
    async (req: Request, res: Response) => {
      try {
        const body = req.body as {
          audioBase64?: unknown;
          mimeType?: unknown;
          eventId?: unknown;
        };

        if (typeof body?.audioBase64 !== 'string' || body.audioBase64.trim().length < 32) {
          res.status(400).json({ error: 'Recorded audio payload is empty or invalid.' });
          return;
        }

        if (body.audioBase64.length > MAX_AUDIO_BASE64_LENGTH) {
          res.status(413).json({ error: 'Audio recording exceeds the 10 MB limit. Keep clips under 3 minutes.' });
          return;
        }

        const rawMime =
          typeof body.mimeType === 'string'
            ? body.mimeType.split(';')[0].trim().toLowerCase()
            : 'audio/webm';
        const mimeType = ALLOWED_AUDIO_MIMES.has(rawMime) ? rawMime : 'audio/webm';

        const ai = getGeminiClient();
        if (!ai) {
          res.status(503).json({
            error: 'Transcription service is not configured. Please check GEMINI_API_KEY in Settings > Secrets.',
          });
          return;
        }

        const safeEventId =
          typeof body.eventId === 'string' && /^[A-Z0-9-]{2,20}$/.test(body.eventId)
            ? body.eventId
            : 'selected log event';

        const response = await ai.models.generateContent({
          model: 'gemini-3.5-transcribe',
          contents: {
            parts: [
              {
                inlineData: {
                  mimeType,
                  data: body.audioBase64.trim(),
                },
              },
              {
                text: `Transcribe this SOC security analyst audio finding for ${safeEventId}. Preserve IP addresses, hostnames, file paths, CVE IDs, and MITRE ATT&CK technique IDs accurately. Output only the clean transcript text with no preamble or markdown formatting.`,
              },
            ],
          },
        });

        const transcript = (response.text ?? '').trim();
        if (!transcript) {
          res.status(422).json({
            error: 'No clear speech was detected in the recording. Please try speaking closer to your microphone.',
          });
          return;
        }

        res.json({ transcript });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.error('[transcribe] Audio transcription error:', message);
        if (message.includes('PERMISSION_DENIED') || message.includes('API_KEY_INVALID')) {
          res.status(403).json({
            error: 'Transcription credentials were rejected. Check your API key in Settings > Secrets.',
          });
          return;
        }
        if (message.includes('RESOURCE_EXHAUSTED')) {
          res.status(429).json({
            error: 'Transcription rate limit reached. Please wait a moment and try again.',
          });
          return;
        }
        res.status(502).json({
          error: 'Audio transcription failed. Please try recording again.',
        });
      }
    }
  );

  app.get('/api/threat-intel', async (req: Request, res: Response) => {
    try {
      const rawParam = typeof req.query.techniques === 'string' ? req.query.techniques : '';
      const forceRefresh = req.query.refresh === '1';

      const requestedIds = rawParam
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter((s) => MITRE_ID_RE.test(s));

      const uniqueIds = Array.from(
        new Set(
          requestedIds.length > 0 ? requestedIds : Object.keys(TECHNIQUE_PROFILES)
        )
      ).slice(0, 16);

      const { data, cached } = await loadUpstreamFeeds(uniqueIds, forceRefresh);

      const techniques = uniqueIds.map((id) => {
        const profile = TECHNIQUE_PROFILES[id];
        const correlated = correlateKevAdvisories(id, data.kevCatalog);
        const liveSummary =
          data.techniqueDescriptions.get(id) ??
          `Enterprise ATT&CK technique ${id} (${profile?.name ?? 'Identified Technique'}). Actively monitored in real-time CISA KEV vulnerability feeds.`;

        return {
          techniqueId: id,
          name: profile?.name ?? `MITRE Technique ${id}`,
          tactic: profile?.tactic ?? 'Enterprise ATT&CK',
          mitreUrl: buildMitreTechniqueUrl(id),
          liveSummary,
          mitigations: profile?.mitigations ?? [
            'Apply least-privilege access controls and continuous behavioral monitoring.',
          ],
          dataSources: profile?.dataSources ?? ['Endpoint Detection', 'Network Telemetry'],
          advisoryCount: correlated.totalMatches,
          ransomwareLinkedCount: correlated.ransomwareLinkedCount,
          recentAdvisories: correlated.recentAdvisories,
          feedSource: `MITRE ATT&CK v${data.mitreVersion} + CISA KEV ${data.kevCatalog.catalogVersion}`,
          lastUpdated: data.kevCatalog.dateReleased,
        };
      });

      res.json({
        fetchedAtUtc: new Date(data.fetchedAtMs).toISOString(),
        cached,
        sources: {
          cisaKevVersion: data.kevCatalog.catalogVersion,
          cisaKevReleased: data.kevCatalog.dateReleased,
          cisaKevTotalCount: data.kevCatalog.count,
          mitreAttackVersion: data.mitreVersion,
          mitreAttackModified: data.mitreModified,
        },
        techniques,
      });
    } catch (err) {
      console.error('[threat-intel] Upstream fetch error:', err instanceof Error ? err.message : err);
      res.status(502).json({
        error: 'Unable to reach live CISA KEV or MITRE ATT&CK feeds right now. Please retry shortly.',
      });
    }
  });

  const httpServer = http.createServer(app);
  let viteServer: { close: () => Promise<void> } | null = null;

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: false,
        ws: {
          server: httpServer,
        },
        watch: process.env.DISABLE_HMR === 'true' ? null : {},
      },
      appType: 'spa',
    });
    viteServer = vite;
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`[Drumline II] Server listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = () => {
    httpServer.close(() => {
      if (viteServer) {
        void viteServer.close().finally(() => process.exit(0));
      } else {
        process.exit(0);
      }
    });
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
