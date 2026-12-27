import { DetectionRule, KillChainPhase, SeverityLevel } from '../types/soc';

const TACTIC_MAP: Record<string, KillChainPhase> = {
  'attack.reconnaissance': 'Reconnaissance',
  'attack.initial_access': 'Initial Access',
  'attack.execution': 'Execution',
  'attack.persistence': 'Persistence',
  'attack.privilege_escalation': 'Privilege Escalation',
  'attack.lateral_movement': 'Lateral Movement',
  'attack.exfiltration': 'Exfiltration',
  'attack.credential_access': 'Initial Access',
};

function unquote(val: string): string {
  const s = val.trim();
  if (s.length >= 2 && ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"')))) {
    return s.slice(1, -1);
  }
  return s;
}

function evalBooleanCondition(condition: string, results: Record<string, boolean>): boolean {
  let expr = condition.trim();
  expr = expr.replace(/\b(1|any|all)\s+of\s+([A-Za-z0-9_*]+)\b/gi, (_m, quant: string, target: string) => {
    const keys =
      target.toLowerCase() === 'them'
        ? Object.keys(results)
        : Object.keys(results).filter((k) => k.startsWith(target.replace(/\*+$/, '')));
    const values = keys.map((k) => Boolean(results[k]));
    const matched = quant.toLowerCase() === 'all' ? values.length > 0 && values.every(Boolean) : values.some(Boolean);
    return matched ? 'TRUE' : 'FALSE';
  });

  const tokens = expr.match(/\(|\)|\b(?:and|or|not|TRUE|FALSE)\b|[A-Za-z0-9_]+/gi) ?? [];
  let pos = 0;

  const parseOr = (): boolean => {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos].toLowerCase() === 'or') {
      pos++;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };

  const parseAnd = (): boolean => {
    let left = parseNot();
    while (pos < tokens.length && tokens[pos].toLowerCase() === 'and') {
      pos++;
      const right = parseNot();
      left = left && right;
    }
    return left;
  };

  const parseNot = (): boolean => {
    if (pos < tokens.length && tokens[pos].toLowerCase() === 'not') {
      pos++;
      return !parseNot();
    }
    return parseAtom();
  };

  const parseAtom = (): boolean => {
    if (pos >= tokens.length) return false;
    const tok = tokens[pos];
    if (tok === '(') {
      pos++;
      const v = parseOr();
      if (pos < tokens.length && tokens[pos] === ')') pos++;
      return v;
    }
    pos++;
    if (tok === 'TRUE') return true;
    if (tok === 'FALSE') return false;
    return Boolean(results[tok]);
  };

  return tokens.length > 0 ? parseOr() : Object.values(results).some(Boolean);
}

function compileFieldMatcher(modifiers: string[], values: string[]): (text: string) => boolean {
  const requireAll = modifiers.includes('all');
  if (modifiers.includes('re')) {
    const regexes = values.map((v) => {
      try {
        return new RegExp(v, 'i');
      } catch {
        return null;
      }
    }).filter((r): r is RegExp => r !== null);

    return (text: string) =>
      regexes.length > 0 &&
      (requireAll ? regexes.every((r) => r.test(text)) : regexes.some((r) => r.test(text)));
  }

  const lowered = values.map((v) => v.toLowerCase());
  if (modifiers.includes('startswith')) {
    return (text: string) => {
      const t = text.toLowerCase();
      return requireAll ? lowered.every((v) => t.startsWith(v)) : lowered.some((v) => t.startsWith(v));
    };
  }
  if (modifiers.includes('endswith')) {
    return (text: string) => {
      const t = text.toLowerCase();
      return requireAll ? lowered.every((v) => t.endsWith(v)) : lowered.some((v) => t.endsWith(v));
    };
  }
  return (text: string) => {
    const t = text.toLowerCase();
    return requireAll ? lowered.every((v) => t.includes(v)) : lowered.some((v) => t.includes(v));
  };
}

export function compileSigmaYamlToRule(yamlText: string): DetectionRule {
  const lines = yamlText.split(/\r?\n/);
  let title = '';
  let id = '';
  let description = '';
  let level = 'high';
  const tags: string[] = [];
  const detection: Record<string, Record<string, string[]> | string[] | string> = {};

  let section: string | null = null;
  let currentDetKey: string | null = null;
  let currentFieldKey: string | null = null;

  for (const raw of lines) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const trimmed = raw.trim();

    if (indent === 0 && trimmed.includes(':')) {
      const idx = trimmed.indexOf(':');
      const key = trimmed.slice(0, idx).trim();
      const val = trimmed.slice(idx + 1).trim();
      currentDetKey = null;
      currentFieldKey = null;
      if (val) {
        const cleanVal = unquote(val);
        if (key === 'title') title = cleanVal;
        else if (key === 'id') id = cleanVal;
        else if (key === 'description') description = cleanVal;
        else if (key === 'level') level = cleanVal.toLowerCase();
        section = null;
      } else {
        section = key;
      }
      continue;
    }

    if (section === 'tags' && trimmed.startsWith('- ')) {
      tags.push(unquote(trimmed.slice(2)));
      continue;
    }

    if (section === 'detection') {
      if (indent === 2 && trimmed.includes(':')) {
        const idx = trimmed.indexOf(':');
        const dk = trimmed.slice(0, idx).trim();
        const dv = trimmed.slice(idx + 1).trim();
        if (dk === 'condition') {
          detection.condition = unquote(dv);
          currentDetKey = null;
          currentFieldKey = null;
        } else if (dv) {
          detection[dk] = [unquote(dv)];
          currentDetKey = dk;
          currentFieldKey = null;
        } else {
          detection[dk] = {};
          currentDetKey = dk;
          currentFieldKey = null;
        }
      } else if (currentDetKey && indent === 4) {
        if (trimmed.startsWith('- ')) {
          if (!Array.isArray(detection[currentDetKey])) detection[currentDetKey] = [];
          (detection[currentDetKey] as string[]).push(unquote(trimmed.slice(2)));
        } else if (trimmed.includes(':')) {
          const idx = trimmed.indexOf(':');
          const fk = trimmed.slice(0, idx).trim();
          const fv = trimmed.slice(idx + 1).trim();
          currentFieldKey = fk;
          const obj = detection[currentDetKey];
          if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
            obj[fk] = fv ? [unquote(fv)] : [];
          }
        }
      } else if (currentDetKey && currentFieldKey && indent >= 6 && trimmed.startsWith('- ')) {
        const obj = detection[currentDetKey];
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          obj[currentFieldKey] = obj[currentFieldKey] ?? [];
          obj[currentFieldKey].push(unquote(trimmed.slice(2)));
        }
      }
    }
  }

  if (!title) {
    throw new Error('Sigma rule must define a "title:" field.');
  }

  const selectionMatchers: Record<string, (text: string) => boolean> = {};
  const previewPatterns: string[] = [];

  for (const [selName, selBody] of Object.entries(detection)) {
    if (selName === 'condition') continue;
    if (Array.isArray(selBody)) {
      previewPatterns.push(...selBody);
      selectionMatchers[selName] = compileFieldMatcher(['contains'], selBody);
    } else if (typeof selBody === 'object' && selBody !== null) {
      const fns: Array<(text: string) => boolean> = [];
      for (const [fieldSpec, vals] of Object.entries(selBody)) {
        const mods = fieldSpec.split('|').slice(1).map((m) => m.toLowerCase());
        previewPatterns.push(...vals);
        fns.push(compileFieldMatcher(mods, vals));
      }
      selectionMatchers[selName] = (text: string) => fns.length > 0 && fns.every((fn) => fn(text));
    }
  }

  if (Object.keys(selectionMatchers).length === 0) {
    throw new Error('Sigma rule must contain at least one selection under "detection:".');
  }

  const condition = typeof detection.condition === 'string' ? detection.condition : '1 of them';
  let mitreId = 'T1059';
  let phase: KillChainPhase = 'Execution';
  for (const tag of tags) {
    const low = tag.toLowerCase();
    const m = low.match(/attack\.(t\d{4}(?:\.\d{3})?)/);
    if (m) mitreId = m[1].toUpperCase();
    if (TACTIC_MAP[low]) phase = TACTIC_MAP[low];
  }

  const severity: SeverityLevel =
    level === 'critical' || level === 'high' || level === 'medium' || level === 'low' || level === 'info'
      ? level
      : 'high';

  const ruleId = `SIGMA-${(id || title.replace(/[^a-z0-9]/gi, '')).slice(0, 8).toUpperCase()}`;

  return {
    id: ruleId,
    name: title,
    description: description || `Compiled Sigma YAML rule (condition: ${condition}).`,
    severity,
    mitreId,
    mitreName: `Sigma Community Rule (${mitreId})`,
    phase,
    sourceFilter: 'all',
    pattern: `sigma(${condition}) · ${previewPatterns.slice(0, 3).join(' | ')}`,
    enabled: true,
    falsePositiveRate: 'Sigma Pack',
    engine: 'sigma',
    rawDefinition: yamlText,
    customMatcher: (raw: string, summary: string) => {
      const combined = `${raw} ${summary}`;
      const evalMap: Record<string, boolean> = {};
      for (const [selName, fn] of Object.entries(selectionMatchers)) {
        evalMap[selName] = fn(combined);
      }
      return evalBooleanCondition(condition, evalMap);
    },
  };
}

export function compileYaraTextToRules(yaraText: string): DetectionRule[] {
  const ruleRegex = /rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*?)\n\}/gm;
  const compiled: DetectionRule[] = [];
  let match: RegExpExecArray | null;

  while ((match = ruleRegex.exec(yaraText)) !== null) {
    const ruleName = match[1];
    const body = match[2];

    const meta: Record<string, string> = {};
    const metaMatch = body.match(/meta\s*:([\s\S]*?)(?=strings\s*:|condition\s*:|$)/);
    if (metaMatch) {
      const kvRe = /([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"/g;
      let kv: RegExpExecArray | null;
      while ((kv = kvRe.exec(metaMatch[1])) !== null) {
        meta[kv[1].toLowerCase()] = kv[2];
      }
    }

    const stringMatchers: Record<string, (text: string) => boolean> = {};
    const previewTokens: string[] = [];
    const stringsMatch = body.match(/strings\s*:([\s\S]*?)(?=condition\s*:|$)/);
    if (stringsMatch) {
      for (const rawLine of stringsMatch[1].split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('//')) continue;

        const qMatch = line.match(/^(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)$/);
        if (qMatch) {
          const ident = qMatch[1].slice(1);
          const lit = qMatch[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\');
          const nocase = qMatch[3].toLowerCase().includes('nocase');
          previewTokens.push(lit);
          stringMatchers[ident] = nocase
            ? (text: string) => text.toLowerCase().includes(lit.toLowerCase())
            : (text: string) => text.includes(lit);
          continue;
        }

        const rMatch = line.match(/^(\$[A-Za-z0-9_]+)\s*=\s*\/((?:\\.|[^/\\])+)\/([is]*)(?:\s.*)?$/);
        if (rMatch) {
          const ident = rMatch[1].slice(1);
          const rx = new RegExp(rMatch[2], rMatch[3].includes('i') ? 'i' : '');
          previewTokens.push(`/${rMatch[2]}/`);
          stringMatchers[ident] = (text: string) => rx.test(text);
        }
      }
    }

    if (Object.keys(stringMatchers).length === 0) {
      continue;
    }

    const condMatch = body.match(/condition\s*:([\s\S]*)$/);
    const rawCond = condMatch ? condMatch[1].trim() : 'any of them';
    const normCond = rawCond.replace(/\$([A-Za-z0-9_*]+)/g, '$1');

    const rawSev = (meta.severity || 'high').toLowerCase();
    const severity: SeverityLevel =
      rawSev === 'critical' || rawSev === 'high' || rawSev === 'medium' || rawSev === 'low' || rawSev === 'info'
        ? rawSev
        : 'high';

    compiled.push({
      id: `YARA-${ruleName.slice(0, 10).toUpperCase()}`,
      name: meta.description || ruleName,
      description: `Compiled YARA rule ${ruleName} (condition: ${rawCond}).`,
      severity,
      mitreId: (meta.mitre_id || 'T1059.004').toUpperCase(),
      mitreName: `YARA Rule (${ruleName})`,
      phase: (meta.phase as KillChainPhase) || 'Execution',
      sourceFilter: 'all',
      pattern: `yara(${rawCond}) · ${previewTokens.slice(0, 3).join(' | ')}`,
      enabled: true,
      falsePositiveRate: 'YARA Pack',
      engine: 'yara',
      rawDefinition: match[0],
      customMatcher: (raw: string, summary: string) => {
        const combined = `${raw} ${summary}`;
        const evalMap: Record<string, boolean> = {};
        for (const [key, fn] of Object.entries(stringMatchers)) {
          evalMap[key] = fn(combined);
        }
        return evalBooleanCondition(normCond, evalMap);
      },
    });
  }

  if (compiled.length === 0) {
    throw new Error('No valid YARA rule block with strings and condition was found.');
  }

  return compiled;
}
