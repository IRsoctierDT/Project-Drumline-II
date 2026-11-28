import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Maximize2, Network, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';
import { LogEvent, SeverityLevel } from '../types/soc';

interface NetworkTopologyGraphProps {
  events: LogEvent[];
  onInspectEvent: (eventId: string) => void;
}

type NodeZone = 'external' | 'dmz' | 'internal-db' | 'infra';

interface TopologyNode extends d3.SimulationNodeDatum {
  id: string;
  ip: string;
  label: string;
  role: string;
  zone: NodeZone;
  peakSeverity: SeverityLevel;
  inboundCount: number;
  outboundCount: number;
  totalBytesOut: number;
  eventIds: string[];
  mitreIds: string[];
}

interface TopologyLink extends d3.SimulationLinkDatum<TopologyNode> {
  id: string;
  sourceIp: string;
  targetIp: string;
  source: string | TopologyNode;
  target: string | TopologyNode;
  count: number;
  peakSeverity: SeverityLevel;
  protocolLabel: string;
  bytesOut: number;
  mitreIds: string[];
  eventIds: string[];
  isExfil: boolean;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_COLOR_HEX: Record<SeverityLevel, string> = {
  critical: '#EF4444',
  high: '#F59E0B',
  medium: '#0EA5E9',
  low: '#64748B',
  info: '#10B981',
};

const SEVERITY_TEXT_CLASS: Record<SeverityLevel, string> = {
  critical: 'text-red-600 dark:text-red-400',
  high: 'text-amber-600 dark:text-amber-400',
  medium: 'text-sky-600 dark:text-sky-400',
  low: 'text-slate-500 dark:text-slate-400',
  info: 'text-emerald-600 dark:text-emerald-400',
};

const KNOWN_ASSETS: Record<string, { label: string; role: string; zone: NodeZone }> = {
  '185.220.101.42': { label: '185.220.101.42', role: 'External Recon / Tor Exit', zone: 'external' },
  '91.214.124.18': { label: '91.214.124.18', role: 'External Exploit Source', zone: 'external' },
  '45.142.212.61': { label: '45.142.212.61', role: 'C2 & Exfiltration Drop Server', zone: 'external' },
  '10.24.12.18': { label: 'web-prod-02', role: 'DMZ Web & Export API', zone: 'dmz' },
  '10.24.30.44': { label: 'db-fin-01', role: 'Internal Finance PostgreSQL', zone: 'internal-db' },
  '10.24.1.53': { label: 'dns-rec-01', role: 'Internal DNS Resolver', zone: 'infra' },
  '10.24.4.10': { label: 'lb-edge-01', role: 'HAProxy Load Balancer', zone: 'infra' },
  '10.24.8.51': { label: 'corp-vpn-gw', role: 'Corporate Engineering VPN', zone: 'infra' },
  '10.24.1.10': { label: 'soc-edr-ctrl', role: 'SOC EDR Containment Controller', zone: 'infra' },
};

const ZONE_LABELS: Record<NodeZone, string> = {
  external: 'External Internet',
  dmz: 'DMZ Tier',
  'internal-db': 'Finance DB Subnet',
  infra: 'Core Infrastructure',
};

function classifyIp(ip: string): { label: string; role: string; zone: NodeZone } {
  if (KNOWN_ASSETS[ip]) return KNOWN_ASSETS[ip];
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('172.16.')) {
    return { label: ip, role: 'Internal Host', zone: 'infra' };
  }
  return { label: ip, role: 'External Threat Actor', zone: 'external' };
}

function inferFlowLabel(eventsOnLink: LogEvent[], totalBytesOut: number): string {
  if (totalBytesOut >= 1_000_000) {
    return `HTTPS Exfil (${(totalBytesOut / (1024 * 1024)).toFixed(1)} MB)`;
  }
  const hasDns = eventsOnLink.some((e) => e.source === 'zeek_dns.log');
  if (hasDns) {
    const hasCrit = eventsOnLink.some((e) => e.severity === 'critical');
    return hasCrit ? 'DNS Tunneling' : 'DNS Lookup';
  }
  const hasSsh = eventsOnLink.some((e) => e.source === 'auth.log');
  const hasWeb = eventsOnLink.some((e) => e.source === 'nginx_access.log');
  const hasSysmon = eventsOnLink.some((e) => e.source === 'sysmon_edr.json');

  if (hasSsh && hasSysmon) return 'SSH Pivot + pg_dump';
  if (hasSsh && hasWeb) return 'SSH Brute + Web Exploit';
  if (hasSysmon) return 'Reverse Shell / C2';
  if (hasSsh) return 'SSH Auth';
  if (hasWeb) return 'HTTP / API';
  return 'Network Flow';
}

export const NetworkTopologyGraph: React.FC<NetworkTopologyGraphProps> = ({
  events,
  onInspectEvent,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const [filterMode, setFilterMode] = useState<'all' | 'malicious'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('10.24.12.18');
  const [selectedLinkId, setSelectedLinkId] = useState<string | null>(null);

  // Build dynamic nodes and directed links from active telemetry events
  const { nodes, links, eventsById } = useMemo(() => {
    const eventMap = new Map<string, LogEvent>();
    for (const ev of events) eventMap.set(ev.id, ev);

    const activeEvents =
      filterMode === 'malicious'
        ? events.filter((e) => e.severity !== 'info' && e.severity !== 'low')
        : events;

    const nodeMap = new Map<string, TopologyNode>();
    const linkEventsMap = new Map<string, LogEvent[]>();

    const ensureNode = (ip: string): TopologyNode => {
      const existing = nodeMap.get(ip);
      if (existing) return existing;
      const meta = classifyIp(ip);
      const created: TopologyNode = {
        id: ip,
        ip,
        label: meta.label,
        role: meta.role,
        zone: meta.zone,
        peakSeverity: 'info',
        inboundCount: 0,
        outboundCount: 0,
        totalBytesOut: 0,
        eventIds: [],
        mitreIds: [],
      };
      nodeMap.set(ip, created);
      return created;
    };

    for (const ev of activeEvents) {
      if (!ev.srcIp || !ev.destIp || ev.srcIp === '0.0.0.0') continue;

      const srcNode = ensureNode(ev.srcIp);
      const dstNode = ensureNode(ev.destIp);

      if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[srcNode.peakSeverity]) {
        srcNode.peakSeverity = ev.severity;
      }
      if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[dstNode.peakSeverity]) {
        dstNode.peakSeverity = ev.severity;
      }

      if (!srcNode.eventIds.includes(ev.id)) srcNode.eventIds.push(ev.id);
      if (!dstNode.eventIds.includes(ev.id)) dstNode.eventIds.push(ev.id);
      if (ev.mitreId && !srcNode.mitreIds.includes(ev.mitreId)) srcNode.mitreIds.push(ev.mitreId);
      if (ev.mitreId && !dstNode.mitreIds.includes(ev.mitreId)) dstNode.mitreIds.push(ev.mitreId);

      if (ev.srcIp !== ev.destIp) {
        srcNode.outboundCount += 1;
        dstNode.inboundCount += 1;
        if (ev.bytesOut) srcNode.totalBytesOut += ev.bytesOut;

        const linkKey = `${ev.srcIp}->${ev.destIp}`;
        const list = linkEventsMap.get(linkKey) ?? [];
        list.push(ev);
        linkEventsMap.set(linkKey, list);
      }
    }

    const builtLinks: TopologyLink[] = Array.from(linkEventsMap.entries()).map(
      ([linkKey, linkEvents]) => {
        const [sourceIp, targetIp] = linkKey.split('->');
        let peakSeverity: SeverityLevel = 'info';
        let bytesOut = 0;
        const mitreSet = new Set<string>();
        for (const ev of linkEvents) {
          if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[peakSeverity]) {
            peakSeverity = ev.severity;
          }
          if (ev.bytesOut) bytesOut += ev.bytesOut;
          if (ev.mitreId) mitreSet.add(ev.mitreId);
        }
        const isExfil =
          bytesOut >= 1_000_000 ||
          linkEvents.some((e) => e.phase === 'Exfiltration' || e.phase === 'Lateral Movement');
        return {
          id: linkKey,
          sourceIp,
          targetIp,
          source: sourceIp,
          target: targetIp,
          count: linkEvents.length,
          peakSeverity,
          protocolLabel: inferFlowLabel(linkEvents, bytesOut),
          bytesOut,
          mitreIds: Array.from(mitreSet),
          eventIds: linkEvents.map((e) => e.id),
          isExfil,
        };
      }
    );

    return {
      nodes: Array.from(nodeMap.values()),
      links: builtLinks,
      eventsById: eventMap,
    };
  }, [events, filterMode]);

  // Run D3 force-directed network layout
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 820;
    const height = 400;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    if (nodes.length === 0) return;

    // Clone arrays so D3 simulation mutates safely without tainting React memo objects
    const simNodes: TopologyNode[] = nodes.map((n) => ({ ...n }));
    const simLinks: TopologyLink[] = links.map((l) => ({ ...l }));

    // Horizontal zone targets so kill-chain naturally flows left -> right
    const zoneTargetX: Record<NodeZone, number> = {
      external: width * 0.16,
      dmz: width * 0.5,
      'internal-db': width * 0.84,
      infra: width * 0.62,
    };

    const defs = svg.append('defs');

    // Subtle dot grid pattern
    const pattern = defs
      .append('pattern')
      .attr('id', 'topology-dot-grid')
      .attr('width', 22)
      .attr('height', 22)
      .attr('patternUnits', 'userSpaceOnUse');
    pattern
      .append('circle')
      .attr('cx', 1)
      .attr('cy', 1)
      .attr('r', 1)
      .attr('class', 'fill-slate-300/60 dark:fill-slate-700/55');

    // Directional arrowheads per severity color
    (Object.keys(SEVERITY_COLOR_HEX) as SeverityLevel[]).forEach((sev) => {
      defs
        .append('marker')
        .attr('id', `arrow-${sev}`)
        .attr('viewBox', '0 -5 10 10')
        .attr('refX', 26)
        .attr('refY', 0)
        .attr('markerWidth', 6)
        .attr('markerHeight', 6)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4.5L9,0L0,4.5Z')
        .attr('fill', SEVERITY_COLOR_HEX[sev]);
    });

    // Background rect capturing zoom/pan & clearing selection
    svg
      .append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', 'url(#topology-dot-grid)')
      .on('click', () => {
        setSelectedLinkId(null);
      });

    const zoomLayer = svg.append('g').attr('class', 'topology-zoom-layer');

    // Subtle zone lane guides inside the zoom layer
    const zoneColumns: Array<{ zone: NodeZone; x: number; title: string }> = [
      { zone: 'external', x: width * 0.16, title: 'External / Threat' },
      { zone: 'dmz', x: width * 0.5, title: 'DMZ Tier' },
      { zone: 'internal-db', x: width * 0.84, title: 'Internal / Finance' },
    ];

    zoomLayer
      .append('g')
      .selectAll('text')
      .data(zoneColumns)
      .join('text')
      .attr('x', (d) => d.x)
      .attr('y', 22)
      .attr('text-anchor', 'middle')
      .attr('class', 'fill-slate-400 dark:fill-slate-500 text-[10px] font-mono')
      .text((d) => d.title);

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.55, 2.4])
      .on('zoom', (event) => {
        zoomLayer.attr('transform', event.transform.toString());
      });

    zoomRef.current = zoom;
    svg.call(zoom);

    const linkGroup = zoomLayer.append('g').attr('class', 'links');
    const linkLabelGroup = zoomLayer.append('g').attr('class', 'link-labels');
    const nodeGroup = zoomLayer.append('g').attr('class', 'nodes');

    const linkPaths = linkGroup
      .selectAll<SVGPathElement, TopologyLink>('path')
      .data(simLinks)
      .join('path')
      .attr('fill', 'none')
      .attr('stroke', (d) => SEVERITY_COLOR_HEX[d.peakSeverity])
      .attr('stroke-width', (d) => (d.peakSeverity === 'critical' ? 2.4 : d.peakSeverity === 'high' ? 1.9 : 1.35))
      .attr('stroke-opacity', (d) => (d.peakSeverity === 'info' ? 0.55 : 0.85))
      .attr('marker-end', (d) => `url(#arrow-${d.peakSeverity})`)
      .attr('class', (d) => `cursor-pointer transition-opacity ${d.isExfil ? 'topology-flow-active' : ''}`)
      .on('click', (event, d) => {
        event.stopPropagation();
        setSelectedLinkId(d.id);
        setSelectedNodeId(null);
      });

    const linkLabels = linkLabelGroup
      .selectAll<SVGTextElement, TopologyLink>('text')
      .data(simLinks)
      .join('text')
      .attr('text-anchor', 'middle')
      .attr('dy', -6)
      .attr('class', 'fill-slate-600 dark:fill-slate-300 text-[10px] font-mono pointer-events-none select-none')
      .text((d) => d.protocolLabel);

    const nodeSelection = nodeGroup
      .selectAll<SVGGElement, TopologyNode>('g')
      .data(simNodes)
      .join('g')
      .attr('class', 'cursor-grab active:cursor-grabbing')
      .on('click', (event, d) => {
        event.stopPropagation();
        setSelectedNodeId(d.id);
        setSelectedLinkId(null);
      });

    // Outer subtle severity ring
    nodeSelection
      .append('circle')
      .attr('r', (d) => (d.zone === 'dmz' || d.zone === 'internal-db' ? 22 : 18))
      .attr('fill', 'none')
      .attr('stroke', (d) => SEVERITY_COLOR_HEX[d.peakSeverity])
      .attr('stroke-opacity', (d) => (d.peakSeverity === 'critical' ? 0.42 : 0.22))
      .attr('stroke-width', (d) => (d.peakSeverity === 'critical' ? 2 : 1.2));

    // Core node body
    nodeSelection
      .append('circle')
      .attr('r', (d) => (d.zone === 'dmz' || d.zone === 'internal-db' ? 16 : 13))
      .attr('class', 'fill-white dark:fill-[#141D30]')
      .attr('stroke', (d) => SEVERITY_COLOR_HEX[d.peakSeverity])
      .attr('stroke-width', 2);

    // Inner zone glyph indicator (clean geometric center mark)
    nodeSelection
      .append('circle')
      .attr('r', 4)
      .attr('fill', (d) => SEVERITY_COLOR_HEX[d.peakSeverity]);

    // Primary hostname/IP label below node
    nodeSelection
      .append('text')
      .attr('y', (d) => (d.zone === 'dmz' || d.zone === 'internal-db' ? 35 : 31))
      .attr('text-anchor', 'middle')
      .attr('class', 'fill-slate-900 dark:fill-slate-100 text-[11px] font-mono font-semibold select-none')
      .text((d) => d.label);

    // Secondary role subtitle
    nodeSelection
      .append('text')
      .attr('y', (d) => (d.zone === 'dmz' || d.zone === 'internal-db' ? 47 : 43))
      .attr('text-anchor', 'middle')
      .attr('class', 'fill-slate-500 dark:fill-slate-400 text-[9.5px] select-none')
      .text((d) => (d.label === d.ip ? d.role : d.ip));

    // Force simulation
    const simulation = d3
      .forceSimulation<TopologyNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<TopologyNode, TopologyLink>(simLinks)
          .id((d) => d.id)
          .distance(185)
          .strength(0.55)
      )
      .force('charge', d3.forceManyBody().strength(-520))
      .force('collide', d3.forceCollide<TopologyNode>().radius(58))
      .force(
        'x',
        d3
          .forceX<TopologyNode>((d) => zoneTargetX[d.zone])
          .strength(0.38)
      )
      .force('y', d3.forceY<TopologyNode>(height / 2 + 8).strength(0.16));

    // Drag behavior
    const dragBehavior = d3
      .drag<SVGGElement, TopologyNode>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.25).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    nodeSelection.call(dragBehavior);

    // Compute curved edge geometry so opposing links never collide
    const linkCurveOffset = (d: TopologyLink): number => {
      const hasReverse = simLinks.some(
        (other) => other.sourceIp === d.targetIp && other.targetIp === d.sourceIp
      );
      return hasReverse ? 28 : 14;
    };

    simulation.on('tick', () => {
      linkPaths.attr('d', (d) => {
        const s = d.source as TopologyNode;
        const t = d.target as TopologyNode;
        const sx = s.x ?? 0;
        const sy = s.y ?? 0;
        const tx = t.x ?? 0;
        const ty = t.y ?? 0;
        const dx = tx - sx;
        const dy = ty - sy;
        const dist = Math.hypot(dx, dy) || 1;
        const curve = linkCurveOffset(d);
        const mx = (sx + tx) / 2 - (dy / dist) * curve;
        const my = (sy + ty) / 2 + (dx / dist) * curve;
        return `M ${sx} ${sy} Q ${mx} ${my} ${tx} ${ty}`;
      });

      linkLabels
        .attr('x', (d) => {
          const s = d.source as TopologyNode;
          const t = d.target as TopologyNode;
          const sx = s.x ?? 0;
          const sy = s.y ?? 0;
          const tx = t.x ?? 0;
          const ty = t.y ?? 0;
          const dx = tx - sx;
          const dy = ty - sy;
          const dist = Math.hypot(dx, dy) || 1;
          const curve = linkCurveOffset(d);
          return (sx + tx) / 2 - (dy / dist) * (curve * 0.65);
        })
        .attr('y', (d) => {
          const s = d.source as TopologyNode;
          const t = d.target as TopologyNode;
          const sx = s.x ?? 0;
          const sy = s.y ?? 0;
          const tx = t.x ?? 0;
          const ty = t.y ?? 0;
          const dx = tx - sx;
          const dy = ty - sy;
          const dist = Math.hypot(dx, dy) || 1;
          const curve = linkCurveOffset(d);
          return (sy + ty) / 2 + (dx / dist) * (curve * 0.65);
        });

      nodeSelection.attr('transform', (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    return () => {
      simulation.stop();
    };
  }, [nodes, links]);

  // Update visual emphasis whenever selection changes without restarting force simulation
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const svg = d3.select(svgEl);

    const connectedNodeIds = new Set<string>();
    if (selectedNodeId) {
      connectedNodeIds.add(selectedNodeId);
      for (const l of links) {
        if (l.sourceIp === selectedNodeId) connectedNodeIds.add(l.targetIp);
        if (l.targetIp === selectedNodeId) connectedNodeIds.add(l.sourceIp);
      }
    } else if (selectedLinkId) {
      const link = links.find((l) => l.id === selectedLinkId);
      if (link) {
        connectedNodeIds.add(link.sourceIp);
        connectedNodeIds.add(link.targetIp);
      }
    }

    const hasFocus = Boolean(selectedNodeId || selectedLinkId);

    svg
      .selectAll<SVGGElement, TopologyNode>('g.nodes > g')
      .transition()
      .duration(160)
      .attr('opacity', (d) => (!hasFocus || connectedNodeIds.has(d.id) ? 1 : 0.26));

    svg
      .selectAll<SVGPathElement, TopologyLink>('g.links > path')
      .transition()
      .duration(160)
      .attr('stroke-opacity', (d) => {
        if (!hasFocus) return d.peakSeverity === 'info' ? 0.55 : 0.85;
        if (selectedLinkId) return d.id === selectedLinkId ? 1 : 0.14;
        return d.sourceIp === selectedNodeId || d.targetIp === selectedNodeId ? 0.95 : 0.14;
      });

    svg
      .selectAll<SVGTextElement, TopologyLink>('g.link-labels > text')
      .transition()
      .duration(160)
      .attr('opacity', (d) => {
        if (!hasFocus) return 0.9;
        if (selectedLinkId) return d.id === selectedLinkId ? 1 : 0.15;
        return d.sourceIp === selectedNodeId || d.targetIp === selectedNodeId ? 1 : 0.15;
      });
  }, [selectedNodeId, selectedLinkId, links]);

  const handleZoom = (factor: number) => {
    const svgEl = svgRef.current;
    if (!svgEl || !zoomRef.current) return;
    d3.select(svgEl).transition().duration(200).call(zoomRef.current.scaleBy, factor);
  };

  const handleResetView = () => {
    const svgEl = svgRef.current;
    if (!svgEl || !zoomRef.current) return;
    d3.select(svgEl).transition().duration(240).call(zoomRef.current.transform, d3.zoomIdentity);
    setSelectedNodeId(null);
    setSelectedLinkId(null);
  };

  const selectedNode = useMemo(
    () => (selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) ?? null : null),
    [nodes, selectedNodeId]
  );

  const selectedLink = useMemo(
    () => (selectedLinkId ? links.find((l) => l.id === selectedLinkId) ?? null : null),
    [links, selectedLinkId]
  );

  const inspectorEvents = useMemo(() => {
    const ids = selectedLink
      ? selectedLink.eventIds
      : selectedNode
      ? selectedNode.eventIds
      : [];
    return ids
      .map((id) => eventsById.get(id))
      .filter((e): e is LogEvent => Boolean(e))
      .slice(-6)
      .reverse();
  }, [selectedLink, selectedNode, eventsById]);

  return (
    <section
      aria-label="Network topology and data flow graph"
      className="rounded-xl bg-white dark:bg-[#111726] border border-slate-200 dark:border-slate-800/80 overflow-hidden"
    >
      {/* Header & Interactive Controls */}
      <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-blue-500 shrink-0" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Network Topology & Attack Data Flow (D3.js)
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {nodes.length} hosts · {links.length} directed flows · Drag nodes to inspect relationships or click any node/edge to trace raw logs
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {/* Traffic Scope Segmented Control */}
          <div
            className="inline-flex items-center p-1 rounded-xl bg-slate-200/75 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800"
            role="group"
            aria-label="Filter topology flows"
          >
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={`px-3 py-1 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                filterMode === 'all'
                  ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              All Traffic
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('malicious')}
              className={`px-3 py-1 text-xs font-medium rounded-lg transition-all whitespace-nowrap ${
                filterMode === 'malicious'
                  ? 'bg-white dark:bg-white/[0.11] text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              Attack Flows Only
            </button>
          </div>

          <button
            type="button"
            onClick={() => handleZoom(1.22)}
            aria-label="Zoom in graph"
            className="glass-btn p-2"
            title="Zoom in"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => handleZoom(0.82)}
            aria-label="Zoom out graph"
            className="glass-btn p-2"
            title="Zoom out"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={handleResetView}
            className="glass-btn px-3 py-1.5 text-xs"
            title="Reset zoom and selection"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Main Split: Interactive D3 SVG Canvas + Contextual Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 divide-y xl:divide-y-0 xl:divide-x divide-slate-200 dark:divide-slate-800/80">
        <div className="xl:col-span-8 relative bg-slate-50/70 dark:bg-[#0B101B]">
          {nodes.length === 0 ? (
            <div className="h-[400px] flex flex-col items-center justify-center text-center px-6 space-y-1.5">
              <Maximize2 className="w-5 h-5 text-slate-400" />
              <div className="text-sm font-medium text-slate-700 dark:text-slate-300">
                No network flows matched in this view
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Switch to All Traffic or advance the attack replay to populate host relationships.
              </p>
            </div>
          ) : (
            <svg
              ref={svgRef}
              viewBox="0 0 820 400"
              className="w-full h-[360px] sm:h-[400px] block"
              role="img"
              aria-label="Interactive D3 force-directed network topology graph"
            />
          )}

          {/* Legend Strip */}
          <div className="px-5 py-2.5 border-t border-slate-200 dark:border-slate-800/80 bg-white/80 dark:bg-[#0E1422]/90 flex flex-wrap items-center justify-between gap-3 text-[11px] text-slate-600 dark:text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500 inline-block" aria-hidden="true" />
                Critical / Exfiltration
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block" aria-hidden="true" />
                High / Brute-Force
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-500 inline-block" aria-hidden="true" />
                Reconnaissance
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block" aria-hidden="true" />
                Nominal Traffic
              </span>
            </div>
            <span className="font-mono text-slate-500 dark:text-slate-400">
              Dashed animation = Lateral Pivot / Exfiltration
            </span>
          </div>
        </div>

        {/* Selected Node / Edge Inspector */}
        <div className="xl:col-span-4 p-5 flex flex-col justify-between bg-white dark:bg-[#111726] space-y-4">
          {selectedLink ? (
            <div className="space-y-4">
              <div className="space-y-1 pb-3 border-b border-slate-200 dark:border-slate-800/80">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  Directed Data Flow ·{' '}
                  <span className={`font-semibold capitalize ${SEVERITY_TEXT_CLASS[selectedLink.peakSeverity]}`}>
                    {selectedLink.peakSeverity}
                  </span>
                </div>
                <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  {selectedLink.protocolLabel}
                </h3>
                <div className="font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                  {selectedLink.sourceIp} → {selectedLink.targetIp}
                </div>
              </div>

              <dl className="grid grid-cols-2 gap-3 text-xs font-mono tabular-nums">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400 font-sans">Observed Events</dt>
                  <dd className="text-slate-900 dark:text-white font-semibold mt-0.5">
                    {selectedLink.count} records
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400 font-sans">Bytes Flagged</dt>
                  <dd className="text-slate-900 dark:text-white font-semibold mt-0.5">
                    {selectedLink.bytesOut > 0
                      ? `${(selectedLink.bytesOut / (1024 * 1024)).toFixed(2)} MB`
                      : 'Metadata only'}
                  </dd>
                </div>
              </dl>

              {selectedLink.mitreIds.length > 0 && (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  MITRE ATT&CK:{' '}
                  <span className="font-mono text-blue-600 dark:text-blue-400">
                    {selectedLink.mitreIds.join(', ')}
                  </span>
                </div>
              )}

              <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-slate-800/70">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Correlated Telemetry Records
                </div>
                <div className="space-y-1.5 max-h-[175px] overflow-y-auto">
                  {inspectorEvents.map((ev) => (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => onInspectEvent(ev.id)}
                      className="w-full text-left px-3 py-2 rounded-lg bg-slate-50 dark:bg-white/[0.03] hover:bg-blue-500/10 transition-colors"
                    >
                      <div className="flex items-center justify-between font-mono text-[11px] tabular-nums">
                        <span className="font-semibold text-blue-600 dark:text-blue-400">{ev.id}</span>
                        <span className="text-slate-400">{ev.timestamp.slice(11, 19)}Z</span>
                      </div>
                      <div className="text-xs text-slate-700 dark:text-slate-200 truncate mt-0.5">
                        {ev.summary}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : selectedNode ? (
            <div className="space-y-4">
              <div className="space-y-1 pb-3 border-b border-slate-200 dark:border-slate-800/80">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  {ZONE_LABELS[selectedNode.zone]} ·{' '}
                  <span className={`font-semibold capitalize ${SEVERITY_TEXT_CLASS[selectedNode.peakSeverity]}`}>
                    {selectedNode.peakSeverity}
                  </span>
                </div>
                <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  {selectedNode.label}
                </h3>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  {selectedNode.ip} · {selectedNode.role}
                </div>
              </div>

              <dl className="grid grid-cols-3 gap-2 text-xs font-mono tabular-nums">
                <div>
                  <dt className="text-slate-500 dark:text-slate-400 font-sans text-[11px]">Inbound</dt>
                  <dd className="text-slate-900 dark:text-white font-semibold mt-0.5">
                    {selectedNode.inboundCount}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400 font-sans text-[11px]">Outbound</dt>
                  <dd className="text-slate-900 dark:text-white font-semibold mt-0.5">
                    {selectedNode.outboundCount}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-slate-400 font-sans text-[11px]">Data Out</dt>
                  <dd className="text-slate-900 dark:text-white font-semibold mt-0.5">
                    {selectedNode.totalBytesOut > 0
                      ? `${(selectedNode.totalBytesOut / (1024 * 1024)).toFixed(1)} MB`
                      : '0 MB'}
                  </dd>
                </div>
              </dl>

              {selectedNode.mitreIds.length > 0 && (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Observed Techniques:{' '}
                  <span className="font-mono text-blue-600 dark:text-blue-400">
                    {selectedNode.mitreIds.join(', ')}
                  </span>
                </div>
              )}

              <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-slate-800/70">
                <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Recent Host Activity ({selectedNode.eventIds.length} events)
                </div>
                <div className="space-y-1.5 max-h-[175px] overflow-y-auto">
                  {inspectorEvents.map((ev) => (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => onInspectEvent(ev.id)}
                      className="w-full text-left px-3 py-2 rounded-lg bg-slate-50 dark:bg-white/[0.03] hover:bg-blue-500/10 transition-colors"
                    >
                      <div className="flex items-center justify-between font-mono text-[11px] tabular-nums">
                        <span className="font-semibold text-blue-600 dark:text-blue-400">{ev.id}</span>
                        <span className={`capitalize ${SEVERITY_TEXT_CLASS[ev.severity]}`}>
                          {ev.severity}
                        </span>
                      </div>
                      <div className="text-xs text-slate-700 dark:text-slate-200 truncate mt-0.5">
                        {ev.summary}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="h-full flex flex-col justify-center text-center py-10 space-y-2">
              <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
                Inspect Host or Data Flow
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed max-w-xs mx-auto">
                Click any host node or directed arrow on the D3 topology canvas to isolate its blast radius and jump straight to raw log evidence.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
