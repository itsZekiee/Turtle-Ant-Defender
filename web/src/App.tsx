import React, { useMemo, useState } from 'react';
import { SAMPLE_REPORT } from './data/sampleReport';
import {
  BaselineEntry,
  CATEGORY_CATALOG,
  DiagnosticReport,
  Finding,
  FindingStatus,
  ReachabilityState,
  Severity,
} from './types/report';

const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const REACHABILITY_STATES: ReachabilityState[] = ['public', 'authenticated', 'internal_only', 'unknown'];

export function App() {
  const [report, setReport] = useState<DiagnosticReport>(SAMPLE_REPORT);
  const [selectedId, setSelectedId] = useState<string>(SAMPLE_REPORT.findings[0]?.id ?? '');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<number | 'ALL'>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [reachabilityFilter, setReachabilityFilter] = useState<ReachabilityState | 'ALL'>('ALL');
  const [statusFilter, setStatusFilter] = useState<FindingStatus | 'ALL'>('ALL');
  const [baselineMap, setBaselineMap] = useState<Record<string, BaselineEntry>>({});
  const [loadNotice, setLoadNotice] = useState<string>('Loaded built-in Phase 1 10-category sample report.');

  const effectiveFindings = useMemo(() => {
    return report.findings.map((f) => {
      if (baselineMap[f.fingerprint]) {
        return {
          ...f,
          status: 'baselined' as FindingStatus,
          suppression: {
            reason: baselineMap[f.fingerprint].reason,
            approved_by: baselineMap[f.fingerprint].approved_by,
          },
        };
      }
      return f;
    });
  }, [report.findings, baselineMap]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return effectiveFindings.filter((f) => {
      if (categoryFilter !== 'ALL' && f.category_rank !== categoryFilter) return false;
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (reachabilityFilter !== 'ALL' && f.reachability.state !== reachabilityFilter) return false;
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (!q) return true;
      const haystack = [
        f.id,
        f.rule_id,
        f.title,
        f.description,
        f.category_name,
        f.location.file ?? '',
        f.location.endpoint ?? '',
        f.location.package ?? '',
        ...(f.tags ?? []),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [effectiveFindings, search, categoryFilter, severityFilter, reachabilityFilter, statusFilter]);

  const selectedFinding: Finding | undefined =
    filteredFindings.find((f) => f.id === selectedId) ?? filteredFindings[0];

  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as DiagnosticReport;
        if (parsed.schema_version !== '1.0.0' || !Array.isArray(parsed.findings)) {
          setLoadNotice('Invalid report file: expected Turtle Ant - Defender finding.schema.json v1.0.0.');
          return;
        }
        setReport(parsed);
        setSelectedId(parsed.findings[0]?.id ?? '');
        setLoadNotice(`Loaded ${file.name} (${parsed.findings.length} findings).`);
      } catch (err) {
        setLoadNotice(`Failed to parse JSON report: ${(err as Error).message}`);
      }
    };
    reader.readAsText(file);
  };

  const handleFetchFromCLI = async () => {
    try {
      const resp = await fetch('http://127.0.0.1:8787/api/report');
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const parsed = (await resp.json()) as DiagnosticReport;
      setReport(parsed);
      setSelectedId(parsed.findings[0]?.id ?? '');
      setLoadNotice(`Fetched live report from local CLI server (${parsed.findings.length} findings).`);
    } catch (err) {
      setLoadNotice(
        `Could not reach local CLI server at http://127.0.0.1:8787/api/report (${(err as Error).message}). Start it with "turtle-ant serve".`,
      );
    }
  };

  const toggleBaseline = (finding: Finding) => {
    setBaselineMap((prev) => {
      const next = { ...prev };
      if (next[finding.fingerprint]) {
        delete next[finding.fingerprint];
      } else {
        next[finding.fingerprint] = {
          fingerprint: finding.fingerprint,
          rule_id: finding.rule_id,
          reason: 'Baselined via Turtle Ant - Defender Web UI for developer triage',
          approved_by: 'local-reviewer',
        };
      }
      return next;
    });
  };

  const exportBaseline = () => {
    const payload = {
      schema_version: '1.0.0',
      entries: Object.values(baselineMap),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '.turtle-ant-baseline.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const openCount = effectiveFindings.filter((f) => f.status === 'open' || f.status === 'needs_verification').length;
  const baselinedCount = effectiveFindings.length - openCount;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-badge">TA</div>
          <div>
            <h1>Turtle Ant - Defender</h1>
            <p className="subtitle">
              Defensive-Only Diagnostic Dashboard &middot; Schema v{report.schema_version} &middot; Target:{' '}
              <strong>{report.target.name}</strong>
            </p>
          </div>
        </div>
        <div className="topbar-actions">
          <span className="pill pill-defensive">Defensive-Only Mode</span>
          <label className="btn btn-secondary">
            Load Report JSON
            <input type="file" accept="application/json,.json" onChange={handleFileUpload} hidden />
          </label>
          <button className="btn btn-secondary" onClick={handleFetchFromCLI}>
            Connect CLI Server
          </button>
          <button
            className="btn btn-primary"
            onClick={exportBaseline}
            disabled={Object.keys(baselineMap).length === 0}
          >
            Export Baseline ({Object.keys(baselineMap).length})
          </button>
        </div>
      </header>

      <div className="notice-bar">{loadNotice}</div>

      <section className="kpi-grid">
        <div className="kpi-card">
          <span className="kpi-label">Total Findings</span>
          <strong className="kpi-value">{effectiveFindings.length}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Open Findings</span>
          <strong className="kpi-value text-warn">{openCount}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Baselined / Suppressed</span>
          <strong className="kpi-value text-muted">{baselinedCount}</strong>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Safe Verification Candidates</span>
          <strong className="kpi-value text-info">{report.summary.verification_candidates_count}</strong>
        </div>
      </section>

      <section className="filter-bar">
        <input
          type="search"
          className="search-input"
          placeholder="Search rule ID, title, file, endpoint, CWE, or tag..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value === 'ALL' ? 'ALL' : Number(e.target.value))}
        >
          <option value="ALL">All Categories (1–10)</option>
          {Object.entries(CATEGORY_CATALOG).map(([rank, name]) => (
            <option key={rank} value={rank}>
              #{rank} {name}
            </option>
          ))}
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
        >
          <option value="ALL">All Severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          value={reachabilityFilter}
          onChange={(e) => setReachabilityFilter(e.target.value as ReachabilityState | 'ALL')}
        >
          <option value="ALL">All Reachability</option>
          {REACHABILITY_STATES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as FindingStatus | 'ALL')}
        >
          <option value="ALL">All Statuses</option>
          <option value="open">open</option>
          <option value="baselined">baselined</option>
          <option value="suppressed">suppressed</option>
          <option value="needs_verification">needs_verification</option>
          <option value="resolved">resolved</option>
        </select>
      </section>

      <main className="workspace-grid">
        <aside className="findings-list-pane">
          <div className="pane-header">
            <span>Findings ({filteredFindings.length})</span>
            <span className="muted-sm">Sorted by Severity &amp; Category Rank</span>
          </div>
          {filteredFindings.length === 0 ? (
            <div className="empty-state">No findings match the current filters.</div>
          ) : (
            <ul className="finding-list">
              {filteredFindings.map((f) => (
                <li
                  key={f.id}
                  className={`finding-item ${selectedFinding?.id === f.id ? 'is-selected' : ''}`}
                  onClick={() => setSelectedId(f.id)}
                >
                  <div className="finding-item-top">
                    <span className={`sev-badge sev-${f.severity.toLowerCase()}`}>{f.severity}</span>
                    <span className="rank-chip">Cat #{f.category_rank}</span>
                    <span className={`status-chip status-${f.status}`}>{f.status}</span>
                  </div>
                  <div className="finding-item-title">{f.title}</div>
                  <div className="finding-item-meta">
                    <code>{f.location.file ?? f.location.endpoint ?? f.rule_id}</code>
                    {f.location.start_line ? `:${f.location.start_line}` : ''}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </aside>

        <section className="inspector-pane">
          {!selectedFinding ? (
            <div className="empty-state">Select a finding to inspect evidence, remediation, and safe verification steps.</div>
          ) : (
            <div className="inspector-content">
              <div className="inspector-header">
                <div>
                  <div className="inspector-badges">
                    <span className={`sev-badge sev-${selectedFinding.severity.toLowerCase()}`}>
                      {selectedFinding.severity}
                    </span>
                    <span className="rank-chip">
                      #{selectedFinding.category_rank} {selectedFinding.category_name}
                    </span>
                    <span className="meta-chip">{selectedFinding.rule_id}</span>
                  </div>
                  <h2>{selectedFinding.title}</h2>
                </div>
                <button
                  className="btn btn-secondary"
                  onClick={() => toggleBaseline(selectedFinding)}
                >
                  {baselineMap[selectedFinding.fingerprint] ? 'Remove from Baseline' : 'Add to Baseline'}
                </button>
              </div>

              <p className="description">{selectedFinding.description}</p>

              <div className="meta-grid">
                <div>
                  <span className="meta-label">Location</span>
                  <code>
                    {selectedFinding.location.file ?? 'N/A'}
                    {selectedFinding.location.start_line ? `:${selectedFinding.location.start_line}` : ''}
                  </code>
                </div>
                <div>
                  <span className="meta-label">Endpoint / Package</span>
                  <code>
                    {selectedFinding.location.endpoint
                      ? `${selectedFinding.location.method ?? 'ANY'} ${selectedFinding.location.endpoint}`
                      : selectedFinding.location.package
                        ? `${selectedFinding.location.package}@${selectedFinding.location.version ?? '*'}`
                        : 'Static / Internal'}
                  </code>
                </div>
                <div>
                  <span className="meta-label">Reachability &amp; Auth Guard</span>
                  <span>
                    <strong>{selectedFinding.reachability.state}</strong> &middot; Auth Guard:{' '}
                    {selectedFinding.reachability.auth_guard_detected ? 'Detected' : 'Not detected'}
                  </span>
                </div>
                <div>
                  <span className="meta-label">Deterministic Fingerprint</span>
                  <code>{selectedFinding.fingerprint}</code>
                </div>
              </div>

              <div className="detail-block">
                <h3>
                  Evidence {selectedFinding.evidence.redacted && <span className="redacted-tag">Redacted</span>}
                </h3>
                <pre className="code-box">{selectedFinding.evidence.snippet}</pre>
              </div>

              <div className="detail-block">
                <h3>Remediation Guidance</h3>
                <p>{selectedFinding.remediation.summary}</p>
                <ol>
                  {selectedFinding.remediation.steps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
                {(selectedFinding.remediation.cwe?.length || selectedFinding.remediation.owasp?.length) && (
                  <div className="tag-row">
                    {selectedFinding.remediation.cwe?.map((c) => (
                      <span key={c} className="meta-chip">
                        {c}
                      </span>
                    ))}
                    {selectedFinding.remediation.owasp?.map((o) => (
                      <span key={o} className="meta-chip">
                        {o}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="detail-block">
                <h3>
                  Safe Non-Destructive Verification ({selectedFinding.verification.safe_check_type})
                </h3>
                <ul>
                  {selectedFinding.verification.steps.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
export default App;
