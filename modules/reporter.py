# =============================================================================
#  PhantomScan — HTML Report Generator
# =============================================================================

import os
import datetime
from jinja2 import Template

REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>PhantomScan — VAPT Report: {{ target }}</title>
  <style>
    /* ── Reset & Base ────────────────────────────────────────────────────── */
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg:       #0d0f14;
      --surface:  #161921;
      --border:   #252a35;
      --accent:   #7c3aed;
      --accent2:  #06b6d4;
      --text:     #e2e8f0;
      --muted:    #64748b;
      --crit:     #ef4444;
      --high:     #f97316;
      --med:      #eab308;
      --low:      #22d3ee;
      --info:     #94a3b8;
      --ok:       #22c55e;
      --radius:   10px;
      --shadow:   0 4px 24px rgba(0,0,0,.4);
    }
    body {
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      min-height: 100vh;
    }
    a { color: var(--accent2); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code {
      font-family: 'Consolas', 'Fira Code', monospace;
      font-size: .85em;
      background: #1e2433;
      padding: 1px 5px;
      border-radius: 4px;
      color: var(--accent2);
    }

    /* ── Header ─────────────────────────────────────────────────────────── */
    .header {
      background: linear-gradient(135deg, #1a0844 0%, #0c1a3a 50%, #0d1f2d 100%);
      border-bottom: 2px solid var(--accent);
      padding: 40px 48px 32px;
      position: relative;
      overflow: hidden;
    }
    .header::after {
      content: '';
      position: absolute;
      inset: 0;
      background: radial-gradient(ellipse at 80% 0%, rgba(124,58,237,.15) 0%, transparent 60%);
    }
    .header-inner { position: relative; z-index: 1; }
    .logo {
      font-size: 2rem;
      font-weight: 800;
      letter-spacing: -0.5px;
      background: linear-gradient(90deg, #a78bfa, #38bdf8);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }
    .logo span { color: #f97316; -webkit-text-fill-color: #f97316; }
    .tagline { color: var(--muted); font-size: .9rem; margin-top: 2px; }
    .header-meta {
      display: flex;
      gap: 32px;
      margin-top: 24px;
      flex-wrap: wrap;
    }
    .header-meta-item { display: flex; flex-direction: column; gap: 2px; }
    .header-meta-label { font-size: .7rem; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); }
    .header-meta-value { font-size: .95rem; font-weight: 600; color: var(--text); }

    /* ── Navigation Tabs ─────────────────────────────────────────────────── */
    .nav {
      display: flex;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 0 48px;
      gap: 4px;
      overflow-x: auto;
    }
    .nav a {
      display: block;
      padding: 14px 20px;
      font-size: .875rem;
      font-weight: 500;
      color: var(--muted);
      border-bottom: 2px solid transparent;
      white-space: nowrap;
      transition: color .2s, border-color .2s;
    }
    .nav a:hover,
    .nav a.active {
      color: var(--text);
      border-bottom-color: var(--accent);
      text-decoration: none;
    }

    /* ── Layout ──────────────────────────────────────────────────────────── */
    .container { max-width: 1300px; margin: 0 auto; padding: 40px 48px; }

    /* ── Cards ───────────────────────────────────────────────────────────── */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 28px;
      box-shadow: var(--shadow);
      margin-bottom: 24px;
    }
    .card-title {
      font-size: 1rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .8px;
      color: var(--muted);
      margin-bottom: 20px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .card-title .icon { font-size: 1.1rem; }

    /* ── Risk Score ──────────────────────────────────────────────────────── */
    .risk-grid {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 32px;
      align-items: center;
    }
    .risk-circle {
      width: 140px;
      height: 140px;
      border-radius: 50%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      border: 6px solid var(--risk-color, var(--accent));
      box-shadow: 0 0 30px rgba(var(--risk-glow, 124,58,237), .35);
    }
    .risk-score-num {
      font-size: 2.6rem;
      font-weight: 800;
      line-height: 1;
      color: var(--risk-color, var(--accent));
    }
    .risk-score-label {
      font-size: .7rem;
      text-transform: uppercase;
      letter-spacing: 1px;
      color: var(--muted);
    }
    .risk-level-badge {
      display: inline-block;
      padding: 6px 18px;
      border-radius: 999px;
      font-size: 1.1rem;
      font-weight: 700;
      margin-bottom: 12px;
    }
    .sev-bars { display: flex; flex-direction: column; gap: 10px; }
    .sev-bar-row { display: flex; align-items: center; gap: 12px; font-size: .875rem; }
    .sev-bar-label { width: 70px; color: var(--muted); }
    .sev-bar-track { flex: 1; height: 8px; background: var(--border); border-radius: 99px; overflow: hidden; }
    .sev-bar-fill  { height: 100%; border-radius: 99px; }
    .sev-bar-count { width: 30px; text-align: right; font-weight: 600; }

    /* ── Info Grid ───────────────────────────────────────────────────────── */
    .info-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
      gap: 16px;
    }
    .info-item { display: flex; flex-direction: column; gap: 3px; }
    .info-label { font-size: .7rem; text-transform: uppercase; letter-spacing: .8px; color: var(--muted); }
    .info-value { font-size: .9rem; color: var(--text); word-break: break-all; }

    /* ── Section Titles ──────────────────────────────────────────────────── */
    .section-title {
      font-size: 1.4rem;
      font-weight: 700;
      color: var(--text);
      margin: 40px 0 20px;
      padding-left: 14px;
      border-left: 3px solid var(--accent);
    }

    /* ── Severity Badges ─────────────────────────────────────────────────── */
    .badge {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: .73rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .5px;
    }
    .badge-Critical { background: rgba(239,68,68,.2);  color: var(--crit); border: 1px solid rgba(239,68,68,.4); }
    .badge-High     { background: rgba(249,115,22,.2); color: var(--high); border: 1px solid rgba(249,115,22,.4); }
    .badge-Medium   { background: rgba(234,179,8,.2);  color: var(--med);  border: 1px solid rgba(234,179,8,.4); }
    .badge-Low      { background: rgba(34,211,238,.15);color: var(--low);  border: 1px solid rgba(34,211,238,.3); }
    .badge-Info     { background: rgba(148,163,184,.1);color: var(--info); border: 1px solid rgba(148,163,184,.2); }

    /* ── Vulnerability Cards ─────────────────────────────────────────────── */
    .vuln-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      margin-bottom: 16px;
      overflow: hidden;
      transition: box-shadow .2s;
    }
    .vuln-card:hover { box-shadow: 0 0 0 1px var(--accent), var(--shadow); }
    .vuln-header {
      display: flex;
      align-items: center;
      gap: 14px;
      padding: 16px 20px;
      cursor: pointer;
      user-select: none;
    }
    .vuln-num {
      width: 30px;
      height: 30px;
      border-radius: 50%;
      background: var(--border);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: .78rem;
      font-weight: 700;
      color: var(--muted);
      flex-shrink: 0;
    }
    .vuln-title { flex: 1; font-weight: 600; font-size: .95rem; }
    .vuln-category { font-size: .8rem; color: var(--muted); }
    .vuln-toggle { color: var(--muted); font-size: .8rem; }
    .vuln-body { display: none; padding: 0 20px 20px; }
    .vuln-body.open { display: block; }
    .vuln-detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
    .vuln-detail { display: flex; flex-direction: column; gap: 4px; }
    .vuln-detail-label { font-size: .68rem; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
    .vuln-detail-value {
      font-size: .875rem;
      background: #1e2433;
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      word-break: break-all;
    }
    .remediation-box {
      background: rgba(6,182,212,.05);
      border: 1px solid rgba(6,182,212,.2);
      border-radius: 6px;
      padding: 12px 16px;
      font-size: .875rem;
      color: var(--accent2);
      margin-top: 12px;
    }
    .remediation-box strong { display: block; margin-bottom: 4px; color: var(--accent2); }

    /* ── Tables ──────────────────────────────────────────────────────────── */
    table { width: 100%; border-collapse: collapse; font-size: .875rem; }
    th {
      text-align: left;
      padding: 10px 14px;
      color: var(--muted);
      font-size: .72rem;
      text-transform: uppercase;
      letter-spacing: .6px;
      border-bottom: 1px solid var(--border);
      background: rgba(255,255,255,.02);
    }
    td {
      padding: 11px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      color: var(--text);
    }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255,255,255,.02); }

    /* ── Tags ────────────────────────────────────────────────────────────── */
    .tag {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: .75rem;
      background: rgba(124,58,237,.15);
      color: #a78bfa;
      border: 1px solid rgba(124,58,237,.25);
      margin: 2px;
    }

    /* ── DNS Records ─────────────────────────────────────────────────────── */
    .dns-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 16px; }
    .dns-card { background: #1a1f2e; border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
    .dns-type { font-size: .72rem; text-transform: uppercase; letter-spacing: 1px; color: var(--accent2); font-weight: 700; margin-bottom: 8px; }
    .dns-record { font-size: .82rem; color: var(--muted); margin: 3px 0; font-family: monospace; }

    /* ── Port scan status ────────────────────────────────────────────────── */
    .port-open   { color: var(--ok); font-weight: 600; }
    .port-closed { color: var(--muted); }

    /* ── Exec Summary ────────────────────────────────────────────────────── */
    .exec-para { color: #94a3b8; line-height: 1.8; margin-bottom: 12px; }

    /* ── Footer ──────────────────────────────────────────────────────────── */
    .footer {
      text-align: center;
      padding: 32px;
      color: var(--muted);
      font-size: .8rem;
      border-top: 1px solid var(--border);
      margin-top: 60px;
    }
    .footer strong { color: var(--accent); }

    /* ── Responsive ──────────────────────────────────────────────────────── */
    @media (max-width: 768px) {
      .container { padding: 24px 20px; }
      .header { padding: 28px 20px; }
      .nav { padding: 0 20px; }
      .risk-grid { grid-template-columns: 1fr; }
      .vuln-detail-grid { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>

<!-- ── Header ─────────────────────────────────────────────────────────────── -->
<div class="header">
  <div class="header-inner">
    <div class="logo">Phantom<span>Scan</span></div>
    <div class="tagline">Professional Web Application VAPT Report</div>
    <div class="header-meta">
      <div class="header-meta-item">
        <span class="header-meta-label">Target</span>
        <span class="header-meta-value">{{ target }}</span>
      </div>
      <div class="header-meta-item">
        <span class="header-meta-label">Domain</span>
        <span class="header-meta-value">{{ domain }}</span>
      </div>
      <div class="header-meta-item">
        <span class="header-meta-label">Scan Date</span>
        <span class="header-meta-value">{{ scan_date }}</span>
      </div>
      <div class="header-meta-item">
        <span class="header-meta-label">Duration</span>
        <span class="header-meta-value">{{ duration }}</span>
      </div>
      <div class="header-meta-item">
        <span class="header-meta-label">Total Findings</span>
        <span class="header-meta-value">{{ findings|length }}</span>
      </div>
    </div>
  </div>
</div>

<!-- ── Navigation ─────────────────────────────────────────────────────────── -->
<nav class="nav">
  <a href="#executive-summary" class="active">Executive Summary</a>
  <a href="#risk-score">Risk Score</a>
  <a href="#vulnerabilities">Vulnerabilities</a>
  <a href="#recon">Reconnaissance</a>
  <a href="#enumeration">Enumeration</a>
  <a href="#remediation">Remediation</a>
</nav>

<div class="container">

  <!-- ── Executive Summary ────────────────────────────────────────────────── -->
  <div id="executive-summary"></div>
  <h2 class="section-title">Executive Summary</h2>
  <div class="card">
    <p class="exec-para">
      This report presents the findings of an automated Vulnerability Assessment &amp; Penetration Test (VAPT)
      performed against <strong>{{ target }}</strong> using PhantomScan v1.0.0 on <strong>{{ scan_date }}</strong>.
      The assessment covered three phases: Reconnaissance, Enumeration, and Vulnerability Analysis.
    </p>
    <p class="exec-para">
      A total of <strong>{{ findings|length }} findings</strong> were identified,
      with <strong style="color:var(--crit)">{{ risk.counts.Critical }} Critical</strong>,
      <strong style="color:var(--high)">{{ risk.counts.High }} High</strong>,
      <strong style="color:var(--med)">{{ risk.counts.Medium }} Medium</strong>,
      <strong style="color:var(--low)">{{ risk.counts.Low }} Low</strong>, and
      <strong style="color:var(--info)">{{ risk.counts.Info }} Informational</strong> severity issues.
      The overall risk rating is <strong>{{ risk.level }}</strong> with a score of {{ risk.score }}/100.
    </p>
    <p class="exec-para">
      <strong>⚠ Legal Notice:</strong> This report was generated for authorized security testing only.
      Unauthorized use of this tool against systems you do not own or have explicit permission to test is illegal.
    </p>
  </div>

  <!-- ── Risk Score ────────────────────────────────────────────────────────── -->
  <div id="risk-score"></div>
  <h2 class="section-title">Risk Score</h2>
  <div class="card">
    {% set risk_color = {
      'Critical': '#ef4444',
      'High':     '#f97316',
      'Medium':   '#eab308',
      'Low':      '#22d3ee'
    } %}
    {% set rcolor = risk_color.get(risk.level, '#7c3aed') %}
    <div class="risk-grid">
      <div class="risk-circle" style="--risk-color: {{ rcolor }}; border-color: {{ rcolor }}; box-shadow: 0 0 30px {{ rcolor }}44;">
        <div class="risk-score-num" style="color:{{ rcolor }}">{{ risk.score }}</div>
        <div class="risk-score-label">/ 100</div>
      </div>
      <div>
        <span class="risk-level-badge badge badge-{{ risk.level }}">{{ risk.level }} Risk</span>
        <div class="sev-bars">
          {% set totalf = findings|length if findings|length > 0 else 1 %}
          {% for sev, color in [('Critical','#ef4444'),('High','#f97316'),('Medium','#eab308'),('Low','#22d3ee'),('Info','#64748b')] %}
          {% set cnt = risk.counts[sev] %}
          <div class="sev-bar-row">
            <span class="sev-bar-label">{{ sev }}</span>
            <div class="sev-bar-track">
              {% set barw = (cnt / totalf * 100)|int %}{% if barw < 2 %}{% set barw = 2 %}{% endif %}
              <div class="sev-bar-fill" style="width: {{ barw }}%; background: {{ color }};"></div>
            </div>
            <span class="sev-bar-count" style="color:{{ color }}">{{ cnt }}</span>
          </div>
          {% endfor %}
        </div>
      </div>
    </div>
  </div>

  <!-- ── Vulnerabilities ───────────────────────────────────────────────────── -->
  <div id="vulnerabilities"></div>
  <h2 class="section-title">Vulnerability Findings ({{ findings|length }})</h2>

  {% if findings %}
    {% for f in findings %}
    <div class="vuln-card">
      <div class="vuln-header" onclick="toggleVuln({{ loop.index }})">
        <div class="vuln-num">{{ loop.index }}</div>
        <div>
          <div class="vuln-title">{{ f.title }}</div>
          <div class="vuln-category">{{ f.category }}</div>
        </div>
        <span class="badge badge-{{ f.severity }}" style="margin-left:auto; margin-right:12px;">{{ f.severity }}</span>
        <span class="vuln-toggle" id="toggle-{{ loop.index }}">▼</span>
      </div>
      <div class="vuln-body" id="vuln-body-{{ loop.index }}">
        <div class="vuln-detail-grid">
          <div class="vuln-detail">
            <span class="vuln-detail-label">Affected URL</span>
            <div class="vuln-detail-value"><a href="{{ f.url }}" target="_blank">{{ f.url }}</a></div>
          </div>
          <div class="vuln-detail">
            <span class="vuln-detail-label">Category</span>
            <div class="vuln-detail-value">{{ f.category }}</div>
          </div>
          {% if f.parameter %}
          <div class="vuln-detail">
            <span class="vuln-detail-label">Parameter</span>
            <div class="vuln-detail-value"><code>{{ f.parameter }}</code></div>
          </div>
          {% endif %}
          {% if f.payload %}
          <div class="vuln-detail">
            <span class="vuln-detail-label">Test Payload</span>
            <div class="vuln-detail-value"><code>{{ f.payload }}</code></div>
          </div>
          {% endif %}
          <div class="vuln-detail" style="grid-column: 1/-1;">
            <span class="vuln-detail-label">Evidence</span>
            <div class="vuln-detail-value"><code>{{ f.evidence }}</code></div>
          </div>
        </div>
        <div class="remediation-box">
          <strong>🔧 Remediation</strong>
          {{ f.remediation }}
        </div>
      </div>
    </div>
    {% endfor %}
  {% else %}
    <div class="card"><p style="color:var(--ok);">✔ No vulnerabilities detected during this scan.</p></div>
  {% endif %}

  <!-- ── Reconnaissance ────────────────────────────────────────────────────── -->
  <div id="recon"></div>
  <h2 class="section-title">Phase 1 — Reconnaissance</h2>

  <!-- WHOIS -->
  <div class="card">
    <div class="card-title"><span class="icon">🔍</span> WHOIS Information</div>
    <div class="info-grid">
      {% for k, v in recon.whois.items() %}
      {% if v %}
      <div class="info-item">
        <span class="info-label">{{ k.replace('_', ' ').title() }}</span>
        <span class="info-value">{% if v is iterable and v is not string %}{{ v|join(', ') }}{% else %}{{ v }}{% endif %}</span>
      </div>
      {% endif %}
      {% endfor %}
      {% if not recon.whois %}
      <p style="color:var(--muted)">WHOIS data not available</p>
      {% endif %}
    </div>
  </div>

  <!-- DNS -->
  <div class="card">
    <div class="card-title"><span class="icon">🌐</span> DNS Records</div>
    <div class="dns-grid">
      {% for rtype, records in recon.dns.items() %}
      {% if records %}
      <div class="dns-card">
        <div class="dns-type">{{ rtype }}</div>
        {% for r in records %}<div class="dns-record">{{ r }}</div>{% endfor %}
      </div>
      {% endif %}
      {% endfor %}
    </div>
  </div>

  <!-- Subdomains -->
  <div class="card">
    <div class="card-title"><span class="icon">📡</span> Subdomains Discovered ({{ recon.subdomains|length }})</div>
    {% if recon.subdomains %}
    <table>
      <tr><th>Subdomain</th><th>HTTP Status</th></tr>
      {% for s in recon.subdomains %}
      <tr><td><code>{{ s.subdomain }}</code></td><td>{{ s.status }}</td></tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color:var(--muted)">No subdomains discovered</p>
    {% endif %}
  </div>

  <!-- Technologies -->
  <div class="card">
    <div class="card-title"><span class="icon">⚙</span> Detected Technologies</div>
    {% if recon.technologies %}
      {% for t in recon.technologies %}<span class="tag">{{ t }}</span>{% endfor %}
    {% else %}
    <p style="color:var(--muted)">No technologies fingerprinted</p>
    {% endif %}
  </div>

  <!-- SSL -->
  {% if recon.ssl_info %}
  <div class="card">
    <div class="card-title"><span class="icon">🔒</span> SSL/TLS Certificate</div>
    <div class="info-grid">
      {% if recon.ssl_info.issuer %}<div class="info-item"><span class="info-label">Issuer</span><span class="info-value">{{ recon.ssl_info.issuer.get('organizationName','N/A') }}</span></div>{% endif %}
      {% if recon.ssl_info.not_after %}<div class="info-item"><span class="info-label">Expires</span><span class="info-value">{{ recon.ssl_info.not_after }}</span></div>{% endif %}
      {% if recon.ssl_info.days_left is defined %}<div class="info-item"><span class="info-label">Days Left</span><span class="info-value" style="color:{{ 'var(--ok)' if recon.ssl_info.days_left > 30 else 'var(--crit)' }}">{{ recon.ssl_info.days_left }}</span></div>{% endif %}
      {% if recon.ssl_info.san %}<div class="info-item" style="grid-column:1/-1"><span class="info-label">Subject Alt Names</span><span class="info-value">{{ recon.ssl_info.san|join(', ') }}</span></div>{% endif %}
    </div>
  </div>
  {% endif %}

  <!-- HTTP Headers -->
  <div class="card">
    <div class="card-title"><span class="icon">📋</span> HTTP Response Headers</div>
    <table>
      <tr><th>Header</th><th>Value</th></tr>
      {% for k, v in recon.http_headers.items()|sort %}
      <tr><td><code>{{ k }}</code></td><td>{{ v[:120] }}</td></tr>
      {% endfor %}
    </table>
  </div>

  <!-- ── Enumeration ────────────────────────────────────────────────────────── -->
  <div id="enumeration"></div>
  <h2 class="section-title">Phase 2 — Enumeration</h2>

  <!-- Open Ports -->
  <div class="card">
    <div class="card-title"><span class="icon">🔌</span> Open Ports ({{ enum.open_ports|length }})</div>
    {% if enum.open_ports %}
    <table>
      <tr><th>Port</th><th>Service</th><th>State</th></tr>
      {% for p in enum.open_ports %}
      <tr>
        <td><code>{{ p.port }}/tcp</code></td>
        <td>{{ p.service }}</td>
        <td class="port-open">OPEN</td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color:var(--muted)">No open ports found in common range</p>
    {% endif %}
  </div>

  <!-- Directories -->
  <div class="card">
    <div class="card-title"><span class="icon">📂</span> Discovered Paths ({{ enum.found_dirs|length }})</div>
    {% if enum.found_dirs %}
    <table>
      <tr><th>URL</th><th>Status</th><th>Size</th></tr>
      {% for d in enum.found_dirs %}
      <tr>
        <td><a href="{{ d.url }}" target="_blank">{{ d.url }}</a></td>
        <td>
          <span class="badge {% if d.status == 200 %}badge-Low{% elif d.status in [401,403] %}badge-Medium{% else %}badge-Info{% endif %}">
            {{ d.status }}
          </span>
        </td>
        <td>{{ d.size }} B</td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color:var(--muted)">No directories found</p>
    {% endif %}
  </div>

  <!-- Crawled Pages -->
  <div class="card">
    <div class="card-title"><span class="icon">🕷</span> Crawled Pages ({{ enum.crawled_pages|length }})</div>
    {% if enum.crawled_pages %}
    <table>
      <tr><th>URL</th><th>Title</th><th>Status</th><th>Forms</th></tr>
      {% for p in enum.crawled_pages %}
      <tr>
        <td><a href="{{ p.url }}" target="_blank">{{ p.url[:60] }}</a></td>
        <td>{{ p.title[:40] }}</td>
        <td>{{ p.status }}</td>
        <td>{{ p.forms }}</td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p style="color:var(--muted)">No pages crawled</p>
    {% endif %}
  </div>

  <!-- Login Forms -->
  {% if enum.login_forms %}
  <div class="card">
    <div class="card-title"><span class="icon">🔐</span> Login Forms Detected ({{ enum.login_forms|length }})</div>
    <table>
      <tr><th>Page</th><th>Action</th><th>Method</th><th>Password Field</th></tr>
      {% for f in enum.login_forms %}
      <tr>
        <td><a href="{{ f.page }}" target="_blank">{{ f.page[:50] }}</a></td>
        <td>{{ f.action[:50] }}</td>
        <td>{{ f.method }}</td>
        <td>{{ '✔' if f.has_password_field else '✘' }}</td>
      </tr>
      {% endfor %}
    </table>
  </div>
  {% endif %}

  <!-- Parameters -->
  {% if enum.parameters %}
  <div class="card">
    <div class="card-title"><span class="icon">🔧</span> Discovered Parameters</div>
    {% for p in enum.parameters %}<span class="tag">{{ p }}</span>{% endfor %}
  </div>
  {% endif %}

  <!-- ── Remediation Summary ────────────────────────────────────────────────── -->
  <div id="remediation"></div>
  <h2 class="section-title">Remediation Summary</h2>
  {% if findings %}
  {% set cats = {} %}
  {% for f in findings %}
  <div class="card">
    <div class="card-title">
      <span class="badge badge-{{ f.severity }}">{{ f.severity }}</span>
      &nbsp; {{ f.title }}
    </div>
    <div class="remediation-box">
      <strong>🔧 Recommended Fix</strong>
      {{ f.remediation }}
    </div>
  </div>
  {% endfor %}
  {% else %}
  <div class="card"><p style="color:var(--ok)">✔ No remediation required</p></div>
  {% endif %}

</div><!-- /container -->

<!-- ── Footer ─────────────────────────────────────────────────────────────── -->
<div class="footer">
  Generated by <strong>PhantomScan v1.0.0</strong> &nbsp;|&nbsp;
  For authorized security testing only &nbsp;|&nbsp;
  {{ scan_date }}
</div>

<script>
  // Toggle vuln detail panels
  function toggleVuln(idx) {
    const body   = document.getElementById('vuln-body-' + idx);
    const toggle = document.getElementById('toggle-' + idx);
    if (body.classList.contains('open')) {
      body.classList.remove('open');
      toggle.textContent = '▼';
    } else {
      body.classList.add('open');
      toggle.textContent = '▲';
    }
  }
  // Smooth nav
  document.querySelectorAll('.nav a').forEach(link => {
    link.addEventListener('click', e => {
      document.querySelectorAll('.nav a').forEach(l => l.classList.remove('active'));
      link.classList.add('active');
    });
  });
  // Auto-open first vuln
  const first = document.getElementById('vuln-body-1');
  const ft    = document.getElementById('toggle-1');
  if (first) { first.classList.add('open'); if(ft) ft.textContent='▲'; }
</script>
</body>
</html>"""


def generate_report(
    target_url:  str,
    recon_data:  dict,
    enum_data:   dict,
    findings:    list,
    risk_score:  dict,
    output_path: str,
    scan_start:  datetime.datetime,
) -> str:
    """Render and write the HTML report. Returns the output path."""

    scan_end  = datetime.datetime.now()
    delta     = scan_end - scan_start
    mins, sec = divmod(int(delta.total_seconds()), 60)
    duration  = f"{mins}m {sec}s"

    template = Template(REPORT_TEMPLATE)
    html = template.render(
        target    = target_url,
        domain    = recon_data.get("domain", ""),
        scan_date = scan_start.strftime("%Y-%m-%d %H:%M:%S"),
        duration  = duration,
        recon     = _make_ns(recon_data),
        enum      = _make_ns(enum_data),
        findings  = _sorted_findings(findings),
        risk      = _make_ns(risk_score),
    )

    # Ensure output directory exists
    out_dir = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(out_dir, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    return output_path


def _sorted_findings(findings: list) -> list:
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    return sorted(findings, key=lambda f: order.get(f.get("severity", "Info"), 5))


class _make_ns:
    """Convert a dict to a namespace for Jinja2 attribute access.
    Non-dict values are set directly; dict values are recursed UNLESS the key
    is 'counts' (kept as plain dict so Jinja2 [] subscript access works).
    """
    def __init__(self, d: dict):
        for k, v in d.items():
            if isinstance(v, dict) and k != "counts":
                setattr(self, k, _make_ns(v))
            else:
                setattr(self, k, v)

    def __getattr__(self, name):
        # Return 0 so numeric operations in templates don't type-error
        return 0

    def items(self):
        return [(k, v) for k, v in self.__dict__.items()]

    def get(self, key, default=None):
        val = self.__dict__.get(key, default)
        return val

