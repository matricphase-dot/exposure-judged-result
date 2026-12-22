"""Self-contained zero-network HTML dashboard for Exposure Stage 4."""
from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Dashboard</title>
<style>
  :root {
    --bg: #0f1419;
    --panel: #161d26;
    --border: #2a3441;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --danger-bg: #3b1219;
    --danger-border: #7f1d1d;
    --danger-text: #fca5a5;
    --warn-bg: #3b2a0f;
    --warn-text: #fcd34d;
    --ok-bg: #122d20;
    --ok-text: #86efac;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }
  .container { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 20px;
  }
  h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }
  .subtitle { color: var(--muted); font-size: 13px; margin-top: 2px; }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    margin-bottom: 16px;
  }
  label { color: var(--muted); font-size: 13px; }
  input[type="text"], select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 7px 10px;
    font-size: 14px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  input[type="text"] { min-width: 260px; flex: 1; }
  button {
    background: var(--accent);
    color: #ffffff;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 7px 14px;
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary {
    background: var(--bg);
    color: var(--text);
    border-color: var(--border);
  }
  button.secondary:hover { background: #1e2733; }
  .error {
    background: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger-text);
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 16px;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }
  .card-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
  .card-value {
    margin-top: 4px;
    font-size: 24px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .panel-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }
  .panel-title { font-weight: 600; font-size: 15px; }
  .filter-bar { display: flex; align-items: center; gap: 8px; }
  table { width: 100%; border-collapse: collapse; }
  th, td {
    text-align: left;
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
  }
  th { color: var(--muted); font-weight: 500; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
  tbody tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }
  .badge-exploited { background: var(--danger-bg); color: var(--danger-text); }
  .badge-overdue { background: var(--warn-bg); color: var(--warn-text); }
  .badge-open { background: var(--ok-bg); color: var(--ok-text); }
  .badge-accepted {
    background: #1d2b3a;
    color: #93c5fd;
    margin-left: 6px;
    font-weight: 500;
  }
  .empty-note { padding: 20px 16px; color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Exposure Operations Dashboard</h1>
      <div class="subtitle">Fleet exposure summary and open advisories (first 50 rows)</div>
    </div>
  </header>

  <div class="controls">
    <label for="token-input">Ops token</label>
    <input id="token-input" data-testid="dashboard-token" type="text" autocomplete="off" spellcheck="false" placeholder="Enter ops bearer token">
    <button id="open-btn" data-testid="dashboard-open" type="button">Open</button>
    <button id="refresh-btn" data-testid="dashboard-refresh" class="secondary" type="button">Refresh</button>
  </div>

  <div id="error-box" data-testid="dashboard-error" class="error" role="alert" hidden></div>

  <section id="fleet" hidden>
    <div class="summary-grid">
      <div class="card">
        <div class="card-label">Day</div>
        <div class="card-value" data-testid="summary-day">0</div>
      </div>
      <div class="card">
        <div class="card-label">Open Exposures</div>
        <div class="card-value" data-testid="summary-open-exposures">0</div>
      </div>
      <div class="card">
        <div class="card-label">Overdue</div>
        <div class="card-value" data-testid="summary-overdue">0</div>
      </div>
      <div class="card">
        <div class="card-label">Exploited Open</div>
        <div class="card-value" data-testid="summary-exploited-open">0</div>
      </div>
      <div class="card">
        <div class="card-label">Risk</div>
        <div class="card-value" data-testid="summary-risk">0</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Open Exposures</div>
        <div class="filter-bar">
          <label for="eco-select">Ecosystem</label>
          <select id="eco-select" data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </div>
      </div>
      <table>
        <thead>
          <tr>
            <th>Deployment / Advisory</th>
            <th>Package</th>
            <th>Version</th>
            <th>Fix By</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody id="exposures-body" data-testid="exposures"></tbody>
      </table>
      <div id="empty-note" class="empty-note" hidden>No open exposures match the current filter.</div>
    </div>
  </section>
</div>

<script>
(function () {
  "use strict";

  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var errorBox = document.querySelector('[data-testid="dashboard-error"]');
  var fleetSection = document.getElementById("fleet");
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var exposuresBody = document.querySelector('[data-testid="exposures"]');
  var emptyNote = document.getElementById("empty-note");

  var summaryEls = {
    day: document.querySelector('[data-testid="summary-day"]'),
    open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
    overdue: document.querySelector('[data-testid="summary-overdue"]'),
    exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
    risk: document.querySelector('[data-testid="summary-risk"]')
  };

  var isOpen = false;
  var requestSeq = 0;

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(message) {
    isOpen = false;
    fleetSection.hidden = true;
    clearChildren(exposuresBody);
    emptyNote.hidden = true;
    summaryEls.day.textContent = "";
    summaryEls.open_exposures.textContent = "";
    summaryEls.overdue.textContent = "";
    summaryEls.exploited_open.textContent = "";
    summaryEls.risk.textContent = "";
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function exposureState(exp) {
    if (exp.exploited) {
      return "exploited";
    }
    if (exp.overdue) {
      return "overdue";
    }
    return "open";
  }

  function renderFleet(summary, exposures) {
    summaryEls.day.textContent = String(summary.day);
    summaryEls.open_exposures.textContent = String(summary.open_exposures);
    summaryEls.overdue.textContent = String(summary.overdue);
    summaryEls.exploited_open.textContent = String(summary.exploited_open);
    summaryEls.risk.textContent = String(summary.risk);

    clearChildren(exposuresBody);
    var rows = Array.isArray(exposures) ? exposures.slice(0, 50) : [];
    for (var i = 0; i < rows.length; i += 1) {
      var exp = rows[i];
      var key = exp.deployment_id + "/" + exp.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + key);

      var idTd = document.createElement("td");
      idTd.className = "mono";
      idTd.textContent = key;
      tr.appendChild(idTd);

      var pkgTd = document.createElement("td");
      pkgTd.className = "mono";
      pkgTd.setAttribute("data-testid", "exposure-" + key + "-package");
      pkgTd.textContent = exp.ecosystem + " " + exp.package;
      tr.appendChild(pkgTd);

      var verTd = document.createElement("td");
      verTd.className = "mono";
      verTd.setAttribute("data-testid", "exposure-" + key + "-version");
      verTd.textContent = exp.version;
      tr.appendChild(verTd);

      var dueTd = document.createElement("td");
      dueTd.className = "mono";
      dueTd.setAttribute("data-testid", "exposure-" + key + "-due");
      dueTd.textContent = String(exp.fix_by);
      tr.appendChild(dueTd);

      var state = exposureState(exp);
      var stateTd = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "badge badge-" + state;
      badge.setAttribute("data-testid", "exposure-" + key + "-state");
      badge.textContent = state;
      stateTd.appendChild(badge);
      if (exp.accepted_until !== null && exp.accepted_until !== undefined) {
        var accBadge = document.createElement("span");
        accBadge.className = "badge badge-accepted";
        accBadge.setAttribute("data-testid", "exposure-" + key + "-accepted");
        accBadge.textContent = "accepted until " + String(exp.accepted_until);
        stateTd.appendChild(accBadge);
      }
      tr.appendChild(stateTd);

      exposuresBody.appendChild(tr);
    }

    emptyNote.hidden = rows.length > 0;
    errorBox.hidden = true;
    errorBox.textContent = "";
    fleetSection.hidden = false;
    isOpen = true;
  }

  function loadFleet() {
    var seq = ++requestSeq;
    var token = tokenInput.value;
    if (!token || !token.trim()) {
      showError("Authentication required: enter a valid ops token.");
      return;
    }

    var headers = { Authorization: "Bearer " + token };
    var eco = ecoSelect.value;
    var expUrl = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");

    Promise.all([
      fetch("/summary", { headers: headers }),
      fetch(expUrl, { headers: headers })
    ]).then(function (responses) {
      if (seq !== requestSeq) {
        return null;
      }
      var sumResp = responses[0];
      var expResp = responses[1];
      if (!sumResp.ok || !expResp.ok) {
        var status = !sumResp.ok ? sumResp.status : expResp.status;
        if (status === 401) {
          showError("Unauthorized (401): invalid or unknown ops token.");
        } else if (status === 403) {
          showError("Forbidden (403): token does not have ops access.");
        } else {
          showError("Failed to load fleet data (HTTP " + status + ").");
        }
        return null;
      }
      return Promise.all([sumResp.json(), expResp.json()]);
    }).then(function (payloads) {
      if (!payloads || seq !== requestSeq) {
        return;
      }
      renderFleet(payloads[0], payloads[1].exposures);
    }).catch(function () {
      if (seq !== requestSeq) {
        return;
      }
      showError("Failed to reach the Exposure service.");
    });
  }

  openBtn.addEventListener("click", loadFleet);
  refreshBtn.addEventListener("click", loadFleet);
  ecoSelect.addEventListener("change", function () {
    if (isOpen) {
      loadFleet();
    }
  });
  tokenInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") {
      loadFleet();
    }
  });
})();
</script>
</body>
</html>
"""
