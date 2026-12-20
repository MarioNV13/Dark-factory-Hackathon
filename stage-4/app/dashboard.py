"""The operations dashboard served at `GET /dashboard` (stage 2, Dashboard).

One self-contained page: inline CSS and JavaScript, nothing loaded from any other host. It
reads `GET /summary` and `GET /exposures` with the token typed into it, and shows the fleet
only when the token is the ops token.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure &middot; Operations</title>
<style>
  :root {
    --bg: #f5f6f8; --panel: #ffffff; --ink: #1d2330; --muted: #5d6676; --line: #dde1e8;
    --accent: #2f5fd0; --accent-ink: #ffffff; --danger: #b3261e; --danger-bg: #fdecea;
    --warn: #8a5300; --warn-bg: #fff3dc; --ok: #1f6f43; --ok-bg: #e6f4ec;
    --radius: 10px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #12151b; --panel: #1b2029; --ink: #e8ebf1; --muted: #a2abba; --line: #2c3340;
      --accent: #7aa2ff; --accent-ink: #0b1020; --danger: #ffb4ab; --danger-bg: #3b1714;
      --warn: #ffcf86; --warn-bg: #3a2a0d; --ok: #8fd6ad; --ok-bg: #12301f;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  header { background: var(--panel); border-bottom: 1px solid var(--line); }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 16px 20px; }
  h1 { font-size: 1.35rem; margin: 0; letter-spacing: .01em; }
  h1 small { color: var(--muted); font-weight: 500; font-size: .95rem; margin-left: .4rem; }
  h2 { font-size: 1.05rem; margin: 0 0 12px; }
  .panel {
    background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius);
    padding: 16px 18px; margin: 16px 0;
  }
  form { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; }
  label { display: block; font-size: .85rem; color: var(--muted); margin-bottom: 4px; }
  .grow { flex: 1 1 260px; }
  input, select, button { font: inherit; border-radius: 8px; }
  input, select {
    width: 100%; padding: 9px 11px; border: 1px solid var(--line); background: var(--bg);
    color: var(--ink);
  }
  button {
    padding: 9px 16px; border: 1px solid var(--accent); background: var(--accent);
    color: var(--accent-ink); cursor: pointer; font-weight: 600;
  }
  button.secondary { background: transparent; color: var(--accent); }
  button:disabled { opacity: .55; cursor: progress; }
  :focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
  .error {
    background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger);
    border-radius: 8px; padding: 10px 12px; margin-top: 12px;
  }
  .status { color: var(--muted); font-size: .9rem; min-height: 1.4em; margin-top: 8px; }
  .cards { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; }
  .card { border: 1px solid var(--line); border-radius: 8px; padding: 12px; background: var(--bg); }
  .card .name { font-size: .8rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .card .value { font-size: 1.6rem; font-weight: 700; font-variant-numeric: tabular-nums; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end;
             justify-content: space-between; margin-bottom: 12px; }
  .toolbar .filter { min-width: 200px; }
  table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); }
  th { font-size: .8rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .92rem; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: .8rem; font-weight: 600; }
  .badge.exploited { background: var(--danger-bg); color: var(--danger); }
  .badge.overdue { background: var(--warn-bg); color: var(--warn); }
  .badge.open { background: var(--ok-bg); color: var(--ok); }
  .note { color: var(--muted); font-size: .9rem; margin: 10px 0 0; }
  .visually-hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
  [hidden] { display: none !important; }
  @media (max-width: 860px) { .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 640px) {
    .wrap { padding: 12px; }
    .cards { grid-template-columns: 1fr 1fr; }
    thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
    table, tbody, tr, td { display: block; width: 100%; }
    tr { border: 1px solid var(--line); border-radius: 8px; margin-bottom: 10px; padding: 6px 4px; }
    td { border: 0; padding: 4px 8px; display: flex; justify-content: space-between; gap: 12px; }
    td::before { content: attr(data-label); color: var(--muted); font-size: .8rem; }
  }
</style>
</head>
<body>
<header><div class="wrap"><h1>Exposure <small>Operations dashboard</small></h1></div></header>
<main class="wrap">
  <section class="panel" aria-labelledby="signin">
    <h2 id="signin">Open the fleet</h2>
    <form id="open-form" autocomplete="off">
      <div class="grow">
        <label for="token">Operations token</label>
        <input id="token" data-testid="dashboard-token" type="text" spellcheck="false"
               placeholder="Paste the ops token" autocomplete="off">
      </div>
      <button id="open" type="submit" data-testid="dashboard-open">Open</button>
      <button id="refresh" type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </form>
    <div id="error" class="error" role="alert" data-testid="dashboard-error" hidden></div>
    <div id="status" class="status" aria-live="polite"></div>
  </section>

  <div id="fleet" hidden>
    <section class="panel" aria-labelledby="summary-title">
      <h2 id="summary-title">Summary</h2>
      <div class="cards">
        <div class="card"><div class="name">Day</div><div class="value" data-testid="summary-day"></div></div>
        <div class="card"><div class="name">Open exposures</div><div class="value" data-testid="summary-open-exposures"></div></div>
        <div class="card"><div class="name">Overdue</div><div class="value" data-testid="summary-overdue"></div></div>
        <div class="card"><div class="name">Exploited, open</div><div class="value" data-testid="summary-exploited-open"></div></div>
        <div class="card"><div class="name">Risk</div><div class="value" data-testid="summary-risk"></div></div>
      </div>
    </section>

    <section class="panel" aria-labelledby="exposures-title">
      <div class="toolbar">
        <h2 id="exposures-title">Open exposures</h2>
        <div class="filter">
          <label for="ecosystem">Ecosystem</label>
          <select id="ecosystem" data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </div>
      </div>
      <table>
        <caption class="visually-hidden">The first 50 open exposures, by deployment then advisory</caption>
        <thead><tr><th scope="col">Deployment</th><th scope="col">Advisory</th><th scope="col">Package</th>
          <th scope="col">Version</th><th scope="col">Fix by</th><th scope="col">State</th></tr></thead>
        <tbody id="rows" data-testid="exposures"></tbody>
      </table>
      <p id="empty" class="note" hidden>No open exposures here.</p>
      <p id="more" class="note" hidden>Showing the first 50 exposures.</p>
    </section>
  </div>
</main>
<script>
(function () {
  "use strict";
  var token = document.getElementById("token");
  var openButton = document.getElementById("open");
  var refreshButton = document.getElementById("refresh");
  var errorBox = document.getElementById("error");
  var statusBox = document.getElementById("status");
  var fleet = document.getElementById("fleet");
  var select = document.getElementById("ecosystem");
  var rows = document.getElementById("rows");
  var empty = document.getElementById("empty");
  var more = document.getElementById("more");
  var latest = 0;

  function busy(on) {
    openButton.disabled = on;
    refreshButton.disabled = on;
    statusBox.textContent = on ? "Loading\\u2026" : "";
  }

  function hideFleet() {
    fleet.hidden = true;
    while (rows.firstChild) { rows.removeChild(rows.firstChild); }
  }

  function fail(message) {
    hideFleet();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function refusal(status) {
    if (status === 401) { return "That token is not recognised. Enter the operations token."; }
    if (status === 403) { return "That token is not the operations token."; }
    return "The service answered with status " + status + ". Try again.";
  }

  function cell(text, label, testid, className) {
    var td = document.createElement("td");
    td.setAttribute("data-label", label);
    if (testid) { td.setAttribute("data-testid", testid); }
    if (className) { td.className = className; }
    td.textContent = text;
    return td;
  }

  function show(summary, page) {
    document.querySelector('[data-testid="summary-day"]').textContent = String(summary.day);
    document.querySelector('[data-testid="summary-open-exposures"]').textContent = String(summary.open_exposures);
    document.querySelector('[data-testid="summary-overdue"]').textContent = String(summary.overdue);
    document.querySelector('[data-testid="summary-exploited-open"]').textContent = String(summary.exploited_open);
    document.querySelector('[data-testid="summary-risk"]').textContent = String(summary.risk);
    while (rows.firstChild) { rows.removeChild(rows.firstChild); }
    var list = page.exposures.slice(0, 50);
    list.forEach(function (e) {
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      tr.appendChild(cell(e.deployment_id, "Deployment"));
      tr.appendChild(cell(e.advisory_id, "Advisory"));
      tr.appendChild(cell(e.ecosystem + " " + e.package, "Package", id + "-package"));
      tr.appendChild(cell(e.version, "Version", id + "-version", "mono"));
      tr.appendChild(cell(String(e.fix_by), "Fix by", id + "-due"));
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      var td = cell("", "State");
      var badge = document.createElement("span");
      badge.className = "badge " + state;
      badge.setAttribute("data-testid", id + "-state");
      badge.textContent = state;
      td.appendChild(badge);
      tr.appendChild(td);
      rows.appendChild(tr);
    });
    empty.hidden = list.length !== 0;
    more.hidden = !(page.has_more || page.exposures.length > 50);
    errorBox.hidden = true;
    errorBox.textContent = "";
    fleet.hidden = false;
  }

  function load() {
    var mine = ++latest;
    var value = token.value;
    if (!value) { fail("Enter the operations token."); return; }
    var headers;
    try {
      headers = new Headers({ "Authorization": "Bearer " + value });
    } catch (e) {
      fail("That token is not recognised. Enter the operations token.");
      return;
    }
    busy(true);
    var query = "limit=50";
    if (select.value) { query += "&ecosystem=" + encodeURIComponent(select.value); }
    var summary;
    fetch("/summary", { headers: headers, cache: "no-store" }).then(function (response) {
      if (mine !== latest) { return null; }
      if (response.status !== 200) { throw new Error(refusal(response.status)); }
      return response.json().then(function (body) {
        summary = body;
        return fetch("/exposures?" + query, { headers: headers, cache: "no-store" });
      });
    }).then(function (response) {
      if (!response || mine !== latest) { return null; }
      if (response.status !== 200) { throw new Error(refusal(response.status)); }
      return response.json();
    }).then(function (page) {
      if (!page || mine !== latest) { return; }
      show(summary, page);
    }).catch(function (error) {
      if (mine !== latest) { return; }
      fail(error instanceof TypeError || !error || !error.message
        ? "The service could not be reached. Try again." : error.message);
    }).then(function () {
      if (mine === latest) { busy(false); }
    });
  }

  document.getElementById("open-form").addEventListener("submit", function (event) {
    event.preventDefault();
    load();
  });
  refreshButton.addEventListener("click", load);
  select.addEventListener("change", function () { if (!fleet.hidden) { load(); } });
})();
</script>
</body>
</html>
"""
