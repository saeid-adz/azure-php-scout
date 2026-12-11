'use strict';
const $ = id => document.getElementById(id);
const state = {token: sessionStorage.getItem('scout-token') || '', selected: '', offset: 0, limit: 50, rows: [], jobs: [], busy: false, timer: null, catalog: null, findingRequest: 0};
const labels = {potentially_affected: 'Potentially affected', end_of_life: 'Upstream end of life', verify_version: 'Verify runtime version', verify_http2: 'Verify HTTP/2 exposure', configuration_only: 'Configuration only', no_catalog_match: 'Outside tracked ranges', undetermined: 'Undetermined'};
const resourceLabels = {vm: 'Virtual machine', appservice: 'App Service', staticwebapp: 'Static Web App', target: 'Manual target'};
const runningStates = new Set(['queued', 'running', 'cancelling']);
function el(tag, className, text) { const node = document.createElement(tag); if (className) node.className = className; if (text !== undefined) node.textContent = String(text); return node; }
function safeLink(url, text) { try { const parsed = new URL(url); if (!['http:', 'https:'].includes(parsed.protocol)) throw Error(); const link = el('a', '', text); link.href = parsed.href; link.target = '_blank'; link.rel = 'noopener noreferrer'; return link; } catch (_) { return el('span', '', text); } }
function toast(message) { $('toast').textContent = message; $('toast').hidden = false; setTimeout(() => {$('toast').hidden = true;}, 4500); }
async function api(path, options = {}) {
  const headers = {'Authorization': 'Bearer ' + state.token, ...(options.body ? {'Content-Type': 'application/json'} : {}), ...options.headers};
  const response = await fetch(path, {...options, headers});
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const detail = Array.isArray(body.detail) ? body.detail.map(item => item.msg).join('\n') : body.detail;
    if (response.status === 401 && path !== '/api/status') logout();
    throw Error(detail || 'Request failed (' + response.status + ')');
  }
  return options.download ? response.blob() : response.json();
}
function logout() { clearTimeout(state.timer); state.findingRequest++; state.token = ''; state.selected = ''; sessionStorage.removeItem('scout-token'); $('app').hidden = true; $('login-screen').hidden = false; $('token').value = ''; }
async function connect(token) {
  state.token = token;
  const status = await api('/api/status');
  sessionStorage.setItem('scout-token', token);
  $('version').textContent = status.version;
  $('connection-label').textContent = status.azureCliAvailable ? 'Azure CLI available' : 'Inventory / manual mode';
  $('coverage-date').textContent = status.advisoryReviewedAt;
  state.catalog = await api('/api/advisories');
  $('login-screen').hidden = true; $('app').hidden = false;
  await refresh(true); schedule();
}
function schedule() { clearTimeout(state.timer); state.timer = setTimeout(async () => { if (!state.token) return; try { await refresh(); } catch (error) { $('workspace-error').textContent = error.message; } schedule(); }, 5000); }
function statusLabel(job) { return {complete: 'Complete', partial: 'Partial coverage', failed: 'Failed', running: 'Scanning', queued: 'Queued', cancelling: 'Cancelling', cancelled: 'Cancelled', interrupted: 'Interrupted'}[job.state] || job.state; }
async function refresh(force = false) {
  if (state.busy || !state.token) return;
  state.busy = true;
  try {
    const jobs = await api('/api/scans'); state.jobs = jobs;
    const previous = state.selected;
    if (!state.selected || !jobs.some(job => job.id === state.selected)) state.selected = jobs[0]?.id || '';
    const select = $('scan-select'); select.replaceChildren();
    if (!jobs.length) select.append(el('option', '', 'No scans yet'));
    for (const job of jobs) { const option = el('option', '', job.config.name + ' · ' + new Date(job.created).toLocaleString([], {month:'short', day:'numeric', hour:'2-digit', minute:'2-digit'})); option.value = job.id; select.append(option); }
    select.value = state.selected;
    const current = jobs.find(job => job.id === state.selected);
    if (current && (force || previous !== state.selected || runningStates.has(current.state) || state.lastState !== current.state)) await loadSelected();
    if (!current) renderEmpty();
    $('workspace-error').textContent = '';
  } finally { state.busy = false; }
}
function renderEmpty() { $('scan-state').textContent = 'No scans yet'; $('findings-body').replaceChildren(); $('empty-state').hidden = false; $('finding-count').textContent = '0'; }
async function loadSelected() {
  if (!state.selected) return;
  const selected = state.selected;
  const job = await api('/api/scans/' + selected);
  if (selected !== state.selected || !state.token) return;
  state.lastState = job.state;
  const summary = job.summary || {}, scope = job.coverage || {}, resources = scope.resources || {}, tcp = scope.tcp || {};
  const guest = job.config.mode === 'guest', guestScope = scope.guest || {};
  const requestedVms = guestScope.requested ?? job.config.vm_ids?.length ?? 0;
  const allSubscriptions = Boolean(job.config.guest_all_subscriptions);
  const subscriptionScope = Boolean(job.config.guest_subscription) || allSubscriptions;
  const discovering = guest && subscriptionScope && runningStates.has(job.state) && !['complete','partial','failed','interrupted'].includes(guestScope.discoveryStatus);
  const subscriptionResults = guestScope.subscriptionResults || [];
  $('coverage-scope-label').textContent = guest ? 'Inspection method' : 'VM port scope';
  $('coverage-progress-label').textContent = guest ? 'VM progress' : 'TCP discovery';
  $('stat-affected-note').textContent = summary.exposedAndAffected ? summary.exposedAndAffected + ' of these Internet-exposed' : 'Version matches tracked advisories'; $('stat-affected').textContent = (summary.potentiallyAffected || 0) + (summary.nginxPotentiallyAffected || 0) + (summary.teamviewerPotentiallyAffected || 0) + (summary.nemesiisPotentiallyAffected || 0); $('stat-eol').textContent = summary.endOfLife || 0; $('stat-verify').textContent = (summary.verifyVersion || 0) + (summary.nginxVerify || 0) + (summary.teamviewerVerify || 0) + (summary.nemesiisVerify || 0); $('stat-http').textContent = summary.responded || 0;
  $('stat-http-label').textContent = guest ? 'VMs inspected' : 'HTTP endpoints';
  if (guest) $('stat-http').textContent = guestScope.checked || 0;
  $('stat-endpoints').textContent = guest ? (summary.endpoints || 0) + ' guest evidence records · ' + (discovering ? 'Discovering VMs' : requestedVms + ' VMs in scope') : (summary.endpoints || 0) + ' endpoints checked';
  $('scan-state').className = 'status-badge ' + job.state; $('scan-state').textContent = statusLabel(job);
  $('cancel-scan').hidden = !runningStates.has(job.state); $('cancel-scan').disabled = job.state === 'cancelling';
  $('retry-guest').hidden = !guest || runningStates.has(job.state) || !summary.guestRetryable;
  $('retry-guest').textContent = 'Retry ' + (summary.guestRetryable || 0) + ' remaining VMs';
  $('retry-guest').title = 'Retries failed, timed-out, cancelled, and unsubmitted VMs. Checked and skipped VMs stay in the original report.' + (summary.guestTimeouts ? ' Check Azure before retrying ' + summary.guestTimeouts + ' timed-out VMs; their commands may still be running.' : '');
  $('download-html').disabled = !summary.endpoints && scope.scanType !== 'guest'; $('download-csv').disabled = !summary.endpoints && scope.scanType !== 'guest';
  $('demo-notice').hidden = job.config.mode !== 'demo';
  $('coverage-resources').textContent = guest ? (discovering ? 'Discovering all VMs' : requestedVms + ' VMs') + (allSubscriptions ? ' · ' + (scope.subscriptions || 0) + ' subscriptions · automatic account scope' : subscriptionScope ? ' · subscription ' + (guestScope.subscriptionName || job.config.guest_subscription) : ' · selected resource IDs') : resources.vm !== undefined ? resources.vm + ' VMs · ' + (resources.appservice || 0) + ' apps · ' + (resources.staticwebapp || 0) + ' static apps' : scope.source || 'Inventory discovery in progress';
  $('coverage-ports').textContent = guest ? 'Guest inspection · Azure Run Command' : scope.vmPortScope || (job.config.vm_ports === 'all' ? 'Full TCP range 1–65535' : job.config.vm_ports);
  if (job.config.guest_retry_scan) $('coverage-resources').textContent = requestedVms + ' retry VMs · source scan ' + job.config.guest_retry_scan + ' · original results preserved';
  $('coverage-tcp').textContent = guest ? (discovering ? 'Waiting for VM discovery' : (guestScope.completed || 0) + ' / ' + requestedVms + ' VMs processed') + ' · ' + (guestScope.failed || 0) + ' failed · ' + (guestScope.skipped || 0) + ' skipped · ' + (guestScope.notSubmitted || 0) + ' not submitted' : tcp.total ? tcp.checked.toLocaleString() + ' / ' + tcp.total.toLocaleString() + ' · ' + tcp.open + ' open' : job.config.mode === 'demo' ? 'Synthetic data' : 'Waiting for discovery';
  if (guest && guestScope.currentVm && runningStates.has(job.state)) {
    const stages = {vm_metadata:'Reading VM metadata', agent_readiness:'Checking VM agent', run_command:'Waiting for Azure Run Command'};
    const started = Date.parse(guestScope.stageStartedAt || '');
    $('coverage-tcp').textContent += ' · ' + guestScope.currentVm.split('/').pop() + ' · ' + (stages[guestScope.currentStage] || 'Preparing inspection') + (Number.isFinite(started) ? ' · ' + Math.max(0,Math.floor((Date.now()-started)/1000)) + 's in this stage' : '');
  }
  $('run-progress').hidden = !runningStates.has(job.state);
  $('tcp-progress').value = tcp.total ? Math.round(100 * tcp.checked / tcp.total) : 0;
  $('progress-text').textContent = tcp.total ? tcp.open + ' open TCP ports · ' + (scope.httpChecked || 0) + ' HTTP checks completed' : job.state === 'queued' ? 'Queued behind the current scan' : 'Collecting inventory and HTTP evidence…';
  if (guest) {
    $('tcp-progress').value = guestScope.requested ? Math.round(100 * guestScope.completed / guestScope.requested) : 0;
    const done = guestScope.completed || 0, percent = guestScope.requested ? Math.round(100 * done / guestScope.requested) : 0, begun = Date.parse(guestScope.inspectionStartedAt || '');
    let eta = ''; if (done >= 5 && Number.isFinite(begun) && guestScope.requested > done) { const minutes = Math.ceil(((Date.now() - begun) / done) * (guestScope.requested - done) / 60000); eta = ' · about ' + (minutes >= 90 ? Math.round(minutes / 60) + ' h' : minutes + ' min') + ' left'; }
    $('progress-text').textContent = job.state === 'queued' ? 'Queued behind the current scan' : discovering ? 'Discovering subscriptions and VM inventory before command submission…' : guestScope.requested ? done + ' / ' + guestScope.requested + ' VMs (' + percent + '%)' + eta : 'Reading network exposure (public IPs and firewall rules)…';
  }
  const flights = guest && runningStates.has(job.state) ? guestScope.inFlight || [] : [];
  $('coverage-live').hidden = !flights.length;
  if (flights.length) { const stages = {starting:'starting', vm_metadata:'reading VM', agent_readiness:'checking agent', run_command:'running check'}; $('coverage-live').replaceChildren(el('strong', '', 'Scanning now (' + flights.length + ')'), ...flights.slice(0, 12).map(item => el('p', '', item.subscription + ' · ' + item.vm + ' · ' + (stages[item.stage] || item.stage)))); }
  renderCustomers(guestScope, guest);
  const errors = [...(scope.errors || [])]; if (job.error && !errors.includes(job.error) && job.error !== errors.join('; ')) errors.push(job.error);
  if (guest && (scope.remoteMayContinue || ['cancelling','cancelled'].includes(job.state))) errors.push('A guest script already submitted to Azure may still be running. Stopping this scan cannot cancel it; check Azure before retrying.');
  $('coverage-errors').replaceChildren(...errors.map(error => el('p', '', error))); $('coverage-errors').hidden = !errors.length;
  const skipped = scope.skipped || [];
  $('coverage-subscriptions').hidden = !subscriptionResults.length;
  $('coverage-subscriptions').replaceChildren(...subscriptionResults.map(info => el('p', '', info.name + ' · ' + info.id + ' · discovery ' + info.discoveryStatus + ' · ' + info.checked + ' / ' + info.requested + ' VMs checked · ' + info.failed + ' failed · ' + info.skipped + ' skipped · ' + info.notSubmitted + ' not submitted' + (info.error ? ' · ' + info.error : ''))));
  $('coverage-skipped').textContent = skipped.length ? skipped.length + (guest ? ' VMs were skipped during guest inspection.' : ' resources have no directly scannable public endpoint.') + ' See the HTML/JSON export for full coverage details.' : 'No skipped resources reported in the current snapshot.';
  await loadFindings();
}
function renderCustomers(guestScope, guest) {
  const box = $('customer-coverage'), customers = guestScope.subscriptionResults || [], totals = guestScope.customerSummary || {};
  box.hidden = !guest || !customers.length || !customers.some(item => item.status); if (box.hidden) return;
  const problems = customers.filter(item => item.status === 'not_scanned' || item.status === 'partial').sort((a, b) => (a.status === b.status ? 0 : a.status === 'not_scanned' ? -1 : 1) || (a.name || '').localeCompare(b.name || ''));
  const label = {not_scanned: 'Not scanned', partial: 'Partly scanned'};
  const head = el('p', 'customer-summary', 'Customers (subscriptions): ' + (totals.scanned || 0) + ' scanned · ' + (totals.partial || 0) + ' partly · ' + (totals.not_scanned || 0) + ' not scanned · ' + (totals.in_progress || 0) + ' in progress · ' + (totals.pending || 0) + ' waiting · ' + (totals.no_vms || 0) + ' without VMs · ' + (totals.not_applicable || 0) + ' with only non-applicable VMs · ' + (totals.total || customers.length) + ' total');
  const button = el('button', 'button small secondary', 'Download list (CSV)'); button.type = 'button';
  button.addEventListener('click', () => {
    const quote = value => '"' + String(value ?? '').replace(/"/g, '""') + '"';
    const lines = [['Customer', 'Subscription ID', 'Tenant ID', 'Status', 'VMs', 'Checked', 'Reasons'].map(quote).join(',')].concat(problems.map(item => [item.name, item.id, item.tenantId, label[item.status], item.requested, item.checked, (item.reasons || []).map(reason => reason.reason + ' (' + reason.count + ')').join('; ')].map(quote).join(',')));
    const link = document.createElement('a'); link.href = URL.createObjectURL(new Blob([lines.join('\n')], {type: 'text/csv'})); link.download = 'customers-not-scanned.csv'; link.click(); URL.revokeObjectURL(link.href);
  });
  const table = el('table', 'customer-table'), headRow = el('tr'); for (const name of ['Customer', 'Status', 'VMs checked', 'Why']) headRow.append(el('th', '', name)); table.append(el('thead', '', '')); table.firstChild.append(headRow);
  const body2 = el('tbody'); for (const item of problems.slice(0, 300)) { const tr = el('tr'); tr.append(el('td', '', item.name + ' · ' + item.id.slice(0, 8)), el('td', '', label[item.status]), el('td', '', item.checked + ' / ' + item.requested), el('td', '', (item.reasons || []).map(reason => reason.reason + (item.requested > 1 ? ' (' + reason.count + ' VM' + (reason.count === 1 ? '' : 's') + ')' : '')).join(' · ') || '—')); body2.append(tr); } table.append(body2);
  box.replaceChildren(head, ...(problems.length ? [el('div', 'customer-actions', ''), table] : [el('p', 'muted', 'No customer has failed or partly failed so far.')]));
  if (problems.length) { box.querySelector('.customer-actions').append(el('strong', '', 'Customers not fully scanned (' + problems.length + ')'), button); if (problems.length > 300) box.append(el('p', 'muted', 'Showing 300 of ' + problems.length + '; the CSV has all of them.')); }
}
async function loadFindings() {
  if (!state.selected) return;
  const request = ++state.findingRequest, selected = state.selected;
  const params = new URLSearchParams({offset: state.offset, limit: state.limit, q: $('search').value.trim(), resource_type: $('resource-filter').value, assessment: $('assessment-filter').value});
  const data = await api('/api/scans/' + selected + '/results?' + params);
  if (request !== state.findingRequest || selected !== state.selected || !state.token) return;
  state.rows = data.rows;
  $('finding-count').textContent = data.total;
  const body = $('findings-body'); body.replaceChildren();
  data.rows.forEach(row => {
    const tr = el('tr');
    const guest = row.evidenceSource === 'guest';
    const service = el('td'); service.append(el('span', 'service-name', row.vm || row.app || row.hostname || row.target), el('span', 'endpoint', guest ? row.guestPath || row.guestPackage || 'Azure VM Agent' : (row.hostname || row.target) + ':' + row.port), el('span', 'asset-type', guest ? 'Guest inventory · ' + (row.os || 'VM') : resourceLabels[row.resourceType] || 'Manual target'));
    const context = el('td'); context.append(el('span', 'customer-name', row.subscription || 'Unassigned'), el('span', 'resource-group', row.resourceGroup || '—'));
    const stack = row.stack || 'both', showNem = stack === 'nemesiis', showTv = stack === 'teamviewer', showPhp = stack === 'php' || stack === 'both', showNginx = !showTv && !showNem && (stack !== 'php' || row.nginx === 'yes' || row.nginx === 'probable');
    const runtime = el('td');
    if (showNem) runtime.append(el('span', 'runtime-version', row.nemesiis === 'yes' ? '.NET ' + (row.systemWebVersion || row.systemWeb2Version) : '.NET Framework not found'), el('span', 'signal-label', 'IIS ' + (row.iisState || 'unknown')));
    if (showTv) runtime.append(el('span', 'runtime-version', row.teamviewer === 'yes' || row.teamviewer === 'probable' ? 'TeamViewer ' + (row.teamviewerVersion || 'version unknown') : 'TeamViewer not found'));
    if (showPhp) runtime.append(el('span', 'runtime-version', row.phpVersion ? 'PHP ' + row.phpVersion : row.php === 'unknown' ? 'PHP unknown' : 'PHP version hidden'));
    if (showNginx) runtime.append(el('span', 'runtime-version', row.nginx === 'unknown' || !row.nginx ? 'NGINX not detected' : 'NGINX ' + (row.nginxVersion || 'version hidden') + (row.http2 === 'yes' ? ' · HTTP/2' : '')));
    runtime.append(el('span', 'signal-label', showPhp && row.wordpress !== 'unknown' && row.wordpress ? 'WordPress' + (row.wordpressVersion ? ' ' + row.wordpressVersion : ' signals') : row.reachable === 'yes' ? 'HTTP ' + row.httpStatus : row.tcpOpen === 'yes' ? 'Open TCP / no HTTP' : 'No HTTP response'));
    if (guest) runtime.querySelector('.signal-label').textContent = (row.guestSource || 'Guest check') + ' · ' + row.guestStatus;
    if (guest && row.exposure) { const names = {internet_exposed: '⚠ Internet-exposed' + (row.exposedPorts ? ' · TCP ' + row.exposedPorts : ''), public_restricted: 'Public IP · restricted sources', public_no_inbound: 'Public IP · no inbound allowed', behind_load_balancer: 'Behind load balancer · verify', private: 'Private · no public path', unknown: 'Exposure unknown'}; runtime.append(el('span', 'signal-label exposure-' + row.exposure, names[row.exposure] || row.exposure)); }
    const assessment = el('td');
    if (showPhp) { assessment.append(el('span', 'risk-badge ' + row.riskLevel, (showNginx ? 'PHP · ' : '') + (labels[row.assessment] || 'Undetermined'))); if (row.cves) assessment.append(el('span', 'cve-label', row.cves)); }
    if (showNginx && (row.nginx === 'yes' || row.nginx === 'probable')) { assessment.append(el('span', 'risk-badge ' + row.nginxRiskLevel, (showPhp ? 'NGINX · ' : '') + (labels[row.nginxAssessment] || 'Undetermined'))); if (row.nginxCves) assessment.append(el('span', 'cve-label', row.nginxCves)); }
    else if (!showPhp && !showTv && !showNem) assessment.append(el('span', 'risk-badge info', 'No NGINX signal'));
    if (showNem) { if (row.nemesiis === 'yes') { assessment.append(el('span', 'risk-badge ' + row.nemesiisRiskLevel, labels[row.nemesiisAssessment] || 'Undetermined')); if (row.nemesiisCves) assessment.append(el('span', 'cve-label', row.nemesiisCves)); } else assessment.append(el('span', 'risk-badge info', '.NET Framework not found')); }
    if (showTv) { if (row.teamviewer === 'yes' || row.teamviewer === 'probable') { assessment.append(el('span', 'risk-badge ' + row.teamviewerRiskLevel, labels[row.teamviewerAssessment] || 'Undetermined')); if (row.teamviewerCves) assessment.append(el('span', 'cve-label', row.teamviewerCves)); } else assessment.append(el('span', 'risk-badge info', 'TeamViewer not found')); }
    const action = el('td'); const button = el('button', 'inspect', '↗'); button.type = 'button'; button.setAttribute('aria-label', 'Inspect ' + (row.vm || row.app || row.target)); button.addEventListener('click', () => showDetails(row)); action.append(button);
    tr.append(service, context, runtime, assessment, action); body.append(tr);
  });
  $('empty-state').hidden = data.rows.length > 0;
  const emptyHeading = $('empty-state').querySelector('h3'), emptyText = $('empty-state').querySelector('p');
  emptyHeading.textContent = state.selected ? 'No findings match this view.' : 'Your Azure exposure, in one place.';
  emptyText.textContent = state.selected ? 'Try different filters, or wait for the scan to collect results.' : 'Start a scan, import an inventory, or explore the synthetic demo.';
  $('empty-demo').hidden = Boolean(state.selected);
  $('page-label').textContent = data.total ? (state.offset + 1) + '–' + (state.offset + data.rows.length) + ' of ' + data.total + ' results' : 'No findings to display';
  $('previous').disabled = state.offset === 0; $('next').disabled = state.offset + state.limit >= data.total;
}
function section(container, title, text) { const group = el('section', 'detail-section'); group.append(el('h3', '', title), el('p', '', text || '—')); container.append(group); return group; }
function showDetails(row) {
  $('detail-title').textContent = row.vm || row.app || row.hostname || row.target;
  const content = $('detail-content'); content.replaceChildren(el('span', 'risk-badge ' + row.riskLevel, labels[row.assessment] || 'Undetermined'));
  const grid = el('dl', 'detail-grid');
  for (const [label, value] of [['Resource type', resourceLabels[row.resourceType]], ['OS', row.os], ['Subscription', row.subscription], ['Resource group', row.resourceGroup], ['Endpoint', row.finalUrl || row.url], ['PHP version evidence', row.phpVersions || row.phpVersion], ['WordPress', row.wordpressVersion || row.wordpress], ['Configured PHP', row.configuredPhpVersion], ['Server', row.server], ['HTTP status', row.httpStatus], ['Guest status', row.guestStatus], ['Guest source', row.guestSource], ['Installed binary', row.guestPath], ['Package', row.guestPackage], ['Vendor package version', row.guestPackageVersion], ['PHP process observed', row.guestProcessObserved], ['Script SHA-256', row.guestScriptSha256], ['PHP support', row.phpSupport], ['NGINX version evidence', row.nginxVersion], ['TeamViewer version', row.teamviewerVersion], ['System.Web.dll (.NET 4.x)', row.systemWebVersion], ['System.Web.dll (.NET 3.5)', row.systemWeb2Version], ['IIS service', row.iisState], ['Windows build', row.osBuild], ['HTTP/2 negotiated', row.http2], ['Rules reviewed', row.advisoryReviewedAt]]) { if (value) grid.append(el('dt', '', label), el('dd', '', value)); }
  content.append(grid);
  if (row.stack === 'php' || row.stack === 'both' || !row.stack) { section(content, 'Version assessment', row.assessmentBasis); section(content, 'Recommended action', row.remediation); }
  if (row.exposure) section(content, 'Network exposure (potential)', row.exposureBasis + (row.publicIps ? ' Public IP: ' + row.publicIps + '.' : ''));
  if (row.nemesiis === 'yes' || row.nemesiis === 'probable') { section(content, 'IIS and ASP.NET evidence', ['ASP.NET registered: ' + (row.aspnetEnabled || 'unknown'), 'Application pools (managed/total): ' + (row.appPools || 'unknown'), 'Bindings: ' + (row.iisBindings || 'none observed'), 'Pending reboot: ' + (row.pendingReboot || 'unknown'), 'Fix KBs installed: ' + (row.fixKbsInstalled || 'none of the tracked KBs')].join(' · ')); section(content, 'NemesIIS assessment', row.nemesiisBasis); section(content, 'NemesIIS recommended action', row.nemesiisRemediation); }
  if (row.teamviewer === 'yes' || row.teamviewer === 'probable') { section(content, 'TeamViewer assessment', row.teamviewerBasis); section(content, 'TeamViewer recommended action', row.teamviewerRemediation); }
  if (row.nginx === 'yes' || row.nginx === 'probable') { section(content, 'NGINX assessment', row.nginxBasis); section(content, 'NGINX recommended action', row.nginxRemediation); } section(content, 'Detection evidence', row.evidence || 'No explicit technology signature was collected.'); if (row.note) section(content, 'Connection notes', row.note);
  if (row.cves || row.nginxCves || row.teamviewerCves || row.nemesiisCves) { const group = section(content, 'Official advisories', 'Review the vendor guidance and verify applicability to the deployed runtime.'); for (const item of [...(state.catalog?.advisories || []), ...(state.catalog?.nginx?.advisories || [])]) if ((row.cves + ' ' + row.nginxCves).includes(item.id)) group.append(safeLink(item.url, item.id + ' ↗'), el('br')); }
  if (row.resourceId?.startsWith('/subscriptions/')) { const group = section(content, 'Azure resource', row.resourceId); group.append(safeLink('https://portal.azure.com/#resource' + row.resourceId, 'Open resource in Azure Portal ↗')); }
  $('detail-dialog').showModal();
}
function showAdvisories() {
  const content = $('advisory-content'); content.replaceChildren(el('p', 'muted', state.catalog?.scope || 'Two reviewed PHP core advisories.'));
  for (const item of state.catalog?.advisories || []) { const card = el('article', 'advisory-card'); card.append(el('span', 'risk-badge critical', item.id + ' · Critical · CVSS ' + item.cvss), el('h3', '', item.title), el('p', '', 'Upstream fixed releases by branch. Vendor backports require separate verification.')); const versions = el('div', 'patch-grid'); for (const fixed of Object.values(item.fixed)) versions.append(el('span', '', fixed)); card.append(versions, el('p', '', 'Published ' + item.published + ' · Catalog reviewed ' + state.catalog.reviewed_at), safeLink(item.url, 'Read official advisory ↗')); content.append(card); }
  const nginx = state.catalog?.nginx;
  if (nginx) {
    content.append(el('h3', '', 'NGINX HTTP/2'), el('p', 'muted', nginx.scope));
    for (const item of nginx.advisories) { const card = el('article', 'advisory-card'); card.append(el('span', 'risk-badge critical', item.id + ' · Critical · CVSS ' + item.cvss), el('h3', '', item.title), el('p', '', item.condition)); const versions = el('div', 'patch-grid'); for (const fixed of Object.values(item.fixed)) versions.append(el('span', '', fixed)); card.append(versions, el('p', '', 'Affected: ' + item.ranges.map(range => range.join('–')).join(', ') + ' · Catalog reviewed ' + nginx.reviewed_at), safeLink(item.url, 'Read F5 advisory ↗')); content.append(card); }
  }
  const teamviewer = state.catalog?.teamviewer;
  if (teamviewer) {
    content.append(el('h3', '', 'TeamViewer (Windows)'), el('p', 'muted', teamviewer.scope), el('p', 'muted', teamviewer.note));
    for (const item of teamviewer.advisories) { const card = el('article', 'advisory-card'); card.append(el('span', 'risk-badge ' + (item.severity === 'critical' ? 'critical' : 'high'), item.id + ' · ' + (item.severity === 'critical' ? 'Critical' : 'Important') + ' · CVSS ' + item.cvss), el('h3', '', item.title), el('p', '', item.cves.map(cve => cve.id).join(', '))); const versions = el('div', 'patch-grid'); for (const fixed of Object.values(item.fixed)) versions.append(el('span', '', fixed)); card.append(versions, el('p', '', 'Published ' + item.published + ' · Catalog reviewed ' + teamviewer.reviewed_at), safeLink(item.url, 'Read TeamViewer bulletin ↗')); content.append(card); }
  }
  const nemesiis = state.catalog?.nemesiis;
  if (nemesiis) {
    const item = nemesiis.advisory, card = el('article', 'advisory-card');
    content.append(el('h3', '', 'NemesIIS (IIS / .NET Framework)'), el('p', 'muted', nemesiis.scope), el('p', 'muted', nemesiis.note));
    card.append(el('span', 'risk-badge critical', item.id + ' · Critical · CVSS ' + item.cvss), el('h3', '', item.title), el('p', '', nemesiis.no_fix_listed)); const versions = el('div', 'patch-grid'); for (const group of Object.values(nemesiis.fixed)) for (const fixed of Object.values(group)) versions.append(el('span', '', fixed)); card.append(versions, el('p', '', 'Published ' + item.published + ' · Catalog reviewed ' + nemesiis.reviewed_at), safeLink(item.url, 'Read Microsoft advisory ↗')); content.append(card);
  }
  section(content, 'How findings are assessed', 'A PHP header version can match an upstream advisory range. This does not prove exploitability, establish a vendor backport status, or identify every vulnerability. Unknown runtime versions remain verification tasks. Configuration values are reported separately.');
  $('advisory-dialog').showModal();
}
async function createDemo() { try { const job = await api('/api/scans', {method:'POST', body:JSON.stringify({mode:'demo', name:'Community demo · synthetic resources'})}); state.selected = job.id; state.offset = 0; state.lastState = ''; await refresh(true); toast('Demo loaded. No network scan was started.'); } catch (error) { $('workspace-error').textContent = error.message; } }
function updateSource() {
  const mode = $('source-mode').value, guest = mode === 'guest';
  const scope = $('guest-scope').value, allVms = scope !== 'vms', allSubscriptions = scope === 'all_subscriptions';
  $('azure-fields').hidden = mode !== 'azure' && !(guest && !allVms); $('target-fields').hidden = mode !== 'targets'; $('inventory-fields').hidden = mode !== 'inventory';
  $('guest-fields').hidden = !guest; $('stack').disabled = guest; $('stack-hint').hidden = !guest; $('teamviewer-hint').hidden = !(guest && $('guest-inspect').value === 'teamviewer'); $('nemesiis-hint').hidden = !(guest && $('guest-inspect').value === 'nemesiis'); $('guest-vm-ids').required = guest && !allVms;
  $('guest-subscription-fields').hidden = scope !== 'subscription'; $('guest-selected-fields').hidden = allVms;
  $('guest-all-subscriptions-fields').hidden = !allSubscriptions;
  $('guest-subscription').required = guest && scope === 'subscription';
  $('list-vms').textContent = allSubscriptions ? 'Preview VMs across accessible subscriptions' : allVms ? 'Preview all VMs in this subscription' : 'Find Windows and Linux VMs';
  $('vm-list').hidden = true;
  $('port-profile-field').hidden = guest; $('port-hint').hidden = guest;
  $('custom-port-field').hidden = guest || $('port-profile').value !== 'custom';
  document.querySelector('.advanced').hidden = guest;
  $('start-scan').textContent = guest ? allSubscriptions ? 'Inspect VMs across all subscriptions →' : allVms ? 'Inspect all VMs in subscription →' : 'Run guest inspection →' : 'Start discovery →';
}
function updateProfile() { const value = $('port-profile').value; $('custom-port-field').hidden = value !== 'custom'; $('port-hint').textContent = value === 'all' ? 'Tests 65,535 TCP ports per public VM address. Large fleets can take hours. Managed application hostnames use ports 80 and 443.' : 'Open VM ports are checked for HTTP and HTTPS. App Services and Static Web Apps use hostname ports 80 and 443.'; }
$('login-form').addEventListener('submit', async event => { event.preventDefault(); $('login-error').textContent = ''; const button = event.submitter || event.target.querySelector('button[type="submit"]'); button.disabled = true; try { await connect($('token').value.trim()); $('token').value = ''; } catch (error) { $('login-error').textContent = error.message; } finally { button.disabled = false; } });
$('sign-out').addEventListener('click', logout);
$('new-scan').addEventListener('click', () => {$('scan-form-error').textContent = ''; $('scan-dialog').showModal();});
for (const button of document.querySelectorAll('.close-dialog')) button.addEventListener('click', () => button.closest('dialog').close());
for (const id of ['nav-advisories','view-advisories']) $(id).addEventListener('click', showAdvisories);
$('nav-workspace').addEventListener('click', () => window.scrollTo({top:0, behavior:'smooth'}));
for (const id of ['load-demo','empty-demo']) $(id).addEventListener('click', createDemo);
$('refresh').addEventListener('click', () => refresh(true).catch(error => {$('workspace-error').textContent = error.message;}));
$('scan-select').addEventListener('change', async event => { state.selected = event.target.value; state.offset = 0; state.lastState = ''; await loadSelected(); });
let searchTimer;
$('search').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => {state.offset = 0; loadFindings().catch(error => toast(error.message));}, 200); });
for (const id of ['resource-filter','assessment-filter']) $(id).addEventListener('change', () => {state.offset = 0; loadFindings().catch(error => toast(error.message));});
$('previous').addEventListener('click', () => {state.offset = Math.max(0, state.offset - state.limit); loadFindings().catch(error => toast(error.message));});
$('next').addEventListener('click', () => {state.offset += state.limit; loadFindings().catch(error => toast(error.message));});
$('cancel-scan').addEventListener('click', async () => { try { await api('/api/scans/' + state.selected + '/cancel', {method:'POST', body:'{}'}); await refresh(true); } catch (error) { toast(error.message); } });
$('retry-guest').addEventListener('click', async event => {
  const button = event.currentTarget; button.disabled = true;
  try {
    const source = state.jobs.find(job => job.id === state.selected);
    const job = await api('/api/scans', {method:'POST', body:JSON.stringify({mode:'guest', name:('Retry · ' + (source?.config.name || 'VM guest scan')).slice(0,100), guest_retry_scan:state.selected, guest_timeout:source?.config.guest_timeout || 180, guest_workers:source?.config.guest_workers || 5})});
    state.selected = job.id; state.offset = 0; state.lastState = ''; await refresh(true);
    toast('Retry queued. Only failed or unsubmitted VMs are targeted; the original report is preserved.');
  } catch (error) { toast(error.message); } finally { button.disabled = false; }
});
$('load-logs').addEventListener('click', async () => { if (!state.selected) return; try { const data = await api('/api/scans/' + state.selected + '/logs'); $('scan-log').textContent = data.text || 'No log output yet.'; $('scan-log').hidden = false; } catch (error) { toast(error.message); } });
for (const format of ['html','csv']) $('download-' + format).addEventListener('click', async () => { if (!state.selected) return; try { const blob = await api('/api/scans/' + state.selected + '/export/' + format, {download:true}); const url = URL.createObjectURL(blob); const link = el('a'); link.href = url; link.download = 'azure-php-scout-' + state.selected.slice(0,8) + '.' + format; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); } catch (error) { toast(error.message); } });
$('source-mode').addEventListener('change', updateSource); $('port-profile').addEventListener('change', updateProfile);
$('guest-scope').addEventListener('change', updateSource); $('guest-inspect').addEventListener('change', updateSource);
$('guest-subscription').addEventListener('input', () => { $('vm-list').hidden = true; });
$('load-guest-subscriptions').addEventListener('click', async event => {
  const button = event.currentTarget, status = $('guest-subscription-status'); button.disabled = true; status.textContent = 'Checking Azure CLI session…';
  try {
    const records = await api('/api/azure/subscriptions'); $('guest-subscriptions').replaceChildren();
    for (const record of records) { const option = el('option'); option.value = record.id; option.label = record.name + ' · ' + record.id; $('guest-subscriptions').append(option); }
    status.textContent = records.length + ' subscriptions loaded. Choose one by typing its name or ID in the Subscription field.';
  } catch (error) { status.textContent = error.message; } finally { button.disabled = false; }
});
for (const os of ['Linux','Windows']) $('review-' + os.toLowerCase()).addEventListener('click', async () => {
  try { const data = await api('/api/guest/scripts/' + os); $('script-title').textContent = os + ' · ' + data.commandId; $('script-hash').textContent = 'SHA-256 ' + data.sha256; $('script-content').textContent = data.script; $('script-dialog').showModal(); } catch (error) { $('scan-form-error').textContent = error.message; }
});
$('list-vms').addEventListener('click', async () => {
  const list = $('vm-list'); list.hidden = false; list.textContent = 'Discovering VMs, including private Windows and Linux VMs…';
  const params = new URLSearchParams(), scope = $('guest-scope').value, allVms = scope !== 'vms';
  if (scope === 'subscription') {
    const subscription = $('guest-subscription').value.trim();
    if (!subscription) { list.textContent = 'Choose one subscription first.'; return; }
    params.append('subscription', subscription);
  } else if (!allVms) document.querySelector('[name=subscriptions]').value.split(/[\s,;]+/).filter(Boolean).forEach(value => params.append('subscription', value));
  try {
    const data = await api('/api/azure/vms?' + params); list.replaceChildren(el('p', '', data.vms.length + (allVms ? ' VMs discovered. All will be included in the report; unavailable VMs will be skipped. Inventory is refreshed when the scan starts.' : ' VMs discovered. Select specific VMs to inspect.')));
    for (const error of data.errors) list.append(el('p', 'form-error', error));
    for (const vm of data.vms) {
      if (allVms) { list.append(el('p', '', vm.vm + ' · ' + vm.os + ' · ' + vm.powerState + ' · ' + vm.resourceGroup)); continue; }
      const label = el('label', 'checkbox'), input = el('input'); input.type = 'checkbox';
      input.checked = $('guest-vm-ids').value.split(/[\s,;]+/).some(value => value.toLowerCase() === vm.resourceId.toLowerCase());
      input.disabled = !['Windows','Linux'].includes(vm.os) || (vm.powerState !== 'unknown' && vm.powerState.toLowerCase() !== 'powerstate/running');
      input.addEventListener('change', () => {
        const selected = $('guest-vm-ids').value.split(/[\s,;]+/).filter(value => value && value.toLowerCase() !== vm.resourceId.toLowerCase());
        if (input.checked && selected.length >= 50) { input.checked = false; toast('Individual selection supports 50 VMs. Use subscription scope to inspect the full fleet.'); return; }
        if (input.checked) selected.push(vm.resourceId);
        $('guest-vm-ids').value = selected.join('\n');
      });
      label.append(input, el('span', '', vm.vm + ' · ' + vm.os + ' · ' + vm.powerState + ' · ' + vm.subscription + ' / ' + vm.resourceGroup)); list.append(label);
    }
  } catch (error) { list.textContent = error.message; }
});
$('list-subscriptions').addEventListener('click', async () => { const list = $('subscription-list'); list.hidden = false; list.textContent = 'Checking Azure CLI session…'; try { const records = await api('/api/azure/subscriptions'); list.replaceChildren(el('p', '', records.length + ' enabled subscriptions. Copy the IDs you want into the field above, or leave it empty for all.')); for (const record of records) list.append(el('p', '', record.name + ' · ' + record.id)); } catch (error) { list.textContent = error.message; } });
$('scan-form').addEventListener('submit', async event => {
  event.preventDefault(); const form = new FormData(event.target); const button = $('start-scan'); button.disabled = true; $('scan-form-error').textContent = '';
  try {
    const mode = form.get('mode'), profile = form.get('profile');
    const allVms = mode === 'guest' && form.get('guest_scope') !== 'vms';
    const config = {mode, stack:mode === 'guest' ? 'php' : form.get('stack'), name:form.get('name'), vm_ports:mode === 'guest' ? 'web' : profile === 'custom' ? form.get('custom_ports').trim() : profile, subscriptions:mode === 'azure' || (mode === 'guest' && !allVms) ? form.get('subscriptions').split(/[\s,;]+/).filter(Boolean) : [], targets:mode === 'targets' ? form.get('targets').split(/[\s,;]+/).filter(Boolean) : []};
    if (mode === 'guest') {
      if (form.get('guest_scope') === 'all_subscriptions') config.guest_all_subscriptions = true;
      else if (allVms) config.guest_subscription = form.get('guest_subscription').trim();
      else config.vm_ids = form.get('vm_ids').split(/[\s,;]+/).filter(Boolean);
      config.guest_timeout = Number(form.get('guest_timeout')); config.guest_workers = Number(form.get('guest_workers')) || 5; config.guest_inspect = form.get('guest_inspect') || 'php';
    }
    for (const key of ['timeout','workers','port_rate','port_workers']) config[key] = Number(form.get(key));
    for (const key of ['running_only','no_probes','verify_tls']) config[key] = form.has(key);
    if (mode === 'inventory') { const file = $('inventory-file').files[0]; if (!file) throw Error('Choose an inventory CSV.'); if (file.size > 1500000) throw Error('Inventory CSV must be smaller than 1.5 MB.'); config.inventory_csv = await file.text(); }
    const job = await api('/api/scans', {method:'POST', body:JSON.stringify(config)}); state.selected = job.id; state.offset = 0; state.lastState = ''; $('scan-dialog').close(); await refresh(true); toast('Scan queued. Results will appear as endpoints are checked.');
  } catch (error) { $('scan-form-error').textContent = error.message; } finally { button.disabled = false; }
});
if (state.token) connect(state.token).catch(error => {logout(); $('login-error').textContent = error.message;});
