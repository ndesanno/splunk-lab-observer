'use strict';
const DESKTOP = {width: 1440, height: 900};
const MAX_LIVE = 4;
let lab = null;
let tab = 'wall';
let layout = {tiles: [], columns: 3};
let savedLayout = null;
let pickerOpen = false;
let focused = null;
let drawer = null;
let history = null;  // {time, data}: the wall replays recorded state at one moment

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'class') node.className = value;
    else if (key === 'style') node.setAttribute('style', value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
function when(iso) {
  if (!iso) return 'never';
  const seconds = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return `${Math.max(seconds, 0)}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return new Date(iso).toLocaleString();
}
function stamp(iso) { return h('time', {datetime: iso, title: iso ? new Date(iso).toLocaleString() : ''}, when(iso)); }
async function api(path, options) {
  const response = await fetch(path, Object.assign({cache: 'no-store'}, options));
  if (response.status === 401) { window.location.assign('/observer/login'); throw new Error('login required'); }
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}
function post(path, body) {
  return api(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})});
}
const byId = id => lab && lab.components.find(item => item.id === id);
const displayName = component => component.owner_name || component.id;
const isWeb = component => Boolean(component.web_path);
const HOME = '/en-US/app/launcher/home';
const baseOf = component => component.web_path.replace(/\/$/, '');
const store = {
  get(key) { try { return localStorage.getItem(key) || ''; } catch (_error) { return ''; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch (_error) { /* storage unavailable */ } },
};
// Where a live view is now, as a path inside its Splunk Web ('' while loading or on another site).
function framePath(frame, component) {
  try {
    const where = frame.contentWindow.location;
    const path = where.pathname + where.search;
    return path.startsWith(baseOf(component) + '/') ? path.slice(baseOf(component).length) : '';
  } catch (_error) { return ''; }
}
const worthKeeping = path => path && !/\/account\/(login|logout)/.test(path);
// A live view opens on the screen it last showed, not on Splunk's heavy home page every time.
function liveFrame(component) {
  const remembered = store.get(`screen:${component.id}`);
  const frame = h('iframe', {src: baseOf(component) + (worthKeeping(remembered) ? remembered : HOME), title: `Live Splunk Web of ${displayName(component)}`});
  frame.addEventListener('load', () => {
    const path = framePath(frame, component);
    if (worthKeeping(path)) store.set(`screen:${component.id}`, path);
    checkCaching(frame, component);
    updateViewPath();
  });
  return frame;
}
// Without a trusted certificate a browser keeps nothing: every Splunk page downloads all its files again.
let cachingOff = false;
function checkCaching(frame, component) {
  try {
    const files = frame.contentWindow.performance.getEntriesByType('resource').filter(item => item.name.includes('/static/@') && item.decodedBodySize > 0);
    if (files.length < 10) return;
    const seen = store.get(`loaded:${component.id}`);
    store.set(`loaded:${component.id}`, '1');
    const before = cachingOff;
    if (files.some(item => item.transferSize === 0)) cachingOff = false;
    else if (seen) cachingOff = true;
    if (before !== cachingOff) render();
  } catch (_error) { /* timing not available */ }
}
const focusFrame = () => document.querySelector('.tile.focused iframe, .focus iframe');

function stateBadge(component) {
  const status = component.status || {};
  const container = status.container && status.container.value;
  if (component.historical) {
    if (!container) return h('span', {class: 'badge', title: 'Nothing recorded at or before this time'}, 'no record');
    if (container.state !== 'running') return h('span', {class: 'badge bad', title: 'Container state from podman ps'}, container.state || 'unknown');
    const health = status.splunk_health && status.splunk_health.value.health;
    if (health) return h('span', {class: `badge ${{green: 'ok', yellow: 'warn', red: 'bad'}[health] || ''}`, title: status.splunk_health.source}, `health ${health}`);
    return h('span', {class: 'badge ok'}, 'running');
  }
  const state = tileState(component);
  const health = (status.splunk_health || {}).value || {};
  const degraded = Object.entries(health.degraded_features || {}).map(([feature, color]) => `${feature}: ${color}${(health.reasons || {})[feature] ? ` — ${health.reasons[feature]}` : ''}`);
  const source = status.splunk_health ? `\n${status.splunk_health.source}, ${new Date(status.splunk_health.observed_at).toLocaleString()}` : '';
  if (state === 'stopped') return h('span', {class: 'badge bad', title: 'Container state from podman ps'}, (container && container.state) || (component.facts.container_state || {}).value || 'stopped');
  if (state === 'no_access') return h('span', {class: 'badge info', title: 'splunkd refused the read-only lab_observer account (HTTP 401): the account does not exist on this instance. Run the lab’s ./observer.sh account to create it.'}, 'no observer account');
  if (state === 'shared') return h('span', {class: 'badge', title: `Only a lab-wide issue, shown above the wall:\n${degraded.join('\n')}${source}`}, `health ${component.state} · lab-wide`);
  const tone = {green: 'ok', yellow: 'warn', red: 'bad', running: 'ok', unhealthy: 'bad'}[state] || '';
  const text = {running: container && container.health ? `running, ${container.health}` : 'running', unknown: 'health unknown', unhealthy: 'running, unhealthy'}[state] || `health ${state}`;
  return h('span', {class: `badge ${tone}`, title: `${STATE_WORDS[state] || state}${degraded.length ? `\n${degraded.join('\n')}` : ''}${source || '\nContainer state from podman ps'}`}, text);
}
// A plain-English description built from discovered roles, clusters, and relationships.
function siteOf(component) {
  const group = lab.groups.find(item => item.members.includes(component.id) && item.label);
  if (group) return group.label;
  const token = component.id.split('-')[1];
  return token && !['fwd', 'lab', 'observer'].includes(token) ? token : null;
}
function siteName(site) {
  if (!site) return '';
  if (site === 'mgmt') return 'Management';
  return site.length <= 3 ? site.toUpperCase() : site[0].toUpperCase() + site.slice(1);
}
function describeTargets(ids) {
  const group = ids.length > 1 && lab.groups.find(item => ids.every(id => item.members.includes(id)));
  if (group) return groupName(group);
  return ids.map(id => byId(id) ? plainName(byId(id), true) : id).join(', ');
}
function groupName(group) {
  return `${siteName(group.label)} ${group.type === 'indexer_cluster' ? 'indexer cluster' : 'search head cluster'}`.trim();
}
function plainName(component, short) {
  const roles = new Set((component.facts.server_roles || {}).value || []);
  const site = siteName(siteOf(component));
  const number = (component.id.match(/(\d+)$/) || [])[1];
  const at = site ? `${site} ` : '';
  const outgoing = type => lab.relationships.filter(rel => rel.from === component.id && rel.type === type).map(rel => rel.to);
  const incoming = type => lab.relationships.filter(rel => rel.to === component.id && rel.type === type);
  const image = (component.facts.image || {}).value || '';
  const version = (image.split(':')[1] || '');
  const federated = incoming('federated search provider').length ? ' (federated search provider for HQ)' : '';
  let name;
  if (component.kind === 'splunk_enterprise') {
    if (roles.has('cluster_manager')) name = `${at}indexer cluster manager`;
    else if (roles.has('shc_deployer')) name = `${at}search head cluster deployer`;
    else if (roles.has('shc_member') || roles.has('shc_captain')) name = `${at}search head${number ? ` ${number}` : ''}${roles.has('shc_captain') && !short ? ' (cluster captain)' : ''}`;
    else if (roles.has('cluster_peer')) name = `${at}indexer${number ? ` ${number}` : ''}`;
    else if (roles.has('heavyweight_forwarder')) name = `Heavy forwarder, Splunk ${(component.facts.splunk_version || {}).value || version}`;
    else if (roles.has('indexer') && roles.has('search_head')) name = `${at}standalone search head and indexer`;
    else if (roles.has('indexer')) name = `${at}standalone indexer${short ? '' : federated}`;
    else if (roles.has('search_head')) name = `${at}standalone search head`;
    else name = `${at}Splunk Enterprise instance`;
    if (roles.has('heavyweight_forwarder') && !short) {
      const targets = outgoing('sends data to');
      if (targets.length) name += `, sends to ${describeTargets(targets)}`;
    }
  } else if (component.kind === 'universal_forwarder') {
    name = `${at}universal forwarder${version ? ` ${version}` : ''}`;
    const targets = outgoing('sends data to');
    const managers = outgoing('discovers indexers through');
    const cluster = managers.length && lab.groups.find(group => group.manager === managers[0]);
    if (targets.length && !short) name += `, sends to ${describeTargets(targets)}`;
    else if (cluster && !short) name += `, sends to ${groupName(cluster)} (found through its manager)`;
  } else if (component.kind === 'load_balancer') {
    const targets = outgoing('load balances');
    name = targets.length ? `Load balancer for the ${describeTargets(targets)}` : `${at}load balancer`;
    if (!short && incoming('federated search provider').length) name += ' (HQ federated search entry point)';
  } else if (component.kind === 'data_generator') name = `${at}test data generator`;
  else if (component.kind === 'observer_router') name = 'Observer router (connects this page to Splunk)';
  else name = `${component.id.replace(/^p-/, '').split('-').join(' ')} container`;
  return name[0].toUpperCase() + name.slice(1);
}
function kindLabel(kind) {
  return {splunk_enterprise: 'Splunk Enterprise', universal_forwarder: 'Universal forwarder', load_balancer: 'Load balancer',
    data_generator: 'Data generator', observer_router: 'Observer router', container: 'Container'}[kind] || kind;
}
function rolesOf(component) {
  const roles = (component.facts.server_roles || {}).value || [];
  // Old aliases (cluster_master, cluster_slave, license_master) repeat the current names; every
  // lab instance carries kv_store and license_manager, so they say nothing about its role.
  const interesting = roles.filter(role => !['kv_store', 'license_collector', 'license_master', 'license_manager',
    'cluster_master', 'cluster_slave', 'search_peer'].includes(role));
  return interesting.length ? interesting.join(', ') : '';
}

// --- data -------------------------------------------------------------------------
let labTag = null;
let addressRead = false;
async function refresh() {
  try {
    const response = await fetch('/observer/api/lab', {cache: 'no-store', headers: labTag ? {'If-None-Match': labTag} : {}});
    if (response.status === 401) { window.location.assign('/observer/login'); return; }
    if (response.status === 304) return;  // nothing new was recorded: leave the page as it is
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    labTag = response.headers.get('ETag');
    lab = await response.json();
    if (!addressRead) { addressRead = true; readAddress(); }  // before the first render rewrites the address
    document.getElementById('logout').hidden = !lab.login_required;
    if (!layout.tiles.length && !savedLayout) defaultLayout();
    document.getElementById('summary').textContent =
      `${lab.components.length} components, ${lab.components.filter(isWeb).length} with Splunk Web · discovered ${when(lab.checked_at)}`;
    const captureButton = document.getElementById('capture');
    captureButton.disabled = Boolean(lab.capture && lab.capture.running);
    captureButton.textContent = lab.capture && lab.capture.running ? 'Taking previews…' : 'Capture previews';
    render();
  } catch (error) {
    document.getElementById('summary').textContent = `Observer unavailable: ${error.message}`;
  }
}
// Every Splunk Web, as previews (cheap images) with the first one live, grouped by cluster.
function allWebTiles() {
  const ordered = groupsForPicker().flatMap(([, members]) => members).filter(id => isWeb(byId(id)));
  return [...new Set(ordered)].map((id, index) => ({id, live: index === 0}));
}
function defaultLayout() {
  layout = {tiles: allWebTiles(), columns: 4};
}
async function loadLayout() {
  try {
    const result = await api('/observer/api/layout');
    if (result.layout && Array.isArray(result.layout.tiles)) {
      savedLayout = result.layout;
      layout = {tiles: result.layout.tiles.map(tile => ({id: tile.id, live: Boolean(tile.live)})), columns: result.layout.columns || 3};
    }
  } catch (_error) { /* first run: no saved layout */ }
}
const layoutDirty = () => !savedLayout || JSON.stringify({tiles: layout.tiles, columns: layout.columns}) !==
  JSON.stringify({tiles: savedLayout.tiles.map(tile => ({id: tile.id, live: Boolean(tile.live)})), columns: savedLayout.columns || 3});

// --- rendering ----------------------------------------------------------------------
// The wall stays in the page while other tabs show, and its tiles are never moved in the
// document: moving an iframe reloads it, so order comes from CSS and only headers,
// previews, and footers are rebuilt on refresh.
const panes = {wall: h('div', {}), architecture: h('div', {hidden: true}), coverage: h('div', {hidden: true}), checks: h('div', {hidden: true}), inbox: h('div', {hidden: true}), overview: h('div', {hidden: true}), changes: h('div', {hidden: true})};
const wallTop = h('div', {});
const grid = h('div', {class: 'wall'});
const tileNodes = new Map();  // component id -> {node, live}
panes.wall.append(wallTop, grid);
document.getElementById('main').append(panes.wall, panes.architecture, panes.coverage, panes.checks, panes.inbox, panes.overview, panes.changes);

// The focused view and tab are kept in the address, so a reload or a bookmark comes back to them.
function writeAddress() {
  const parts = [tab !== 'wall' ? `tab=${tab}` : '', focused ? `focus=${encodeURIComponent(focused)}` : ''].filter(Boolean);
  const hash = parts.length ? `#${parts.join('&')}` : '';
  if (window.location.hash !== hash) window.history.replaceState(null, '', window.location.pathname + hash);
}
function readAddress() {
  const values = new URLSearchParams(window.location.hash.slice(1));
  if (values.get('tab') in panes) tab = values.get('tab');
  if (values.get('focus') && byId(values.get('focus'))) focused = values.get('focus');
}
// A live tile that is focused stays in the wall's document and is laid over the page.
const focusedInPlace = () => { const entry = focused && tileNodes.get(focused); return Boolean(entry && entry.live && !history); };

// --- lab condition --------------------------------------------------------------------
// One word per component from the server (component.state); a degraded feature that most
// instances share (the lab host's disk) is shown once for the lab, not as yellow on every tile.
const STATE_WORDS = {green: 'health green', yellow: 'health yellow', red: 'health red', unknown: 'health unknown', no_access: 'no observer account',
  stopped: 'stopped', running: 'running', unhealthy: 'unhealthy', shared: 'yellow, lab-wide only'};
const sharedFeatures = () => new Set(((lab && lab.health && lab.health.shared_issues) || []).map(issue => issue.feature));
function ownDegraded(component) {
  const health = ((component.status || {}).splunk_health || {}).value || {};
  const shared = sharedFeatures();
  return Object.entries(health.degraded_features || {}).filter(([feature]) => !shared.has(feature))
    .map(([feature, color]) => ({feature, color, reason: (health.reasons || {})[feature]}));
}
function tileState(component) {
  const state = component.state || 'unknown';
  if ((state === 'yellow' || state === 'red') && !ownDegraded(component).length) return 'shared';
  return state;
}
function ownProblems(component) {
  const own = ownDegraded(component);
  if (!own.length) return null;
  return {text: own.map(item => `${item.feature.split('/').pop()} ${item.color}`).join(', '),
    title: own.map(item => `${item.feature}: ${item.color}${item.reason ? ` — ${item.reason}` : ''}`).join('\n')};
}
function labIssues() {
  const health = (lab && lab.health) || {};
  const host = health.host && health.host.value;
  return (health.shared_issues || []).map(issue => {
    const disk = /iowait/i.test(issue.feature);
    const names = issue.components.map(id => byId(id) ? plainName(byId(id), true) : id);
    return h('div', {class: `lab-issue ${issue.worst}`, role: 'status'}, h('span', {class: `dot ${issue.worst}`, style: 'margin-top:.3rem'}), h('div', {},
      h('strong', {}, `Lab-wide: ${issue.components.length} instances report ${issue.feature} ${issue.worst}`),
      h('div', {class: 'detail'},
        disk ? 'Every container shares the lab host’s one disk and CPUs, so Splunk’s I/O-wait indicator changes on all of them together. ' : '',
        disk && host ? `The host’s I/O wait, averaged over all ${host.cpus} CPUs, was ${host.iowait_percent}% in the last minute (load ${host.load_1m}, ${(host.memory_available / 1073741824).toFixed(1)} GB memory free, checked ${when(health.host.observed_at)}); Splunk also counts single busy CPUs over 3 minutes. ` : '',
        issue.reasons.length ? `Splunk says: ${issue.reasons.join('; ')}. ` : '',
        'Tiles show this as a grey edge instead of yellow. ',
        h('details', {style: 'display:inline'}, h('summary', {style: 'display:inline;cursor:pointer'}, 'Which instances'), ' ', names.join(', ')))));
  });
}
const factWord = value => value === true ? 'met' : value === false ? 'NOT met' : '?';
function clusterStrip() {
  if (!lab.groups.length) return null;
  return h('div', {class: 'strip', 'aria-label': 'Clusters'}, lab.groups.map(group => {
    const s = group.state || {};
    const problems = [];
    if (group.type === 'indexer_cluster') {
      if (s.all_peers_are_up === false) problems.push('a peer is down');
      if (s.replication_factor_met === false) problems.push('replication factor not met');
      if (s.search_factor_met === false) problems.push('search factor not met');
      if (s.all_data_is_searchable === false) problems.push('not all data is searchable');
      if (s.maintenance_mode) problems.push('maintenance mode on');
    } else if (s.service_ready === false) problems.push('cluster not ready');
    if (s.rolling_restart) problems.push('rolling restart in progress');
    const members = group.members.filter(id => id !== group.manager);
    const running = members.filter(id => byId(id) && byId(id).state !== 'stopped').length;
    const drift = group.app_drift || [];
    const tone = problems.length ? 'red' : drift.length ? 'yellow' : 'green';
    return h('div', {class: 'cluster-card'},
      h('div', {class: 'row'}, h('span', {class: `dot ${tone}`}), h('strong', {}, groupName(group))),
      h('div', {class: 'muted'}, group.type === 'indexer_cluster'
        ? `Manager ${group.manager} · ${running}/${members.length} peers running · RF ${factWord(s.replication_factor_met)} · SF ${factWord(s.search_factor_met)}`
        : `Captain ${group.captain || 'unknown'} · ${running}/${members.length} members running`),
      problems.length ? h('div', {style: 'color:var(--bad)'}, problems.join(', ')) : null,
      drift.length ? h('details', {}, h('summary', {}, `${drift.length} app${drift.length === 1 ? '' : 's'} differ between members`),
        h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'App'), members.map(id => h('th', {}, byId(id) ? plainName(byId(id), true) : id)))),
          h('tbody', {}, drift.map(item => h('tr', {}, h('td', {}, item.app), members.map(id => h('td', {}, item.versions[id] || 'not installed'))))))) : null,
      h('div', {class: 'fact-source'}, 'Checked ', stamp(group.checked_at)));
  }));
}
// The wall's sections: a site (HQ, Alpha…), forwarders, or the rest.
function wallSection(component) {
  const site = siteOf(component);
  if (site) return siteName(site);
  const roles = new Set((component.facts.server_roles || {}).value || []);
  if (component.kind === 'universal_forwarder' || roles.has('heavyweight_forwarder') || component.id.split('-')[1] === 'fwd') return 'Forwarders';
  return 'Other';
}
let groupedWall = store.get('wall-grouped') !== '0';
const siteHeads = new Map();

// --- live views that nobody looks at pause themselves ---------------------------------
// A live view is a whole Splunk page running in this browser. One scrolled out of sight for a
// few minutes, or left in a background browser tab, is swapped for its preview until it is seen again.
const PAUSE_OFFSCREEN_MS = 3 * 60 * 1000;
const PAUSE_HIDDEN_MS = 10 * 60 * 1000;
const pausedTiles = new Set();
const lastSeen = new Map();
let hiddenSince = document.hidden ? Date.now() : null;
const visibility = new IntersectionObserver(items => {
  let resume = false;
  for (const item of items) {
    const id = item.target.dataset.id;
    const entry = tileNodes.get(id);
    if (entry && entry.node === item.target) entry.visible = item.isIntersecting;
    if (item.isIntersecting) {
      lastSeen.set(id, Date.now());
      if (pausedTiles.has(id) && !document.hidden) { pausedTiles.delete(id); resume = true; }
    }
  }
  if (resume) render();
});
document.addEventListener('visibilitychange', () => {
  hiddenSince = document.hidden ? Date.now() : null;
  if (document.hidden) return;
  let resume = false;
  for (const id of [...pausedTiles]) if (tileNodes.get(id)?.visible && tab === 'wall') { pausedTiles.delete(id); resume = true; }
  if (resume) render();
  if (!eventsOpen()) refresh();
});
setInterval(() => {
  const now = Date.now();
  let changed = false;
  for (const [id, entry] of tileNodes) {
    if (!entry.live || id === focused) continue;
    if (entry.visible) lastSeen.set(id, now);
    const offScreen = tab === 'wall' && !entry.visible && now - (lastSeen.get(id) || now) > PAUSE_OFFSCREEN_MS;
    const background = hiddenSince && now - hiddenSince > PAUSE_HIDDEN_MS;
    if (offScreen || background) { pausedTiles.add(id); changed = true; }
  }
  if (changed) render();
}, 30000);

// --- status bar ------------------------------------------------------------------------
let liveMark = null;  // the most recently updated Claude session: [id, status, updated_at]
const STATE_ORDER = ['green', 'shared', 'yellow', 'red', 'no_access', 'unknown', 'unhealthy', 'stopped', 'running'];
function renderStatusbar() {
  const bar = document.getElementById('statusbar');
  if (!lab) return;
  const counts = {};
  for (const component of lab.components) { const state = tileState(component); counts[state] = (counts[state] || 0) + 1; }
  const parts = [h('span', {class: 'group'}, h('span', {class: 'label'}, 'Lab'),
    ...STATE_ORDER.filter(state => counts[state]).map(state => h('span', {class: 'group', title: STATE_WORDS[state]}, h('span', {class: `dot ${state === 'shared' ? '' : state}`}), `${counts[state]} ${STATE_WORDS[state].replace('health ', '')}`)))];
  const host = lab.health && lab.health.host;
  if (host) {
    const value = host.value;
    parts.push(h('span', {class: 'group', title: `${host.source}, ${new Date(host.observed_at).toLocaleString()}`},
      h('span', {class: `dot ${value.iowait_percent >= 10 ? 'yellow' : 'green'}`}), h('span', {class: 'label'}, 'Host'),
      `disk wait ${value.iowait_percent}% · load ${value.load_1m}/${value.cpus} CPUs · ${(value.memory_available / 1073741824).toFixed(0)} GB free`));
  }
  const clusterProblems = lab.groups.filter(group => {
    const s = group.state || {};
    return s.rolling_restart || s.maintenance_mode || s.service_ready === false || [s.replication_factor_met, s.search_factor_met, s.all_peers_are_up].includes(false);
  }).length;
  const drift = lab.groups.filter(group => (group.app_drift || []).length).length;
  if (lab.groups.length) parts.push(h('span', {class: 'group'}, h('span', {class: `dot ${clusterProblems ? 'red' : drift ? 'yellow' : 'green'}`}),
    h('span', {class: 'label'}, 'Clusters'), clusterProblems ? `${clusterProblems} need attention` : drift ? `${drift} with app differences` : `${lab.groups.length} healthy`));
  const sessions = Object.entries(lab.view_sessions || {}).filter(([, item]) => item.state !== 'signed_in');
  if (sessions.length) parts.push(h('span', {class: 'group', title: sessions.map(([id, item]) => `${id}: ${item.detail || item.state}`).join('\n')},
    h('span', {class: 'dot signed_out'}), `${sessions.length} view${sessions.length === 1 ? '' : 's'} signed out of Splunk`));
  if (liveMark && ['running', 'waiting_for_approval'].includes(liveMark[1])) parts.push(h('span', {class: 'group'},
    h('span', {class: `dot ${liveMark[1] === 'running' ? 'signed_in' : 'yellow'}`}),
    h('button', {class: 'link', type: 'button', onclick: () => setAssistantOpen(true)}, liveMark[1] === 'running' ? 'Claude is working' : 'Claude waits for your approval')));
  parts.push(h('span', {class: 'spacer'}));
  const capture = lab.capture;
  if (capture) parts.push(h('span', {class: 'muted'}, capture.running ? 'Taking previews…' : ['Previews ', stamp(capture.last_run_at),
    capture.last_taken !== null && capture.last_taken !== undefined ? ` (${capture.last_taken} new, ${capture.last_skipped || 0} unchanged)` : '']));
  parts.push(h('span', {class: 'muted'}, 'Health ', stamp(lab.monitor && lab.monitor.health_at), eventsOpen() ? ' · live updates' : ' · checking every 20 s'));
  bar.replaceChildren(...parts);
  // Counts on the tabs.
  const bad = (counts.red || 0) + (counts.stopped || 0) + (counts.unhealthy || 0);
  tabCount('wall', bad || counts.yellow || 0, bad ? 'bad' : 'warn', bad ? `${bad} red or stopped` : `${counts.yellow || 0} yellow`);
  const waiting = inbox.data ? inbox.data.items.filter(item => ['waiting', 'proposed', 'for_owner'].includes(item.state)).length : 0;
  tabCount('inbox', waiting, 'warn', `${waiting} item(s) waiting`);
}
function tabCount(name, count, tone, title) {
  const button = document.querySelector(`nav button[data-tab="${name}"]`);
  if (!button) return;
  let badge = button.querySelector('.count');
  if (!count) { badge?.remove(); return; }
  if (!badge) { badge = h('span', {class: 'count'}); button.append(badge); }
  badge.className = `count ${tone}`; badge.textContent = String(count); badge.title = title;
}

// --- updates pushed by the observer ------------------------------------------------------
// One event stream says when the lab, the inbox or a Claude session changed; the page then fetches
// only that. If the stream is down, the page falls back to asking on a timer.
let events = null;
let refreshTimer = null;
const eventsOpen = () => Boolean(events && events.readyState === 1);
function scheduleRefresh() { clearTimeout(refreshTimer); refreshTimer = setTimeout(refresh, 250); }
function connectEvents() {
  if (!window.EventSource) return;
  events = new EventSource('/observer/api/events');
  events.addEventListener('lab', scheduleRefresh);
  events.addEventListener('inbox', () => loadInbox());
  events.addEventListener('live', event => {
    try { liveMark = JSON.parse(event.data); } catch (_error) { liveMark = null; }
    followLive();
    renderStatusbar();
  });
  events.addEventListener('open', renderStatusbar);
  events.addEventListener('error', renderStatusbar);
}
async function signInTile(id) {
  const result = await postWithReason(`/observer/api/components/${encodeURIComponent(id)}/signin`, {});
  signedIn.set(id, result.account);
  const frame = tileNodes.get(id) && tileNodes.get(id).node.querySelector('iframe');
  if (frame) await reloadSignedIn(frame, byId(id), '');
  return result.account;
}

// --- theme -------------------------------------------------------------------------------
const THEMES = ['', 'light', 'dark'];
function applyTheme(theme) {
  if (theme) document.documentElement.dataset.theme = theme; else delete document.documentElement.dataset.theme;
  const button = document.getElementById('theme');
  button.textContent = {'': '◐', light: '☀', dark: '☾'}[theme];
  button.title = {'': 'Theme: follows your system. Click for light.', light: 'Theme: light. Click for dark.', dark: 'Theme: dark. Click to follow your system.'}[theme];
}
document.getElementById('theme').addEventListener('click', () => {
  const next = THEMES[(THEMES.indexOf(document.documentElement.dataset.theme || '') + 1) % THEMES.length];
  store.set('theme', next);
  applyTheme(next);
  if (lab) render();  // architecture links take the theme's colours
});
applyTheme(document.documentElement.dataset.theme || '');

function render() {
  if (focused && !byId(focused)) focused = null;
  if (focused && layout.tiles.some(tile => tile.id === focused && tile.live) && !history) tab = 'wall';  // its tile lives in the wall
  writeAddress();
  for (const button of document.querySelectorAll('nav button')) button.setAttribute('aria-selected', String(button.dataset.tab === tab));
  for (const [name, pane] of Object.entries(panes)) pane.hidden = name !== tab;
  renderWall();
  if (tab === 'architecture') { panes.architecture.replaceChildren(renderArchitecture()); requestAnimationFrame(drawArchitectureLinks); }
  if (tab === 'coverage') renderCoverage();
  if (tab === 'checks') renderChecks();
  if (tab === 'inbox') renderInbox();
  if (tab === 'overview') panes.overview.replaceChildren(renderOverview());
  if (tab === 'changes') panes.changes.replaceChildren(renderChanges());
  renderFocus();
  renderDrawer();
  renderStatusbar();
  requestAnimationFrame(layoutFrames);
}

function renderWall() {
  const live = layout.tiles.filter(tile => tile.live).length;
  const wrapper = h('div', {});
  wrapper.append(h('div', {class: 'toolbar'},
    h('button', {type: 'button', 'aria-pressed': String(pickerOpen), onclick: () => { pickerOpen = !pickerOpen; render(); }}, `Choose views (${layout.tiles.length})`),
    h('label', {class: 'row muted'}, 'Columns',
      h('select', {onchange: event => { layout.columns = Number(event.target.value); render(); }},
        [1, 2, 3, 4, 5].map(n => h('option', {value: n, selected: layout.columns === n}, n)))),
    h('button', {type: 'button', 'aria-pressed': String(groupedWall), title: 'Show the wall in sections by site (HQ, Alpha, forwarders…)',
      onclick: () => { groupedWall = !groupedWall; store.set('wall-grouped', groupedWall ? '1' : '0'); render(); }}, 'Group by site'),
    h('button', {type: 'button', title: 'Show every Splunk Web as a preview', onclick: () => {
      const live = new Set(layout.tiles.filter(tile => tile.live).map(tile => tile.id));
      const tiles = allWebTiles().map(tile => ({id: tile.id, live: live.has(tile.id)}));
      const extra = layout.tiles.filter(tile => !tiles.some(item => item.id === tile.id));
      layout.tiles = tiles.concat(extra); render(); }}, `Show all Splunk screens (${lab.components.filter(isWeb).length})`),
    lab.test_account && live ? h('button', {type: 'button', title: `Sign every live view in as ${lab.test_account}, the account Claude tests with`, onclick: async event => {
      event.target.disabled = true;
      try { await signInAll(); } catch (error) { alert(error.message); }
      render(); }}, `Sign in live views as ${lab.test_account}`) : null,
    h('button', {type: 'button', onclick: saveLayout}, layoutDirty() ? 'Save layout' : 'Layout saved'),
    savedLayout ? h('button', {type: 'button', onclick: async () => { await loadLayout(); render(); }, disabled: !layoutDirty()}, 'Restore saved') : null,
    h('span', {class: 'muted'}, savedLayout ? ['Saved ', stamp(savedLayout.saved_at)] : 'Not saved yet'),
  ));
  wrapper.append(renderTimebar());
  if (!history) wrapper.append(...labIssues(), clusterStrip());
  if (history) {
    const changes = history.data.changes;
    wrapper.append(h('div', {class: 'history-note'},
      h('strong', {}, `Showing the lab as recorded at ${new Date(history.time).toLocaleString()}. `),
      'Live views are paused; each tile shows its newest preview at or before that moment and how far before it was taken. ',
      `A preview more than ${Math.round(history.data.missing_capture_after_seconds / 60)} minutes old, or whose file has expired, is marked missing.`,
      h('details', {}, h('summary', {}, `${changes.length} change(s) within 30 minutes of this time`), changesTable(changes, true))));
  }
  if (cachingOff) wrapper.append(h('div', {class: 'notice'}, 'Your browser is downloading Splunk’s files again on every page instead of keeping them. ',
    'That happens when the observer’s certificate is not trusted on this computer: trust cert.pem in Keychain Access (see the README), then reload.'));
  if (live > MAX_LIVE && !history) wrapper.append(h('div', {class: 'notice'}, `${live} live views are open. Each is a full Splunk page in your browser; more than ${MAX_LIVE} may slow it down. Switch some to previews. Live views you have not looked at for a few minutes pause by themselves.`));
  if (pickerOpen) wrapper.append(renderPicker());
  if (!layout.tiles.length) wrapper.append(h('p', {class: 'muted'}, 'No views selected. Use “Choose views” to add components.'));
  wallTop.replaceChildren(wrapper);
  grid.style.setProperty('--columns', layout.columns);
  // Sections by site: headers are their own grid items, ordered with CSS like the tiles.
  const shown = layout.tiles.filter(tile => byId(tile.id));
  const sections = [];
  const sectionOf = new Map();
  for (const tile of shown) {
    const key = groupedWall ? wallSection(byId(tile.id)) : '';
    if (!sectionOf.has(key)) { sectionOf.set(key, sections.length); sections.push({key, ids: []}); }
    sections[sectionOf.get(key)].ids.push(tile.id);
  }
  const orderOf = new Map();
  shown.forEach((tile, index) => orderOf.set(tile.id, groupedWall ? sectionOf.get(wallSection(byId(tile.id))) * 1000 + 1 + index : index));
  const wantedHeads = new Set();
  if (groupedWall) sections.forEach((section, number) => {
    wantedHeads.add(section.key);
    let head = siteHeads.get(section.key);
    if (!head) { head = h('div', {class: 'site-head'}); siteHeads.set(section.key, head); grid.append(head); }
    head.style.order = number * 1000;
    const components = section.ids.map(byId);
    const counts = {};
    for (const component of components) { const state = tileState(component); counts[state] = (counts[state] || 0) + 1; }
    head.replaceChildren(h('h3', {}, section.key), h('span', {class: 'muted'}, `${components.length} view${components.length === 1 ? '' : 's'}`),
      ...Object.entries(counts).map(([state, count]) => h('span', {class: 'row', style: 'gap:.25rem', title: STATE_WORDS[state] || state}, h('span', {class: `dot ${state}`}), String(count))));
  });
  for (const [key, head] of siteHeads) if (!wantedHeads.has(key)) { head.remove(); siteHeads.delete(key); }
  const wanted = new Set();
  layout.tiles.forEach((tile, index) => {
    const component = byId(tile.id);
    if (!component) return;
    wanted.add(tile.id);
    const view = history ? historical(component) : component;
    const live = !history && tile.live && isWeb(component) && !pausedTiles.has(tile.id);
    let entry = tileNodes.get(tile.id);
    if (entry && entry.live !== live) { visibility.unobserve(entry.node); entry.node.remove(); entry = null; }
    if (!entry) {
      entry = {node: h('article', {class: 'tile', draggable: 'true', 'data-id': tile.id}), live, body: null, visible: true};
      wireDrag(entry.node);
      tileNodes.set(tile.id, entry);
      grid.append(entry.node);
      visibility.observe(entry.node);
    }
    entry.node.style.order = orderOf.get(tile.id);
    updateTile(entry, view, tile, index);
  });
  for (const [id, entry] of tileNodes) if (!wanted.has(id)) { visibility.unobserve(entry.node); entry.node.remove(); tileNodes.delete(id); }
  for (const [id, entry] of tileNodes) {
    const inPlace = id === focused && focusedInPlace();
    entry.node.classList.toggle('focused', inPlace);
    entry.node.draggable = !inPlace;
    if (!inPlace) entry.node.removeAttribute('style'), entry.node.style.order = orderOf.get(id);
  }
}

function historical(component) {
  return Object.assign({}, component, {historical: true, status: history.data.components[component.id] || {}});
}
function localInput(date) {
  const pad = n => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}
async function setHistory(date) {
  if (!date) { history = null; render(); return; }
  const now = Date.now();
  const clamped = new Date(Math.min(date.getTime(), now));
  const data = await api(`/observer/api/at?time=${encodeURIComponent(clamped.toISOString())}`);
  history = {time: data.time, data};
  focused = null;
  render();
}
function renderTimebar() {
  const start = lab.history_from ? Date.parse(lab.history_from) : Date.now() - 3600000;
  const end = Date.now();
  const current = history ? Date.parse(history.time) : end;
  const step = minutes => setHistory(new Date(current + minutes * 60000));
  return h('div', {class: 'toolbar timebar'},
    h('span', {class: 'muted'}, 'Time'),
    h('button', {type: 'button', 'aria-pressed': String(!history), onclick: () => setHistory(null)}, 'Now (live)'),
    h('button', {type: 'button', title: '10 minutes earlier', onclick: () => step(-10)}, '−10 min'),
    h('input', {type: 'range', min: start, max: end, step: 60000, value: current, 'aria-label': 'Time to show',
      onchange: event => setHistory(new Date(Number(event.target.value)))}),
    h('button', {type: 'button', title: '10 minutes later', disabled: !history, onclick: () => step(10)}, '+10 min'),
    h('input', {type: 'datetime-local', value: localInput(new Date(current)), 'aria-label': 'Time to show',
      onchange: event => event.target.value && setHistory(new Date(event.target.value))}),
    h('span', {class: 'muted'}, `Recorded since ${new Date(start).toLocaleString()}`));
}

function groupsForPicker() {
  const sections = [];
  const seen = new Set();
  for (const group of lab.groups) {
    const members = group.members.filter(byId);
    members.forEach(id => seen.add(id));
    sections.push([groupName(group), members]);
  }
  const rest = lab.components.filter(item => !seen.has(item.id));
  for (const kind of ['splunk_enterprise', 'universal_forwarder', 'load_balancer', 'data_generator', 'observer_router', 'container']) {
    const members = rest.filter(item => item.kind === kind).map(item => item.id);
    if (members.length) sections.push([{splunk_enterprise: 'Other Splunk servers', universal_forwarder: 'Universal forwarders',
      load_balancer: 'Load balancers', data_generator: 'Test data generators', observer_router: 'Observer', container: 'Other containers'}[kind], members]);
  }
  return sections;
}
function renderPicker() {
  return h('div', {class: 'picker'}, groupsForPicker().map(([title, members]) => h('section', {},
    h('h3', {}, title),
    members.map(id => {
      const component = byId(id);
      const tile = layout.tiles.find(item => item.id === id);
      return h('label', {},
        h('input', {type: 'checkbox', checked: Boolean(tile), onchange: event => {
          if (event.target.checked) layout.tiles.push({id, live: false}); else layout.tiles = layout.tiles.filter(item => item.id !== id);
          render(); }}),
        h('span', {class: 'pick-name'}, component.owner_name || plainName(component),
          h('span', {class: 'muted pick-host'}, component.id, isWeb(component) ? '' : ' · console')), stateBadge(component));
    }))));
}

function wireDrag(node) {
  const indexOf = () => layout.tiles.findIndex(tile => tile.id === node.dataset.id);
  node.addEventListener('dragstart', event => { event.dataTransfer.setData('text/plain', node.dataset.id); node.classList.add('dragging'); });
  node.addEventListener('dragend', () => node.classList.remove('dragging'));
  node.addEventListener('dragover', event => { event.preventDefault(); node.classList.add('drop-target'); });
  node.addEventListener('dragleave', () => node.classList.remove('drop-target'));
  node.addEventListener('drop', event => {
    event.preventDefault(); node.classList.remove('drop-target');
    move(layout.tiles.findIndex(tile => tile.id === event.dataTransfer.getData('text/plain')), indexOf());
  });
}

function updateTile(entry, component, tile, index) {
  const state = component.historical ? '' : tileState(component);
  entry.node.dataset.state = state;
  const short = component.owner_name || (lab.components.length ? plainName(component, true) : component.id);
  const head = h('div', {class: 'tile-head'},
    h('span', {class: 'name', title: `${plainName(component)} (${component.id})`}, short, short !== component.id ? h('small', {}, component.id) : null),
    stateBadge(component), h('span', {class: 'spacer'}),
    isWeb(component) ? h('button', {class: 'small', type: 'button', 'aria-pressed': String(tile.live), disabled: Boolean(history),
      title: history ? 'Return to Now to use live views' : 'Live view or timestamped preview',
      onclick: () => { tile.live = !tile.live; pausedTiles.delete(tile.id); render(); }}, tile.live ? 'Live' : 'Preview') : null,
    h('button', {class: 'small icon', type: 'button', title: isWeb(component) ? 'Focus this view and its screen list' : 'Focus this view', onclick: () => { focused = component.id; render(); }}, '⤢'),
    h('button', {class: 'small icon', type: 'button', title: 'Details and history', onclick: () => openDrawer(component.id)}, 'ⓘ'),
    h('button', {class: 'small icon', type: 'button', title: 'Move earlier', disabled: index === 0, onclick: () => move(index, index - 1)}, '◀'),
    h('button', {class: 'small icon', type: 'button', title: 'Move later', disabled: index === layout.tiles.length - 1, onclick: () => move(index, index + 1)}, '▶'),
    h('button', {class: 'small icon', type: 'button', title: 'Remove from wall', onclick: () => { layout.tiles.splice(index, 1); render(); }}, '✕'));
  // A tile's picture is rebuilt only when what it shows changed: a new preview, or the console once a minute.
  const key = entry.live ? 'live' : tileKey(component, tile);
  let body, foot;
  if (entry.live && entry.body) { body = entry.body; foot = liveFoot(component); }
  else if (entry.key === key && entry.body) { body = entry.body; foot = isWeb(component) && !component.historical ? previewFoot(component) : entry.foot; }
  else [body, foot] = tileContent(component, entry.live, tile);
  entry.key = key; entry.body = body; entry.foot = foot;
  const why = component.historical ? null : ownProblems(component);
  foot.querySelector(".why")?.remove();
  if (why) foot.append(h('span', {class: 'why', title: why.title}, why.text));
  tileAlert(entry, component);
  if (entry.node.firstChild) {
    entry.node.replaceChild(head, entry.node.children[0]);
    if (entry.node.children[1] !== body) entry.node.replaceChild(body, entry.node.children[1]);
    entry.node.replaceChild(foot, entry.node.children[2]);
  } else {
    entry.node.append(head, body, foot);
  }
}
function tileKey(component, tile) {
  if (!isWeb(component)) return `console:${Math.floor(Date.now() / 60000)}`;
  const status = component.status || {};
  return JSON.stringify([component.historical ? (status.preview || {}).id : 'now', (status.preview || {}).id, (status.capture || {}).id,
    pausedTiles.has(tile.id), (status.capture_at_time || {}).missing]);
}
const liveFoot = component => h('div', {class: 'tile-foot'}, `Live · ${component.web_path} · `,
  signedIn.get(component.id) ? `signed in as ${signedIn.get(component.id)}` : 'sign in with your own lab account');
function previewFoot(component) {
  const preview = (component.status || {}).preview;
  const failed = (component.status || {}).capture;
  if (!preview) return h('div', {class: 'tile-foot'}, 'Preview');
  return h('div', {class: 'tile-foot'}, 'Preview ', stamp(preview.observed_at), ` · ${preview.value.page || ''}`,
    failed && failed.value.error ? h('span', {class: 'badge bad', title: failed.value.error}, 'last capture failed') : '');
}
// The Splunk session of a live view, as the proxy saw Splunk Web answer it.
function tileAlert(entry, component) {
  entry.body.querySelector('.tile-alert')?.remove();
  if (!entry.live || component.historical) return;
  const session = (lab.view_sessions || {})[component.id];
  if (!session || !['signed_out', 'refused_changes'].includes(session.state)) return;
  const out = session.state === 'signed_out';
  entry.body.append(h('div', {class: `tile-alert${out ? '' : ' warn'}`, role: 'status'},
    h('span', {title: session.detail || ''}, out ? 'Splunk signed this view out (a restart or an expired session). Its searches fail until you sign in again.'
      : 'Splunk refuses changes from this view (a stale session token). Reading still works.'),
    lab.test_account ? h('button', {class: 'small primary', type: 'button', onclick: async event => {
      event.target.disabled = true;
      try { await signInTile(component.id); } catch (error) { alert(error.message); }
    }}, `Sign in as ${lab.test_account}`) : null,
    h('button', {class: 'small', type: 'button', onclick: () => { const frame = entry.body.querySelector('iframe'); if (frame) frame.src = baseOf(component) + '/en-US/account/logout'; }}, 'Sign in myself')));
}

function tileContent(component, live, tile) {
  const body = h('div', {class: 'tile-body'});
  let foot;
  if (component.historical) {
    const status = component.status;
    const container = status.container;
    if (!isWeb(component)) {
      body.append(h('div', {class: 'empty'}, 'Console output is not recorded. ',
        container ? `Container ${container.value.state}${container.value.health ? `, ${container.value.health}` : ''}, as recorded ${new Date(container.observed_at).toLocaleString()}.` : 'No container state recorded by then.'));
      return [body, h('div', {class: 'tile-foot'}, container ? container.source : 'No record')];
    }
    const gap = status.capture_at_time || {};
    const missing = gap.missing ? h('span', {class: 'badge bad'}, 'missing capture') : null;
    if (status.preview && gap.file_available) {
      body.append(h('img', {src: `/observer/captures/${status.preview.value.file}`, alt: `Preview of ${displayName(component)}`, loading: 'lazy'}));
      foot = h('div', {class: 'tile-foot'}, `Captured ${new Date(status.preview.observed_at).toLocaleTimeString()}, ${Math.round(gap.gap_seconds / 60)} min before the selected time `, missing);
    } else {
      body.append(h('div', {class: 'empty'}, status.preview ? 'The preview from that time has expired (previews are kept for 48 hours).' : 'No preview was captured at or before this time.'));
      foot = h('div', {class: 'tile-foot'}, missing || 'No capture');
    }
    return [body, foot];
  }
  if (!isWeb(component)) {
    const consoleNode = h('div', {class: 'console'}, 'Loading console…');
    body.append(consoleNode);
    foot = h('div', {class: 'tile-foot'}, 'Console: podman logs and stats');
    loadConsole(component.id, consoleNode, foot);
    return [body, foot];
  }
  if (live) {
    body.append(liveFrame(component));
    return [body, liveFoot(component)];
  }
  const preview = (component.status || {}).preview;
  const failed = (component.status || {}).capture;
  const picture = preview ? h('img', {src: `/observer/captures/${preview.value.file}`, alt: `Preview of ${displayName(component)}`, loading: 'lazy'}) : null;
  if (tile && pausedTiles.has(tile.id)) {
    body.append(h('div', {class: 'paused'}, picture, h('div', {},
      h('p', {}, 'Live view paused while you were not looking at it, to spare the browser and Splunk.'),
      h('button', {type: 'button', class: 'primary', onclick: () => { pausedTiles.delete(tile.id); render(); }}, 'Resume live view'))));
  } else if (picture) body.append(picture);
  else body.append(h('div', {class: 'empty'}, failed && failed.value.error ? `Preview failed: ${failed.value.error}` : 'No preview captured yet. Switch to Live, or use “Capture previews”.'));
  return [body, previewFoot(component)];
}

function layoutFrames() {
  const slot = document.querySelector('.focus-slot');
  const tile = document.querySelector('.tile.focused');
  if (slot && tile) {
    const box = slot.getBoundingClientRect();
    Object.assign(tile.style, {top: `${box.top}px`, left: `${box.left}px`, width: `${box.width}px`, height: `${box.height}px`});
  }
  for (const frame of document.querySelectorAll('.tile-body iframe')) {
    const box = frame.parentElement.getBoundingClientRect();
    if (!box.width) continue;
    const scale = Math.min(1, box.width / DESKTOP.width);
    frame.style.width = `${Math.max(DESKTOP.width, box.width)}px`;
    frame.style.height = `${box.height / scale}px`;
    frame.style.transform = scale < 1 ? `scale(${scale})` : '';
  }
}
window.addEventListener('resize', layoutFrames);
new ResizeObserver(layoutFrames).observe(grid);

async function loadConsole(id, node, foot) {
  try {
    const result = await api(`/observer/api/components/${encodeURIComponent(id)}/console`);
    const resources = result.resources ? result.resources.value : null;
    node.textContent = (resources ? `CPU ${resources.cpu_percent || '?'} · memory ${resources.memory || '?'}\n\n` : '') + (result.log || '(no output)');
    node.scrollTop = node.scrollHeight;
    foot.replaceChildren(`${result.source} · checked `, stamp(result.checked_at));
  } catch (error) { node.textContent = `Console unavailable: ${error.message}`; }
}

function move(from, to) {
  if (to < 0 || to >= layout.tiles.length || from === to) return;
  const [tile] = layout.tiles.splice(from, 1);
  layout.tiles.splice(to, 0, tile);
  render();
}
async function saveLayout() {
  const result = await post('/observer/api/layout', {layout: {tiles: layout.tiles, columns: layout.columns}});
  savedLayout = result.layout;
  render();
}

function renderFocus() {
  const existing = document.querySelector('.focus');
  const mode = focusedInPlace() ? 'tile' : history ? 'history' : 'own';
  if (existing && existing.dataset.id === focused && existing.dataset.mode === mode) return;
  existing?.remove();
  const component = focused && byId(focused);
  if (!component) return;
  const live = isWeb(component) && !history;
  const main = h('div', {class: 'focus-main'});
  let frame = null;
  if (mode === 'tile') {
    frame = tileNodes.get(focused).node.querySelector('iframe');
    main.append(screenList(component, frame), h('div', {class: 'focus-slot'}));
  } else {
    const body = tileContent(history ? historical(component) : component, live)[0];
    frame = body.querySelector('iframe');
    if (live) main.append(screenList(component, frame));
    main.append(body);
  }
  const act = work => () => { try { work(focusFrame().contentWindow); } catch (_error) { /* the view is elsewhere */ } };
  document.body.append(h('div', {class: 'focus', 'data-id': component.id, 'data-mode': mode, role: 'dialog', 'aria-label': `Focused view of ${displayName(component)}`},
    h('div', {class: 'row'}, h('strong', {}, displayName(component)), stateBadge(component),
      live ? h('button', {type: 'button', class: 'small', title: 'Back in this view', onclick: act(view => view.history.back())}, '←') : null,
      live ? h('button', {type: 'button', class: 'small', title: 'Reload this view', onclick: act(view => view.location.reload())}, '⟳') : null,
      live ? h('span', {class: 'muted view-path', id: 'view-path', title: 'Where this view is now'}, component.web_path) : h('span', {class: 'muted'}, component.web_path || ''),
      h('span', {style: 'flex:1'}),
      live ? h('span', {class: 'muted', id: 'view-account', style: 'font-size:.8rem'}, signedIn.get(component.id) ? `Signed in as ${signedIn.get(component.id)}` : '') : null,
      live ? h('button', {type: 'button', title: 'Sign this view in as the account Claude tests with, so you see the same session', onclick: async event => {
        event.target.disabled = true;
        try { await signInView(component.id, ''); } catch (error) { alert(error.message); }
        event.target.disabled = false;
      }}, 'Use test account') : null,
      isWeb(component) ? h('a', {id: 'view-open', href: baseOf(component) + HOME, target: '_blank', rel: 'noopener'}, 'Open in a new tab') : null,
      h('button', {type: 'button', onclick: () => openDrawer(component.id)}, 'Details'),
      h('button', {type: 'button', onclick: () => { focused = null; render(); }}, 'Close (Esc)')),
    main));
  updateViewPath();
}
// Splunk changes screens without loading a new page, so the shown address is read from the view itself.
function updateViewPath() {
  const label = document.getElementById('view-path');
  const frame = focusFrame();
  const component = focused && byId(focused);
  if (!label || !frame || !component) return;
  const path = framePath(frame, component);
  if (!path) return;
  if (label.textContent !== path) { label.textContent = path; label.title = `This view is at ${baseOf(component)}${path}`; }
  const open = document.getElementById('view-open');
  if (open) open.href = baseOf(component) + path;
  if (worthKeeping(path)) store.set(`screen:${component.id}`, path);
}
setInterval(updateViewPath, 1000);

function screenList(component, frame) {
  const panel = h('div', {class: 'screens', 'aria-label': 'Screens'}, h('p', {class: 'muted'}, 'Loading screens…'));
  api(`/observer/api/components/${encodeURIComponent(component.id)}/screens`).then(result => {
    const filter = h('input', {type: 'search', placeholder: `Filter ${result.screens.length} screens`, 'aria-label': 'Filter screens'});
    const list = h('div', {});
    const base = component.web_path.replace(/\/$/, '');
    const draw = () => {
      const term = filter.value.trim().toLowerCase();
      const groups = new Map();
      for (const screen of result.screens) {
        const text = `${screen.app_label} ${screen.group || ''} ${screen.label}`.toLowerCase();
        if (term && !text.includes(term)) continue;
        const key = `${screen.app_label}${screen.app_version ? ` ${screen.app_version}` : ''}`;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(screen);
      }
      list.replaceChildren(...[...groups].map(([title, screens]) => h('section', {}, h('h4', {}, title),
        screens.map(screen => h('button', {class: 'screen', type: 'button', title: `${screen.path} · ${screen.source}`,
          'aria-current': String(frame.dataset.screen === screen.path),
          onclick: () => { frame.dataset.screen = screen.path; frame.src = base + screen.path; draw(); }},
          screen.group ? `${screen.group} › ${screen.label}` : screen.label)))));
    };
    filter.addEventListener('input', draw);
    draw();
    panel.replaceChildren(filter, list, h('p', {class: 'muted', style: 'font-size:.75rem'},
      'From the installed apps’ navigation menus and Splunk’s built-in pages, checked ', stamp(result.checked_at), '.'));
  }).catch(error => panel.replaceChildren(h('p', {class: 'notice'}, `Screens unavailable: ${error.message}`)));
  return panel;
}
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  if (drawer) { drawer = null; render(); } else if (focused) { focused = null; render(); }
});

// --- coverage ----------------------------------------------------------------------
// Each app's screens and features, read from its source at the version installed, against
// the cases tested. A pass or fail links to the run and steps that show it.
const coverage = {data: null, app: null, kind: '', loading: false, error: null, editing: null};
const CASE_HELP = {normal: 'Works with normal data', empty: 'No data yet', incorrect: 'Bad or unexpected input',
  permission: 'A role without access', error: 'A dependency failing', recovery: 'Back to normal after an error'};
async function loadCoverage() {
  coverage.loading = true; renderCoverage();
  try { coverage.data = await api('/observer/api/coverage'); coverage.error = null; }
  catch (error) { coverage.error = error.message; }
  coverage.loading = false;
  if (coverage.data && !coverage.data.apps.some(app => app.app === coverage.app)) coverage.app = coverage.data.apps[0]?.app || null;
  if (tab === 'coverage') renderCoverage();
}
const markState = mark => !mark || mark.status === 'untested' ? 'untested' : mark.status === 'tested' ? mark.verdict : mark.status;
function versionLine(item, source) {
  return h('tr', {}, h('td', {}, byId(item.component) ? plainName(byId(item.component)) : item.component),
    h('td', {class: 'muted'}, item.component), h('td', {}, `${item.version || '?'}${item.build ? ` build ${item.build}` : ''}`),
    h('td', {}, item.matches_source ? h('span', {class: 'badge ok'}, 'matches source') : h('span', {class: 'badge warn'}, `differs from ${source.version}${source.build ? ` build ${source.build}` : ''}`),
      item.disabled ? h('span', {class: 'badge bad', style: 'margin-left:.3rem'}, 'disabled') : null));
}
function versionsCard(app) {
  const source = app.source;
  const mismatched = app.installed.filter(item => !item.matches_source).length;
  return h('div', {class: 'cov-versions'},
    h('div', {class: 'card'}, h('h3', {}, 'Source'),
      h('div', {}, `${source.version || '?'}${source.build ? ` build ${source.build}` : ''} at `, h('code', {}, source.ref), ' (', h('code', {}, source.commit), ')'),
      h('div', {class: 'muted'}, app.source_reason),
      h('div', {class: 'fact-source'}, `${app.repo} · ${app.path}`),
      app.default_branch.ref !== source.ref ? h('div', {class: 'muted', style: 'margin-top:.3rem'}, `Default branch ${app.default_branch.ref}: ${app.default_branch.version || '?'}${app.default_branch.build ? ` build ${app.default_branch.build}` : ''}`) : null,
      app.working_tree_changes ? h('div', {class: 'notice', style: 'margin:.4rem 0 0'}, 'The checkout has uncommitted changes in this app; the inventory uses the committed ref.') : null),
    h('div', {class: 'card'}, h('h3', {}, `Installed on ${app.installed.length} component(s)`),
      mismatched ? h('div', {class: 'notice'}, `${mismatched} component(s) run a different version or build than the source shown.`) : null,
      app.installed.length ? h('table', {}, h('tbody', {}, app.installed.map(item => versionLine(item, source)))) : h('div', {class: 'muted'}, 'Not installed on any discovered component.')));
}
function caseButton(app, item, kase) {
  const mark = item.cases[kase];
  const state = markState(mark);
  const label = {pass: 'pass', fail: 'fail', unverified: 'unverified', 'n/a': 'n/a', untested: '—'}[state];
  const title = mark ? `${state} · ${mark.by} · ${new Date(mark.at).toLocaleString()}${mark.note ? `\n${mark.note}` : ''}${mark.run_id ? `\nRun ${mark.run_id}${mark.evidence.length ? `, steps ${mark.evidence.map(seq => `#${seq}`).join(', ')}` : ''}` : ''}`
    : `${CASE_HELP[kase]}: untested`;
  return h('button', {type: 'button', class: state === 'n/a' ? 'na' : state, title, 'aria-label': `${item.label}, ${kase}: ${state}`,
    onclick: () => { coverage.editing = {app: app.app, item, kase}; renderCoverage(); }}, label);
}
function coverageEditor() {
  const {app, item, kase} = coverage.editing;
  const mark = item.cases[kase];
  const status = h('select', {'aria-label': 'Result'}, ['untested', 'unverified', 'n/a'].map(value => h('option', {value, selected: markState(mark) === value}, value)));
  const note = h('textarea', {rows: 3, placeholder: 'What you checked (optional)'}, '');
  return h('div', {class: 'drawer', role: 'dialog', 'aria-label': 'Coverage mark'},
    h('div', {class: 'row'}, h('h2', {style: 'flex:1;margin:0'}, item.label), h('button', {type: 'button', onclick: () => { coverage.editing = null; renderCoverage(); }}, 'Close')),
    h('p', {class: 'muted'}, `${item.kind} · ${kase}: ${CASE_HELP[kase]} · `, h('code', {}, item.source), item.also?.length ? ` (also ${item.also.join(', ')})` : ''),
    mark ? h('div', {class: 'card', style: 'margin-bottom:.7rem'}, h('div', {class: 'row'}, h('strong', {}, markState(mark)), h('span', {class: 'muted'}, `by ${mark.by}`), stamp(mark.at)),
      mark.note ? h('div', {}, mark.note) : null,
      mark.run_id ? h('div', {class: 'muted'}, 'Run ', h('a', {href: '#', onclick: event => { event.preventDefault(); setAssistantOpen(true); selectRun(mark.run_id); }}, mark.run_id),
        mark.evidence.length ? `, steps ${mark.evidence.map(seq => `#${seq}`).join(', ')}` : '') : null) : null,
    h('div', {class: 'cov-form'}, h('label', {}, 'Mark as ', status), note,
      h('div', {class: 'muted', style: 'font-size:.78rem'}, 'Pass and fail come from a test run with evidence (ask Claude to test it). Here you can mark a case not applicable, seen but unverified, or untested again.'),
      h('div', {class: 'row'}, h('button', {class: 'primary', type: 'button', onclick: async () => {
        try { await post('/observer/api/coverage/marks', {app, item: item.id, case: kase, status: status.value, note: note.value}); coverage.editing = null; await loadCoverage(); }
        catch (error) { coverage.error = error.message; renderCoverage(); }
      }}, 'Save'))));
}
// Checks: what an app shows against an independent reading, run by the observer without an AI model.
const checks = {data: null, loading: false, error: null, timer: null, only: ''};
async function loadChecks() {
  clearTimeout(checks.timer);
  checks.loading = !checks.data;
  try { checks.data = await api('/observer/api/checks'); checks.error = null; }
  catch (error) { checks.error = error.message; }
  checks.loading = false;
  if (tab !== 'checks') return;
  renderChecks();
  if (checks.data && checks.data.status.running) checks.timer = setTimeout(loadChecks, 2000);
}
async function runChecks(ids) {
  try { await post('/observer/api/checks/run', ids ? {ids} : {}); checks.error = null; }
  catch (error) { checks.error = error.message; }
  loadChecks();
}
async function acceptCheck(check, remove) {
  const reason = remove ? '' : prompt(`Why does “${check.title}” stay failing? It will show as a known failure until its finding changes.`);
  if (!remove && !(reason || '').trim()) return;
  try { await post('/observer/api/checks/accept', remove ? {id: check.id, remove: true} : {id: check.id, reason}); checks.error = null; }
  catch (error) { checks.error = error.message; }
  loadChecks();
}
function readingText(reading) {
  if (!reading) return null;
  if (reading.page) return h('details', {}, h('summary', {}, reading.what || 'reading'),
    h('code', {class: 'fact-source', style: 'white-space:pre-wrap;word-break:break-word'}, `page on ${reading.page.component}, read in a headless browser: ${reading.page.path}\nfinds: ${reading.page.find.join('  ·  ')}`),
    h('div', {}, h('button', {class: 'small', type: 'button', title: 'Open this page, with these filters, in your own view', onclick: () => showScreen(reading.page.component, reading.page.path)}, 'Open this page')));
  const how = reading.search ? `search on ${(reading.search.components || [reading.search.component]).join(', ')}${reading.search.app ? ` in ${reading.search.app}` : ''}: ${reading.search.query}`
    : reading.installed ? `installed version of ${reading.installed} on every component`
    : reading.image ? `container image tag of ${reading.image.join(', ')}` : `fixed value ${JSON.stringify(reading.value)}`;
  return h('details', {}, h('summary', {}, reading.what || 'reading'), h('code', {class: 'fact-source', style: 'white-space:pre-wrap;word-break:break-word'}, how));
}
// The milestone: every inventoried feature of every app, by the state of its cases. A gap means no full-coverage claim.
function renderMilestone() {
  if (!coverage.data && !coverage.loading && !coverage.error) loadCoverage().then(() => { if (tab === 'checks') renderChecks(); });
  if (!coverage.data) return h('div', {class: 'muted'}, coverage.error || 'Reading the coverage map…');
  const keys = ['pass', 'fail', 'unverified', 'untested', 'n/a'];
  const total = Object.fromEntries(keys.map(key => [key, 0]));
  const rows = coverage.data.apps.map(app => {
    for (const key of keys) total[key] += app.counts[key] || 0;
    return h('tr', {}, h('td', {}, app.label), h('td', {}, String(app.items.length)), keys.map(key => h('td', {}, String(app.counts[key] || 0))));
  });
  const gaps = total.untested + total.unverified;
  const cases = keys.reduce((sum, key) => sum + total[key], 0);
  return h('details', {class: 'card', open: true}, h('summary', {}, h('strong', {}, 'Milestone coverage '),
      gaps || total.fail || !cases ? h('span', {class: 'badge warn'}, 'not complete') : h('span', {class: 'badge ok'}, 'complete')),
    h('p', {class: 'muted'}, !cases ? 'No app sources are configured, so nothing is inventoried.'
      : gaps ? `Full coverage cannot be claimed: of ${cases} cases, ${total.untested} are untested and ${total.unverified} unverified${total.fail ? `, and ${total.fail} fail` : ''}.`
      : total.fail ? `Every case has a result, and ${total.fail} fail.` : 'Every inventoried case has passed or is marked n/a.'),
    h('table', {}, h('thead', {}, h('tr', {}, ['App', 'Features and screens', ...keys].map(text => h('th', {}, text)))), h('tbody', {}, rows)));
}
function renderChecks() {
  const pane = panes.checks;
  if (!checks.data && !checks.loading && !checks.error) { loadChecks(); }
  const data = checks.data;
  const running = Boolean(data && data.status.running);
  const parts = [h('p', {class: 'muted'}, 'Each check compares what an app shows with an independent reading of the same fact. The observer runs them itself',
    data ? ` as ${data.account}` : '', ', read-only and without an AI model, only when you start them here. A reading that cannot be taken leaves the check unverified, never passed. ',
    h('button', {class: 'small primary', type: 'button', disabled: running || !data, onclick: () => runChecks()}, running ? 'Running…' : 'Run all now'))];
  if (checks.error) parts.push(h('div', {class: 'notice'}, checks.error));
  if (data) {
    for (const problem of data.problems) parts.push(h('div', {class: 'notice'}, `Check definition skipped: ${problem}`));
    const state = check => check.accepted ? 'known' : check.last ? check.last.result : 'not run';
    const counts = {pass: 0, fail: 0, known: 0, unverified: 0, 'not run': 0};
    for (const check of data.checks) counts[state(check)] += 1;
    const tone = {pass: 'ok', fail: 'bad', known: 'warn', unverified: 'warn', 'not run': ''};
    const label = {known: 'known failure'};
    parts.push(h('div', {class: 'row', style: 'gap:.4rem;flex-wrap:wrap;margin:.4rem 0'}, ['', 'fail', 'known', 'unverified', 'pass', 'not run'].filter(name => name !== 'known' || counts.known).map(name =>
      h('button', {class: 'small', type: 'button', 'aria-pressed': String(checks.only === name), onclick: () => { checks.only = name; renderChecks(); }},
        name ? `${label[name] || name} ${counts[name]}` : `All ${data.checks.length}`))));
    if (data.checks.some(check => check.last && check.last.result === 'unverified' && /Unable to find saved search|insufficient permission|not authorized|HTTP 40[34]/i.test(check.last.detail)))
      parts.push(h('div', {class: 'notice'}, `Some checks are unverified because ${data.account} cannot see an app’s saved searches or lookups. Give that account the app’s read-only role (./observer.sh app-roles in the lab checkout), then run them again.`));
    const newFailures = data.checks.filter(check => !check.accepted && check.last && check.last.result === 'fail' && check.last.was && check.last.since === check.last.at);
    if (newFailures.length) parts.push(h('div', {class: 'notice'}, `New failure${newFailures.length > 1 ? 's' : ''}: ${newFailures.map(check => check.title).join('; ')}`));
    parts.push(renderMilestone());
    const tickets = new Map();
    for (const check of data.checks) {
      if (checks.only && state(check) !== checks.only) continue;
      const key = check.ticket ? `Issue #${check.ticket}` : 'Other';
      tickets.set(key, [...(tickets.get(key) || []), check]);
    }
    for (const [name, group] of [...tickets].sort((a, b) => a[0].localeCompare(b[0], undefined, {numeric: true}))) {
      parts.push(h('h3', {}, name, ' ', h('span', {class: 'muted', style: 'font-weight:normal'}, `${group.filter(check => state(check) === 'pass').length} of ${group.length} passing`)));
      parts.push(h('table', {}, h('thead', {}, h('tr', {}, ['Check', 'Result', 'What was found', 'Checked', ''].map(text => h('th', {}, text)))),
        h('tbody', {}, group.map(check => h('tr', {},
          h('td', {}, h('div', {}, check.title), h('div', {class: 'muted'}, check.id, check.app ? ` · ${check.app}` : ''), readingText(check.shown), readingText(check.expected)),
          h('td', {}, h('span', {class: `badge ${tone[state(check)]}`}, label[state(check)] || state(check)),
            check.accepted ? h('div', {class: 'muted'}, `You accepted this ${stamp(check.accepted.at)}: ${check.accepted.reason}`) : null,
            !check.accepted && check.last && check.last.result === 'fail' && check.last.was && check.last.since === check.last.at ? h('span', {class: 'badge bad', style: 'margin-left:.3rem', title: `Was ${check.last.was} before`}, 'new failure') : null,
            check.last && check.last.since !== check.last.at ? h('div', {class: 'muted'}, 'since ', stamp(check.last.since)) : null),
          h('td', {style: 'word-break:break-word'}, check.last ? check.last.detail : ''),
          h('td', {}, check.last ? [stamp(check.last.at), ' ', h('a', {href: '#', title: 'Open the run that holds these readings',
            onclick: event => { event.preventDefault(); setAssistantOpen(true); selectRun(check.last.run_id); }}, `steps ${check.last.steps.map(seq => `#${seq}`).join(', ') || `#${check.last.step}`}`)] : ''),
          h('td', {}, h('button', {class: 'small', type: 'button', disabled: running, onclick: () => runChecks([check.id])}, 'Run'),
            check.accepted ? h('button', {class: 'small', type: 'button', style: 'margin-top:.3rem', onclick: () => acceptCheck(check, true)}, 'Undo accept')
              : check.last && check.last.result === 'fail' ? h('button', {class: 'small', type: 'button', style: 'margin-top:.3rem', title: 'You know about this failure and why it stays', onclick: () => acceptCheck(check)}, 'Accept as known') : null))))));
    }
    if (!data.checks.length) parts.push(h('div', {class: 'notice'}, 'No checks are defined.'));
  } else if (checks.loading) parts.push(h('div', {class: 'muted'}, 'Loading…'));
  pane.replaceChildren(...parts);
}

function renderCoverage() {
  const pane = panes.coverage;
  const parts = [h('p', {class: 'muted'}, 'Each app’s screens and features, read from its source at the version installed in the lab, against six cases. Pass and fail come from test runs and link to the steps that show them. ',
    coverage.data ? ['Checked ', stamp(coverage.data.checked_at), ' · '] : null,
    h('button', {class: 'small', type: 'button', disabled: coverage.loading, onclick: loadCoverage}, coverage.loading ? 'Reading source…' : 'Refresh'))];
  if (!coverage.data && !coverage.loading && !coverage.error) { loadCoverage(); return; }
  if (coverage.error) parts.push(h('div', {class: 'notice'}, coverage.error));
  const data = coverage.data;
  if (data) {
    for (const failure of data.errors) parts.push(h('div', {class: 'notice'}, `${failure.app}: ${failure.error}`));
    if (!data.apps.length && !data.errors.length) parts.push(h('div', {class: 'notice'}, `No app sources are configured. List them in ${data.config}.`));
    parts.push(h('div', {class: 'cov-apps', role: 'tablist'}, data.apps.map(app => h('button', {type: 'button', role: 'tab', 'aria-selected': String(app.app === coverage.app), 'aria-pressed': String(app.app === coverage.app),
      onclick: () => { coverage.app = app.app; renderCoverage(); }}, `${app.label} `, h('span', {class: 'muted'}, `${app.counts.pass + app.counts.fail}/${app.items.length * app.cases.length}`)))));
    const app = data.apps.find(item => item.app === coverage.app);
    if (app) {
      parts.push(versionsCard(app));
      const total = app.items.length * app.cases.length;
      parts.push(h('div', {class: 'row', style: 'margin-bottom:.5rem'},
        h('span', {class: 'badge ok'}, `${app.counts.pass} pass`), h('span', {class: 'badge bad'}, `${app.counts.fail} fail`),
        h('span', {class: 'badge warn'}, `${app.counts.unverified} unverified`), h('span', {class: 'badge'}, `${app.counts['n/a']} n/a`),
        h('span', {class: 'muted'}, `${app.counts.untested} of ${total} untested`), h('span', {style: 'flex:1'}),
        h('label', {class: 'muted'}, 'Show ', h('select', {onchange: event => { coverage.kind = event.target.value; renderCoverage(); }},
          h('option', {value: ''}, 'everything'), [...new Set(app.items.map(item => item.kind))].map(kind => h('option', {value: kind, selected: coverage.kind === kind}, kind))))));
      const ordered = coverage.kind ? app.items : app.items.filter(item => !item.parent || !app.items.some(other => other.id === item.parent))
        .flatMap(item => [item, ...app.items.filter(child => child.parent === item.id)]);
      const items = ordered.filter(item => !coverage.kind || item.kind === coverage.kind);
      parts.push(h('table', {class: 'cov-grid'}, h('thead', {}, h('tr', {}, h('th', {}, 'Feature or screen'), app.cases.map(kase => h('th', {title: CASE_HELP[kase], style: 'text-align:center'}, kase)))),
        h('tbody', {}, items.map(item => h('tr', {class: item.parent && !coverage.kind ? 'child' : ''},
          h('td', {}, h('div', {class: 'kind'}, item.kind), h('div', {}, item.label), h('div', {class: 'fact-source'}, item.source, item.detail ? ` · ${item.detail}` : '')),
          app.cases.map(kase => h('td', {class: 'case'}, caseButton(app, item, kase))))))));
    }
  }
  if (coverage.editing) parts.push(coverageEditor());
  pane.replaceChildren(...parts);
}

// --- architecture ------------------------------------------------------------------
// Rows are sites, columns are tiers. Everything comes from discovery; links are drawn
// over the laid-out boxes once the browser has placed them.
const LINKS = {
  data: {color: '--arch-data', dash: '', label: 'Sends data to'},
  federated: {color: '--arch-federated', dash: '7 5', label: 'Federated search'},
  balances: {color: '--arch-balances', dash: '', label: 'Load balances'},
  searches: {color: '--arch-searches', dash: '2 4', label: 'Searches (cluster search head role, same site)'},
  deploys: {color: '--arch-deploys', dash: '2 4', label: 'Deploys apps to (deployer, same site)'},
};
// Link colours are theme tokens; SVG attributes need the resolved colour.
const colorOf = style => getComputedStyle(document.documentElement).getPropertyValue(style.color).trim() || '#888';
function tierOf(component) {
  const roles = new Set((component.facts.server_roles || {}).value || []);
  if (['universal_forwarder', 'data_generator'].includes(component.kind) || roles.has('heavyweight_forwarder')) return 'sources';
  if (component.kind === 'load_balancer' || roles.has('shc_member') || roles.has('shc_captain') || roles.has('shc_deployer')) return 'search';
  if (roles.has('search_head') && !roles.has('indexer') && !roles.has('cluster_manager')) return 'search';
  if (component.kind === 'splunk_enterprise') return roles.has('search_head') && roles.has('indexer') ? 'search' : 'indexing';
  return 'sources';
}
function rowOf(component) {
  if (['observer_router', 'container'].includes(component.kind)) return 'observer';
  return siteOf(component) || 'fleet';
}
function renderArchitecture() {
  const wrapper = h('div', {});
  wrapper.append(h('p', {class: 'muted'}, 'Drawn from discovery (', stamp(lab.checked_at), '): Splunk roles and clusters from each splunkd, load balancer backends from HAProxy, forwarder outputs from btool, and federated providers from the HQ search heads. Click a box to open its live screen; ⓘ opens its details and history. Point at a box to trace what it connects to.'));
  wrapper.append(h('div', {class: 'legend'}, Object.values(LINKS).map(link => h('span', {},
    svgLine(link), link.label))));
  const rows = [];
  const order = ['hq', 'alpha', 'bravo', 'mgmt'];
  const seen = new Set(lab.components.map(rowOf));
  for (const key of [...order.filter(key => seen.has(key)), ...[...seen].filter(key => !order.includes(key) && !['fleet', 'observer'].includes(key)).sort(), 'fleet', 'observer']) {
    if (seen.has(key)) rows.push(key);
  }
  const rowTitle = key => key === 'fleet' ? ['Forwarder fleet', 'Shared, one per Splunk version'] : key === 'observer' ? ['Observer', 'This interface'] :
    [siteName(key), {hq: 'Headquarters site', alpha: 'Spoke site', bravo: 'Spoke site', mgmt: 'Management'}[key] || 'Site'];
  const grid = h('div', {class: 'arch'});
  grid.append(h('div', {}), ...['Data sources', 'Indexing', 'Search'].map(text => h('div', {class: 'arch-head'}, text)));
  const groupedIds = new Set(lab.groups.flatMap(group => group.members));
  for (const key of rows) {
    const members = lab.components.filter(component => rowOf(component) === key);
    const [title, subtitle] = rowTitle(key);
    grid.append(h('div', {class: 'arch-row-line'}), h('div', {class: 'arch-site'}, title, h('small', {}, subtitle)));
    for (const tier of ['sources', 'indexing', 'search']) {
      const cell = h('div', {class: 'arch-cell'});
      const inTier = members.filter(component => tierOf(component) === tier);
      for (const group of lab.groups) {
        const groupMembers = group.members.filter(id => byId(id) && inTier.some(component => component.id === id));
        if (!groupMembers.length) continue;
        const ordered = [...groupMembers].sort((a, b) => (a === group.manager ? -1 : b === group.manager ? 1 : a.localeCompare(b)));
        cell.append(h('div', {class: 'cluster', 'data-group': group.id}, h('div', {class: 'cluster-title'}, clusterTitle(group)),
          h('div', {class: 'cluster-members'}, ordered.map(id => archNode(byId(id), true)))));
      }
      const loose = inTier.filter(component => !groupedIds.has(component.id))
        .sort((a, b) => a.kind.localeCompare(b.kind) || a.id.localeCompare(b.id, undefined, {numeric: true}));
      if (key === 'fleet' && loose.length > 3) cell.append(h('div', {class: 'cluster-members'}, loose.map(component => archNode(component, true))));
      else loose.forEach(component => cell.append(archNode(component, false)));
      grid.append(cell);
    }
  }
  const links = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  links.setAttribute('class', 'arch-links');
  grid.append(links);
  wrapper.append(h('div', {class: 'arch-scroll'}, grid));
  return wrapper;
}
function svgLine(link) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', '28'); svg.setAttribute('height', '8');
  const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
  Object.entries({x1: 1, y1: 4, x2: 27, y2: 4, stroke: colorOf(link), 'stroke-width': 2, 'stroke-dasharray': link.dash}).forEach(([k, v]) => line.setAttribute(k, v));
  svg.append(line);
  return svg;
}
// A box opens the component's live screen on the wall: Splunk Web where it has one, its console otherwise.
function archNode(component, compact) {
  const version = (component.facts.splunk_version || {}).value;
  const opens = isWeb(component) ? 'Open its live Splunk screen' : 'Open its live view';
  const node = h('div', {class: `node${compact ? ' compact' : ''}`, 'data-node': component.id},
    h('button', {class: 'node-open', type: 'button', title: `${plainName(component)} (${component.id}). ${opens}.`, onclick: () => showScreen(component.id)},
      component.owner_name || plainName(component, true), h('span', {class: 'node-host'}, component.id, version ? h('span', {class: 'node-version'}, version) : null), stateBadge(component)),
    h('button', {class: 'node-info', type: 'button', title: 'Details and history', 'aria-label': `Details and history of ${component.id}`, onclick: () => openDrawer(component.id)}, 'ⓘ'));
  node.addEventListener('mouseenter', () => traceLinks(`node:${component.id}`));
  node.addEventListener('focusin', () => traceLinks(`node:${component.id}`));
  node.addEventListener('mouseleave', () => traceLinks(null));
  node.addEventListener('focusout', () => traceLinks(null));
  return node;
}
// A cluster's title opens the screen that shows the cluster itself: indexer clustering on its
// manager, or search head clustering on one of its members.
function clusterTitle(group) {
  const indexers = group.type === 'indexer_cluster';
  const target = indexers ? group.manager : [group.captain, ...group.members].find(id => byId(id) && isWeb(byId(id)));
  if (!target || !byId(target) || !isWeb(byId(target))) return groupName(group);
  const path = indexers ? '/en-US/manager/system/clustering' : '/en-US/manager/system/search_head_clustering';
  return h('button', {type: 'button', title: `Open ${indexers ? 'Indexer clustering' : 'Search head clustering'} on ${target}`, onclick: () => showScreen(target, path)}, groupName(group));
}
// Pointing at a box keeps its links and the boxes at their other ends, and fades the rest.
function traceLinks(key) {
  const grid = panes.architecture.querySelector('.arch');
  if (!grid) return;
  grid.querySelectorAll('.linked').forEach(item => item.classList.remove('linked'));
  grid.classList.toggle('tracing', Boolean(key));
  if (!key) return;
  const id = key.slice(5);
  const group = lab.groups.find(item => item.members.includes(id));
  const own = new Set([key, group ? `group:${group.id}` : key]);
  const find = name => name.startsWith('group:') ? grid.querySelector(`[data-group="${CSS.escape(name.slice(6))}"]`) : grid.querySelector(`[data-node="${CSS.escape(name.slice(5))}"]`);
  find(key)?.classList.add('linked');
  for (const path of grid.querySelectorAll('.arch-links path[data-from]')) {
    if (!own.has(path.dataset.from) && !own.has(path.dataset.to)) continue;
    path.classList.add('linked');
    find(path.dataset.from)?.classList.add('linked');
    find(path.dataset.to)?.classList.add('linked');
  }
}
// Links between boxes: one line per pair of drawn boxes, so a forwarder sending to every
// member of a cluster gets a single line to the cluster.
function architectureLinks() {
  const boxFor = id => {
    const group = lab.groups.find(item => item.members.includes(id) && (item.type === 'search_head_cluster' || id !== item.manager));
    return group ? `group:${group.id}` : `node:${id}`;
  };
  const links = new Map();
  const add = (from, to, type) => { if (from !== to) links.set(`${from}|${to}|${type}`, {from, to, type}); };
  for (const rel of lab.relationships) {
    if (rel.type === 'sends data to') add(`node:${rel.from}`, boxFor(rel.to), 'data');
    else if (rel.type === 'discovers indexers through') {
      const cluster = lab.groups.find(group => group.manager === rel.to);
      add(`node:${rel.from}`, cluster ? `group:${cluster.id}` : `node:${rel.to}`, 'data');
    } else if (rel.type === 'federated search provider') add(boxFor(rel.from), boxFor(rel.to), 'federated');
    else if (rel.type === 'load balances') add(`node:${rel.from}`, boxFor(rel.to), 'balances');
  }
  for (const shc of lab.groups.filter(group => group.type === 'search_head_cluster')) {
    const searchesCluster = shc.members.some(id => ((byId(id) || {facts: {}}).facts.server_roles || {value: []}).value.includes('cluster_search_head'));
    const indexers = lab.groups.find(group => group.type === 'indexer_cluster' && group.label === shc.label);
    if (searchesCluster && indexers) add(`group:${shc.id}`, `group:${indexers.id}`, 'searches');
    const deployer = lab.components.find(component => ((component.facts.server_roles || {}).value || []).includes('shc_deployer') && siteOf(component) === shc.label);
    if (deployer) add(`node:${deployer.id}`, `group:${shc.id}`, 'deploys');
  }
  return [...links.values()];
}
function drawArchitectureLinks() {
  const grid = panes.architecture.querySelector('.arch');
  const svg = grid && grid.querySelector('.arch-links');
  if (!svg || panes.architecture.hidden) return;
  const origin = grid.getBoundingClientRect();
  svg.setAttribute('width', origin.width); svg.setAttribute('height', origin.height);
  svg.replaceChildren();
  const find = key => key.startsWith('group:') ? grid.querySelector(`[data-group="${CSS.escape(key.slice(6))}"]`) : grid.querySelector(`[data-node="${CSS.escape(key.slice(5))}"]`);
  for (const link of architectureLinks()) {
    const from = find(link.from), to = find(link.to);
    if (!from || !to) continue;
    const a = from.getBoundingClientRect(), b = to.getBoundingClientRect();
    const style = LINKS[link.type];
    let x1, y1, x2, y2, c1, c2;
    if (Math.abs((a.left + a.right) / 2 - (b.left + b.right) / 2) < 40) {
      // Same column: leave from the bottom or top and arc out to the side.
      const down = b.top > a.top;
      x1 = a.right - origin.left; y1 = (down ? a.bottom : a.top) - origin.top - (down ? 6 : -6);
      x2 = b.right - origin.left; y2 = (down ? b.top : b.bottom) - origin.top + (down ? 6 : -6);
      const bulge = Math.max(x1, x2) + 30 + Math.min(60, Math.abs(y2 - y1) / 6);
      c1 = `${bulge} ${y1}`; c2 = `${bulge} ${y2}`;
    } else {
      const rightward = b.left > a.left;
      x1 = (rightward ? a.right : a.left) - origin.left; y1 = (a.top + a.bottom) / 2 - origin.top;
      x2 = (rightward ? b.left : b.right) - origin.left; y2 = (b.top + b.bottom) / 2 - origin.top;
      const pull = Math.max(30, Math.abs(x2 - x1) / 2);
      c1 = `${x1 + (rightward ? pull : -pull)} ${y1}`; c2 = `${x2 + (rightward ? -pull : pull)} ${y2}`;
    }
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    Object.entries({d: `M ${x1} ${y1} C ${c1}, ${c2}, ${x2} ${y2}`, fill: 'none', stroke: colorOf(style), 'stroke-width': 1.6,
      'stroke-dasharray': style.dash, opacity: .85, 'marker-end': `url(#arrow-${link.type})`,
      'data-from': link.from, 'data-to': link.to}).forEach(([k, v]) => path.setAttribute(k, v));
    path.append(Object.assign(document.createElementNS('http://www.w3.org/2000/svg', 'title'), {textContent: `${link.from.split(':').pop()} → ${link.to.split(':').pop()}: ${style.label}`}));
    svg.append(path);
  }
  const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
  for (const [type, style] of Object.entries(LINKS)) {
    const marker = document.createElementNS('http://www.w3.org/2000/svg', 'marker');
    Object.entries({id: `arrow-${type}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse'}).forEach(([k, v]) => marker.setAttribute(k, v));
    const tip = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    tip.setAttribute('d', 'M 0 0 L 10 5 L 0 10 z'); tip.setAttribute('fill', colorOf(style));
    marker.append(tip); defs.append(marker);
  }
  svg.prepend(defs);
}
new ResizeObserver(() => requestAnimationFrame(drawArchitectureLinks)).observe(panes.architecture);

// --- overview ----------------------------------------------------------------------
function renderOverview() {
  const wrapper = h('div', {});
  wrapper.append(h('p', {class: 'muted'}, 'Discovered from podman and each instance’s splunkd REST API as the read-only lab_observer account. ',
    'Every fact shows its source and check time. Names marked ', h('span', {class: 'badge owner'}, 'your label'), ' are your own edits.'));
  if (lab.errors && lab.errors.length) {
    wrapper.append(h('div', {class: 'notice'}, `${lab.errors.length} discovery checks failed: `,
      lab.errors.slice(0, 6).map(error => `${error.source} (${error.error})`).join('; '), lab.errors.length > 6 ? '…' : ''));
  }
  wrapper.append(h('h2', {}, 'Topology'));
  const groups = h('div', {class: 'groups'});
  for (const group of lab.groups) {
    const title = group.type === 'indexer_cluster' ? `Indexer cluster “${group.label || '?'}”` : `Search head cluster “${group.label || '?'}”`;
    const detail = group.type === 'indexer_cluster' ? `Manager ${group.manager}` : `Captain ${group.captain || 'unknown'}`;
    groups.append(h('div', {class: 'card'}, h('h3', {}, title), h('div', {class: 'muted'}, detail, ' · ', group.source, ' · ', stamp(group.checked_at)),
      h('div', {class: 'chips'}, group.members.map(id => byId(id) ? h('button', {class: 'chip', type: 'button', onclick: () => openDrawer(id)}, displayName(byId(id)), ' ', stateBadge(byId(id))) : h('span', {class: 'chip'}, id, ' (not a lab container)')))));
  }
  wrapper.append(groups);
  wrapper.append(h('h2', {}, 'Relationships'));
  wrapper.append(h('table', {}, h('thead', {}, h('tr', {}, ['From', 'Relationship', 'To', 'Detail', 'Source', 'Checked'].map(text => h('th', {}, text)))),
    h('tbody', {}, lab.relationships.map(rel => h('tr', {},
      h('td', {}, rel.from), h('td', {}, rel.type), h('td', {}, rel.to), h('td', {}, rel.detail || ''), h('td', {class: 'fact-source'}, rel.source), h('td', {}, stamp(rel.checked_at)))))));
  wrapper.append(h('h2', {}, 'Components'));
  wrapper.append(h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Kind', 'Splunk roles', 'Version', 'State', 'Web', 'Errors', 'Checked'].map(text => h('th', {}, text)))),
    h('tbody', {}, lab.components.map(component => {
      const status = component.status || {};
      const web = status.web ? status.web.value.http_status : null;
      const messages = status.splunk_messages ? status.splunk_messages.value : null;
      const errors = messages && messages.messages ? messages.messages.filter(item => ['error', 'critical'].includes(item.severity)).length : null;
      const checked = status.container ? status.container.observed_at : component.facts.container_state.checked_at;
      return h('tr', {class: 'clickable', onclick: () => openDrawer(component.id)},
        h('td', {}, h('strong', {}, displayName(component)), component.owner_name ? [' ', h('span', {class: 'badge owner'}, 'your label'), h('div', {class: 'muted'}, `discovered as ${component.id}`)] : '',
          component.owner_description ? h('div', {class: 'muted'}, component.owner_description) : ''),
        h('td', {}, kindLabel(component.kind)), h('td', {}, rolesOf(component)), h('td', {}, (component.facts.splunk_version || {}).value || ''),
        h('td', {}, stateBadge(component)),
        h('td', {}, isWeb(component) ? h('span', {class: `badge ${web && web < 500 ? 'ok' : 'bad'}`}, web ? `HTTP ${web}` : 'unreachable') : '—'),
        h('td', {}, errors === null ? '' : h('span', {class: `badge ${errors ? 'bad' : 'ok'}`}, String(errors))),
        h('td', {}, stamp(checked)));
    }))));
  return wrapper;
}

// --- inbox: files the owner hands to Claude Code --------------------------------------
// The observer stores and inspects an upload; Claude Code, in the terminal conversation, decides
// where it goes and asks approval in the Claude panel before installing it.
const inbox = {data: null, error: null, timer: null, upload: null, form: null};
const megabytes = bytes => bytes >= 1048576 ? `${(bytes / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
const INBOX_STATE = {waiting: ['warn', 'waiting for Claude'], proposed: ['warn', 'waiting for your approval'], approved: ['ok', 'approved, installing'],
  declined: ['bad', 'declined'], installed: ['ok', 'installed'], failed: ['bad', 'install failed'], for_owner: ['owner', 'from Claude']};
async function loadInbox() {
  clearTimeout(inbox.timer);
  try { inbox.data = await api('/observer/api/inbox'); inbox.error = null; }
  catch (error) { inbox.error = error.message; }
  inbox.timer = null;
  renderStatusbar();
  if (tab !== 'inbox') return;
  if (!inbox.upload) renderInbox();
  if (!eventsOpen()) inbox.timer = setTimeout(loadInbox, 5000);
}
function sendToInbox(file, note) {
  if (inbox.data && file.size > inbox.data.max_bytes) { inbox.error = `${file.name} is larger than ${megabytes(inbox.data.max_bytes)}.`; renderInbox(); return; }
  const request = new XMLHttpRequest();
  inbox.upload = {name: file.name, sent: 0, total: file.size};
  request.open('POST', `/observer/api/inbox?name=${encodeURIComponent(file.name)}&note=${encodeURIComponent(note)}`);
  request.setRequestHeader('Content-Type', 'application/octet-stream');
  request.upload.onprogress = event => { inbox.upload.sent = event.loaded; renderInbox(); };
  request.onload = () => {
    inbox.upload = null;
    if (request.status === 401) { window.location.assign('/observer/login'); return; }
    let reply = null;
    try { reply = JSON.parse(request.responseText); } catch (_error) { /* not JSON */ }
    inbox.error = request.status === 201 ? null : (reply && reply.error) || `Upload failed: HTTP ${request.status}`;
    if (request.status === 201) inbox.form = null;
    loadInbox();
  };
  request.onerror = () => { inbox.upload = null; inbox.error = 'The upload was cut off. The observer may have refused it (size or free disk).'; loadInbox(); };
  request.send(file);
  renderInbox();
}
async function removeFromInbox(item) {
  if (!window.confirm(`Remove ${item.name} from the inbox? The stored file is deleted.`)) return;
  try { await post(`/observer/api/inbox/${encodeURIComponent(item.id)}/remove`); inbox.error = null; }
  catch (error) { inbox.error = error.message; }
  loadInbox();
}
function renderInbox() {
  const pane = panes.inbox;
  if (!inbox.data && !inbox.timer && !inbox.loading) { inbox.loading = true; loadInbox().finally(() => { inbox.loading = false; }); }
  if (!inbox.form) {
    const file = h('input', {type: 'file', 'aria-label': 'File for Claude'});
    const note = h('textarea', {rows: 2, maxlength: 2000, placeholder: 'What is it? e.g. “PR #12 build of the HQ app”', 'aria-label': 'Note for Claude', style: 'width:100%'});
    const send = h('button', {class: 'primary', type: 'submit'}, 'Send to Claude');
    inbox.form = h('form', {class: 'card', style: 'margin-bottom:.8rem', onsubmit: event => {
      event.preventDefault();
      if (!file.files.length) { inbox.error = 'Choose a file first.'; renderInbox(); return; }
      sendToInbox(file.files[0], note.value.trim());
    }}, h('div', {class: 'row'}, file, send), h('div', {style: 'margin-top:.4rem'}, note));
  }
  const parts = [h('p', {class: 'muted'}, 'Upload a file for Claude Code. The observer keeps it private on the lab PC, records its SHA-256 and reads an app package’s app.conf without unpacking it. ',
    'Nothing is installed from here: tell Claude Code in the terminal, and it asks your approval in the Claude panel before installing. Files Claude Code leaves for you show as “from Claude”.'),
    inbox.form];
  for (const control of inbox.form.querySelectorAll('input, textarea, button')) control.disabled = Boolean(inbox.upload);
  if (inbox.upload) parts.push(h('div', {class: 'notice'}, `Uploading ${inbox.upload.name}: ${megabytes(inbox.upload.sent)} of ${megabytes(inbox.upload.total)}`,
    h('progress', {max: String(inbox.upload.total || 1), value: String(inbox.upload.sent), style: 'width:100%'})));
  if (inbox.error) parts.push(h('div', {class: 'notice', role: 'alert'}, inbox.error));
  const items = inbox.data ? inbox.data.items : [];
  if (inbox.data && !items.length) parts.push(h('p', {class: 'muted'}, 'The inbox is empty.'));
  for (const item of items) {
    const [tone, label] = INBOX_STATE[item.state] || ['', item.state];
    const details = item.details || {};
    const facts = [['Size', megabytes(item.bytes)], ['SHA-256', h('code', {style: 'word-break:break-all'}, item.sha256)], ['Uploaded', stamp(item.uploaded_at)], ['Item', h('code', {}, item.id)]];
    if (details.kind === 'app') facts.push(['App', `${details.app_id}${details.label ? ` (${details.label})` : ''}`], ['Version', `${details.version || '?'} build ${details.build || '?'}`]);
    else facts.push(['Kind', details.kind || 'file']);
    if (item.plan) facts.push(['Claude’s plan', item.plan]);
    parts.push(h('div', {class: 'card', style: 'margin-bottom:.6rem'},
      h('div', {class: 'row'}, h('strong', {}, item.name), h('span', {class: `badge ${tone}`}, label),
        h('a', {class: 'small', href: `/observer/api/inbox/${encodeURIComponent(item.id)}/download`, download: item.name}, 'Download'),
        item.state === 'proposed' ? h('button', {class: 'small primary', type: 'button', onclick: () => setAssistantOpen(true)}, 'Open the approval') : null,
        item.state === 'approved' ? null : h('button', {class: 'small danger', type: 'button', onclick: () => removeFromInbox(item)}, 'Remove')),
      details.problem ? h('div', {class: 'notice', style: 'margin:.4rem 0'}, details.problem) : null,
      item.note ? h('p', {}, item.note) : null,
      h('dl', {style: 'display:grid;grid-template-columns:max-content 1fr;gap:.15rem .6rem;margin:.3rem 0'}, facts.map(([key, value]) => [h('dt', {class: 'muted'}, key), h('dd', {style: 'margin:0'}, value)])),
      h('details', {}, h('summary', {class: 'muted'}, `History (${item.history.length})`),
        h('ul', {}, item.history.map(entry => h('li', {}, stamp(entry.at), ` ${entry.by}: ${entry.state}${entry.text ? ` — ${entry.text}` : ''}`))))));
  }
  pane.replaceChildren(...parts);
}

function renderChanges() {
  const wrapper = h('div', {});
  wrapper.append(h('p', {class: 'muted'}, 'State changes recorded by the background checks (every minute), newest first. Each links to the observation that showed it.'));
  wrapper.append(changesTable(lab.recent_changes, true));
  return wrapper;
}
function changesTable(changes, withComponent) {
  if (!changes.length) return h('p', {class: 'muted'}, 'No changes recorded yet.');
  return h('table', {}, h('thead', {}, h('tr', {}, [withComponent ? 'Component' : null, 'When', 'Signal', 'Change', 'Source', 'Evidence'].filter(Boolean).map(text => h('th', {}, text)))),
    h('tbody', {}, changes.map(change => h('tr', {},
      withComponent ? h('td', {}, h('a', {href: '#', onclick: event => { event.preventDefault(); openDrawer(change.component); }}, change.component)) : null,
      h('td', {}, stamp(change.observed_at)), h('td', {}, change.signal),
      h('td', {}, change.previous === null ? `first seen: ${change.current}` : `${change.previous} → ${change.current}`),
      h('td', {class: 'fact-source'}, change.source),
      h('td', {}, change.observation_id ? h('a', {href: `/observer/api/observations/${change.observation_id}`, target: '_blank', rel: 'noopener'}, `#${change.observation_id}`) : '')))));
}

// --- details drawer ----------------------------------------------------------------
async function openDrawer(id) {
  drawer = {id, data: null};
  render();
  try { drawer.data = await api(`/observer/api/components/${encodeURIComponent(id)}`); } catch (error) { drawer.error = error.message; }
  if (drawer && drawer.id === id) render();
}
function renderDrawer() {
  document.querySelector('.drawer')?.remove();
  if (!drawer) return;
  const panel = h('aside', {class: 'drawer', 'aria-label': 'Component details'});
  panel.append(h('div', {class: 'row'}, h('h2', {style: 'margin:0;flex:1'}, drawer.data ? displayName(drawer.data.component) : drawer.id),
    h('button', {type: 'button', onclick: () => { drawer = null; render(); }}, 'Close')));
  if (drawer.error) panel.append(h('p', {class: 'notice'}, drawer.error));
  if (!drawer.data) { panel.append(h('p', {class: 'muted'}, 'Loading…')); document.body.append(panel); return; }
  const {component, latest, changes} = drawer.data;
  const nameInput = h('input', {value: component.owner_name || '', placeholder: component.id, maxlength: 80});
  const descriptionInput = h('textarea', {rows: 2, maxlength: 500, placeholder: 'What this component is for'}, component.owner_description || '');
  panel.append(h('h3', {}, 'Your label'),
    h('p', {class: 'muted'}, 'Shown instead of the discovered name. Discovered facts are never changed.'),
    h('label', {}, 'Name', nameInput), h('label', {}, 'Description', descriptionInput),
    h('div', {class: 'row', style: 'margin-top:.5rem'},
      h('button', {type: 'button', onclick: async () => { await post(`/observer/api/components/${encodeURIComponent(component.id)}/label`, {name: nameInput.value, description: descriptionInput.value}); await refresh(); openDrawer(component.id); }}, 'Save label'),
      h('button', {type: 'button', onclick: async () => { await post(`/observer/api/components/${encodeURIComponent(component.id)}/label`, {name: '', description: ''}); await refresh(); openDrawer(component.id); }}, 'Clear'),
      component.owner_edited_at ? h('span', {class: 'muted'}, 'Edited ', stamp(component.owner_edited_at)) : null));
  panel.append(h('h3', {}, 'Discovered facts'), h('table', {}, h('tbody', {}, Object.entries(component.facts).map(([key, item]) => h('tr', {},
    h('th', {}, key), h('td', {}, Array.isArray(item.value) ? item.value.join(', ') : String(item.value ?? '—'),
      h('div', {class: 'fact-source'}, item.source, ' · ', stamp(item.checked_at))))))));
  panel.append(h('h3', {}, 'Latest observations'), h('table', {}, h('tbody', {}, Object.entries(latest).filter(([, item]) => item).map(([kind, item]) => h('tr', {},
    h('th', {}, kind), h('td', {}, summarize(kind, item.value), h('div', {class: 'fact-source'}, item.source, ' · ', stamp(item.observed_at), ' · ',
      h('a', {href: `/observer/api/observations/${item.id}`, target: '_blank', rel: 'noopener'}, `observation #${item.id}`))))))));
  if (latest.splunk_messages && latest.splunk_messages.value.messages && latest.splunk_messages.value.messages.length) {
    panel.append(h('h3', {}, 'splunkd messages'), h('pre', {}, latest.splunk_messages.value.messages.map(item => `[${item.severity}] ${item.message}`).join('\n')));
  }
  panel.append(h('h3', {}, 'History'), changesTable(changes, false));
  document.body.append(panel);
}
function summarize(kind, value) {
  if (value.error) return `error: ${value.error}`;
  if (kind === 'container') return `${value.state}${value.health ? `, ${value.health}` : ''} (${value.status || ''})`;
  if (kind === 'resources') return `CPU ${value.cpu_percent ?? '?'} · memory ${value.memory ?? '?'}`;
  if (kind === 'web') return value.http_status ? `HTTP ${value.http_status}` : 'unreachable';
  if (kind === 'splunk_health') {
    const degraded = Object.entries(value.degraded_features || {});
    return `${value.health}${degraded.length ? ` — ${degraded.map(([feature, color]) => `${feature}: ${color}`).join(', ')}` : ''}`;
  }
  if (kind === 'splunk_messages') return `${value.count} message(s)`;
  if (kind === 'capture') return value.file ? `screenshot of ${value.page || 'page'}` : 'capture failed';
  return JSON.stringify(value);
}

// --- assistant ---------------------------------------------------------------------
// Claude works on the server; this panel shows each step as it happens. A show_screen step
// opens that component's view here, and a change waits for an approval card below.
const assistant = {open: false, status: null, runs: [], run: null, events: new Map(), rev: 0, timer: null, shown: new Set(), error: null, busy: false};
const assistantNode = h('aside', {class: 'assistant', 'aria-label': 'Claude assistant', hidden: true});
const assistantHead = h('div', {class: 'assistant-head'});
const trail = h('div', {class: 'trail', 'aria-live': 'polite'});
const composer = h('div', {class: 'composer'});
const promptInput = h('textarea', {rows: 3, placeholder: 'Ask about the lab, or ask Claude to do something in it…', 'aria-label': 'Prompt for Claude'});
promptInput.addEventListener('keydown', event => { if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) { event.preventDefault(); sendPrompt(); } });
assistantNode.append(assistantHead, trail, composer);
document.body.append(assistantNode);
// A live run is still adding steps; only an in-page run occupies the prompt (a terminal session runs beside it).
const liveRun = () => assistant.run && ['running', 'waiting_for_approval'].includes(assistant.run.status);
const terminalRun = () => assistant.run && assistant.run.origin === 'terminal';
const checkRun = () => assistant.run && assistant.run.origin === 'check';
const activeRun = () => liveRun() && !terminalRun() && !checkRun();
const pageOpenedAt = Date.now();
const followed = new Set();

function setAssistantOpen(open) {
  assistant.open = open;
  assistantNode.hidden = !open;
  document.body.classList.toggle('with-assistant', open);
  document.getElementById('assistant-toggle').setAttribute('aria-pressed', String(open));
  try { localStorage.setItem('assistant-open', open ? '1' : ''); } catch (_error) { /* storage unavailable */ }
  if (open) loadAssistant();
  requestAnimationFrame(layoutFrames);
}
async function loadAssistant() {
  try {
    const result = await api('/observer/api/assistant');
    assistant.status = result.status;
    assistant.runs = result.runs;
    assistant.error = null;
    if (!assistant.run && result.runs.length) await selectRun(result.runs[0].id);
  } catch (error) { assistant.error = error.message; }
  renderAssistant();
}
async function selectRun(id, follow) {
  clearTimeout(assistant.timer);
  assistant.run = null; assistant.events = new Map(); assistant.rev = 0; assistant.shown = new Set();
  pageRun.paused = false; pageRun.tookOver = false;
  if (id) await fetchRun(id, !follow);
  renderAssistant();
}
// Follow a run started elsewhere (Claude Code in the terminal, or another browser) while it is live.
async function followLive() {
  try {
    const {latest} = await api('/observer/api/assistant/live');
    if (!latest || latest.status !== 'running' || latest.origin === 'check' || followed.has(latest.id) || activeRun()) return;
    if (assistant.run && assistant.run.id === latest.id) return;
    // A session left running before this page opened is not followed until it does something new.
    if (Date.parse(latest.updated_at) < pageOpenedAt - 60000) return;
    followed.add(latest.id);
    if (!assistant.open) setAssistantOpen(true);
    await selectRun(latest.id, true);
    loadAssistantRuns();
  } catch (_error) { /* next poll */ }
}
setInterval(() => { if (!eventsOpen()) followLive(); }, 2500);  // the event stream says when instead
async function fetchRun(id, initial) {
  clearTimeout(assistant.timer);
  let result;
  try { result = await api(`/observer/api/assistant/runs/${encodeURIComponent(id)}?since=${assistant.rev}`); }
  catch (error) { assistant.error = error.message; renderAssistant(); assistant.timer = setTimeout(() => fetchRun(id), 3000); return; }
  if (assistant.run && assistant.run.id !== id) return;  // another run was selected meanwhile
  for (const item of result.events) {
    const previous = assistant.events.get(item.seq);
    assistant.events.set(item.seq, item);
    assistant.rev = Math.max(assistant.rev, item.rev);
    if (item.type === 'display' && !assistant.shown.has(item.seq)) {
      assistant.shown.add(item.seq);
      if (!initial) showScreen(item.component, item.path);
    }
    if (item.type === 'tool' && item.name === 'container_action' && item.status === 'ok' && previous && previous.status !== 'ok') {
      refresh(); setTimeout(refresh, 20000); setTimeout(refresh, 70000);
    }
    if (item.type === 'approval' && item.decision === 'pending' && !assistant.open) setAssistantOpen(true);
    if (item.type === 'browser' && item.status === 'pending') runPageRequest(item);
  }
  const wasActive = liveRun();
  assistant.run = Object.assign({}, result, {events: undefined});
  renderAssistant();
  if (liveRun()) assistant.timer = setTimeout(() => fetchRun(id), 1000);
  else if (wasActive) { refresh(); loadAssistant(); }
}
// --- shared view: Claude's reads and actions run here, in the owner's own live view ---
// Splunk's event list holds raw event text, which stays on this computer.
const NOT_FOR_MODEL = '[data-view^="views/shared/eventsviewer"], .shared-eventsviewer, .raw-event, .json-event, td.event, script, style, noscript, svg, template';
// Chart SVG stays out, except the number a Splunk single-value card draws: its <text class="single-result">.
const SVG_TEXT_FOR_MODEL = 'text.single-result';
const READ_LIMITS = {elements: 400, text: 20000};
const INTERACTIVE = 'a[href], button, input, select, textarea, [role=button], [role=tab], [role=menuitem], [role=link], [role=checkbox], [role=option], [role=combobox], [role=switch]';
const pageRun = {executed: new Set(), paused: false, tookOver: false};
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
function visible(el) {
  const box = el.getBoundingClientRect();
  if (!box.width || !box.height) return false;
  const style = el.ownerDocument.defaultView.getComputedStyle(el);
  return style.visibility !== 'hidden' && style.display !== 'none';
}
// Only what the owner can see on the screen is read: Splunk keeps hidden banners, menus and dialogs
// in the page, and reading those reports things that are not on screen. One line per block of text.
function visibleText(doc) {
  const view = doc.defaultView;
  const shown = new Map();
  // A single-value card's SVG is let through only on the way to its single-result text (see textShown).
  const passesSvg = el => el.matches('svg') && el.querySelector(SVG_TEXT_FOR_MODEL);
  const isShown = el => {
    if (!shown.has(el)) {
      const style = view.getComputedStyle(el);
      shown.set(el, el.getClientRects().length > 0 && style.visibility !== 'hidden' && Number(style.opacity) !== 0
        && el.getAttribute('aria-hidden') !== 'true' && (!el.matches(NOT_FOR_MODEL) || passesSvg(el)) && !el.matches('input[type=password]')
        && (el === doc.body || !el.parentElement || isShown(el.parentElement)));
    }
    return shown.get(el);
  };
  const textShown = el => isShown(el) && (!el.closest('svg') || Boolean(el.closest(SVG_TEXT_FOR_MODEL)));
  const blockOf = el => { while (el !== doc.body && view.getComputedStyle(el).display.startsWith('inline')) el = el.parentElement; return el; };
  const lines = [];
  let block = null, size = 0;
  const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node && size < READ_LIMITS.text + 1000; node = walker.nextNode()) {
    const piece = node.nodeValue.replace(/\s+/g, ' ').trim();
    if (!piece || !node.parentElement || !textShown(node.parentElement)) continue;
    const owner = blockOf(node.parentElement);
    if (owner === block) lines[lines.length - 1] += ` ${piece}`; else lines.push(piece);
    block = owner; size += piece.length + 1;
  }
  return lines.join('\n');
}
function snapshot(frame) {
  const doc = frame.contentDocument;
  if (!doc || !doc.body) throw new Error('The view has not loaded yet');
  let next = 1;
  for (const el of doc.querySelectorAll('[data-observer-ref]')) next = Math.max(next, Number(el.dataset.observerRef.slice(1)) + 1);
  const elements = [];
  let omittedFields = 0;
  for (const el of doc.querySelectorAll(INTERACTIVE)) {
    if (elements.length >= READ_LIMITS.elements || !visible(el) || el.closest(NOT_FOR_MODEL)) continue;
    if (!el.dataset.observerRef) el.dataset.observerRef = `e${next++}`;
    const tag = el.tagName.toLowerCase();
    const type = tag === 'input' ? (el.type || 'text') : tag === 'button' ? (el.type === 'submit' ? 'submit' : '') : '';
    const label = (el.getAttribute('aria-label') || el.innerText || el.value || el.placeholder || el.title || el.name || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    let value = ['input', 'textarea', 'select'].includes(tag) ? String(el.value || '').slice(0, 120) : '';
    if (type === 'password') { value = value ? '(hidden)' : ''; omittedFields++; }
    const href = tag === 'a' ? (el.getAttribute('href') || '').slice(0, 160) : '';
    elements.push({ref: el.dataset.observerRef, role: el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'input' ? `${type} field` : tag),
      label, type, value, href, in_form: Boolean(el.closest('form, [role=dialog], .modal'))});
  }
  const omittedEvents = doc.body.querySelectorAll('.raw-event, .json-event, td.event').length;
  const text = visibleText(doc);
  const path = frame.contentWindow.location.pathname + frame.contentWindow.location.search;
  const omitted = [omittedEvents ? `${omittedEvents} raw event(s) on screen were left out` : '', omittedFields ? 'password values hidden' : ''].filter(Boolean).join('; ');
  return {url: path, title: doc.title, text: text.slice(0, READ_LIMITS.text), elements, omitted, login_page: /\/account\/login/.test(path),
    summary: `${doc.title || path} · ${elements.length} elements`};
}
function highlight(el) {
  const previous = el.style.outline;
  el.style.outline = '3px solid #f2c94c';
  el.style.outlineOffset = '2px';
  el.scrollIntoView({block: 'center', inline: 'nearest'});
  setTimeout(() => { el.style.outline = previous; }, 2500);
}
function setValue(el, text) {
  // Set the value the way a keystroke would, so React-based Splunk pages see the change.
  const view = el.ownerDocument.defaultView;
  const setter = Object.getOwnPropertyDescriptor((el.tagName === 'TEXTAREA' ? view.HTMLTextAreaElement : view.HTMLInputElement).prototype, 'value').set;
  el.focus();
  setter.call(el, text);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
}
async function viewFor(component) {
  const target = byId(component);
  if (!target || !isWeb(target)) throw new Error(`${component} has no Splunk Web`);
  if (focused !== component || !focusFrame()) { showScreen(component, ''); await sleep(500); }
  const frame = focusFrame();
  for (let i = 0; i < 40 && (!frame.contentDocument || frame.contentDocument.readyState !== 'complete'); i++) await sleep(250);
  return frame;
}
// The observer signs in to Splunk Web on its side and gives this view the session; the password never comes here.
const signedIn = new Map();  // component -> account this view was signed in as
async function signInView(component, path) {
  const result = await postWithReason(`/observer/api/components/${encodeURIComponent(component)}/signin`, {});
  signedIn.set(component, result.account);
  const target = byId(component);
  let frame = focusFrame();
  if (focused !== component || !frame) { showScreen(component, path); await sleep(500); frame = focusFrame(); }
  await reloadSignedIn(frame, target, path);
  await sleep(800);
  for (let i = 0; i < 80 && (!frame.contentDocument || frame.contentDocument.readyState !== 'complete'); i++) await sleep(250);
  const label = document.getElementById('view-account');
  if (label) label.textContent = `Signed in as ${result.account}`;
  return result.account;
}
// After a sign-in the view reloads where it was, or on the given path; a sign-in page gives way to the last screen.
async function reloadSignedIn(frame, target, path) {
  const current = framePath(frame, target);
  const remembered = store.get(`screen:${target.id}`);
  frame.src = baseOf(target) + (path || (worthKeeping(current) ? current : worthKeeping(remembered) ? remembered : HOME));
}
async function signInAll() {
  const ids = layout.tiles.filter(tile => tile.live && byId(tile.id) && isWeb(byId(tile.id))).map(tile => tile.id);
  const failed = [];
  await Promise.all(ids.map(async id => {
    try {
      await signInTile(id);
    } catch (error) { failed.push(`${displayName(byId(id))}: ${await errorText(error)}`); }
  }));
  if (failed.length) throw new Error(`Could not sign in:\n${failed.join('\n')}`);
}
async function pageAction(action, payload) {
  if (action === 'signin') {
    const account = await signInView(payload.component, payload.path);
    await sleep(1500);
    return Object.assign(snapshot(focusFrame()), {account});
  }
  const frame = await viewFor(payload.component);
  if (action === 'read') return snapshot(frame);
  const el = frame.contentDocument.querySelector(`[data-observer-ref="${CSS.escape(payload.ref)}"]`);
  if (!el || !visible(el)) throw new Error(`Element ${payload.ref} is no longer on the screen; read the screen again`);
  highlight(el);
  await sleep(700);
  if (action === 'click') el.click();
  else if (action === 'type') {
    if (el.type === 'password') throw new Error('Password fields are for the owner only');
    setValue(el, payload.text);
    if (payload.press_enter) {
      for (const type of ['keydown', 'keypress', 'keyup']) el.dispatchEvent(new KeyboardEvent(type, {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true}));
    }
  } else if (action === 'upload') {
    // Put a package from the observer's packages folder into a file field, as if the owner had chosen it.
    if (el.type !== 'file') throw new Error(`Element ${payload.ref} is not a file field`);
    const response = await fetch(`/observer/api/packages/${encodeURIComponent(payload.file)}`, {cache: 'no-store'});
    if (!response.ok) throw new Error(`No package ${payload.file} in the observer's packages folder`);
    const view = el.ownerDocument.defaultView;
    const transfer = new view.DataTransfer();
    transfer.items.add(new view.File([await response.blob()], payload.file, {type: 'application/gzip'}));
    el.files = transfer.files;
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  } else if (action === 'select') {
    const option = [...el.options].find(item => item.value === payload.value || item.text.trim() === payload.value);
    if (!option) throw new Error(`No option ${payload.value}`);
    el.value = option.value;
    el.dispatchEvent(new Event('change', {bubbles: true}));
  } else throw new Error(`Unknown action ${action}`);
  await sleep(1800);
  for (let i = 0; i < 40 && (!frame.contentDocument || frame.contentDocument.readyState !== 'complete'); i++) await sleep(250);
  return snapshot(frame);
}
async function runPageRequest(item) {
  if (pageRun.executed.has(item.request_id) || pageRun.paused || !assistant.run) return;
  pageRun.executed.add(item.request_id);
  let ok = true, result;
  try { result = await pageAction(item.action, item.payload); } catch (error) { ok = false; result = {error: error.message, summary: error.message}; }
  if (pageRun.tookOver) { result.owner_took_over = true; pageRun.tookOver = false; }
  try { await postWithReason(`/observer/api/assistant/runs/${encodeURIComponent(assistant.run.id)}/page/${item.request_id}`, {ok, result}); }
  catch (_error) { /* another page answered first */ }
}
async function controlRun(action) {
  pageRun.paused = action !== 'resume';
  if (action === 'takeover') pageRun.tookOver = true;
  try { await postWithReason(`/observer/api/assistant/runs/${encodeURIComponent(assistant.run.id)}/control`, {action}); } catch (error) { assistant.error = error.message; }
  if (action === 'resume') for (const item of assistant.events.values()) if (item.type === 'browser' && item.status === 'pending') runPageRequest(item);
  fetchRun(assistant.run.id);
}

function showScreen(component, path) {
  if (!byId(component)) return;
  if (history) history = null;
  tab = 'wall';
  focused = component;
  render();
  const frame = focusFrame();
  if (frame && path && framePath(frame, byId(component)) !== path) {
    frame.dataset.screen = path;
    frame.src = baseOf(byId(component)) + path;
  }
}
async function sendPrompt() {
  const text = promptInput.value.trim();
  if (!text || assistant.busy) return;
  assistant.busy = true; assistant.error = null; renderAssistant();
  try {
    const continuing = assistant.run && !activeRun() && !terminalRun() && !checkRun();
    const result = continuing
      ? await postWithReason(`/observer/api/assistant/runs/${encodeURIComponent(assistant.run.id)}/messages`, {prompt: text})
      : await postWithReason('/observer/api/assistant/runs', {prompt: text});
    promptInput.value = '';
    if (!continuing) { assistant.events = new Map(); assistant.rev = 0; assistant.shown = new Set(); followed.add(result.id); }
    assistant.run = Object.assign({}, result, {events: undefined});
    await fetchRun(result.id);
    loadAssistantRuns();
  } catch (error) {
    assistant.error = await errorText(error);
  } finally { assistant.busy = false; renderAssistant(); }
}
async function loadAssistantRuns() {
  try { assistant.runs = (await api('/observer/api/assistant')).runs; renderAssistant(); } catch (_error) { /* next poll */ }
}
// POST helpers throw on non-2xx; read the server's reason when it gave one.
async function errorText(error) { return error.reason || error.message; }
async function postWithReason(path, body) {
  const response = await fetch(path, {method: 'POST', cache: 'no-store', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const value = await response.json().catch(() => ({}));
  if (!response.ok) { const error = new Error(value.error || `HTTP ${response.status}`); error.reason = value.error; throw error; }
  return value;
}
async function decide(approvalId, decision, note) {
  try { await postWithReason(`/observer/api/assistant/runs/${encodeURIComponent(assistant.run.id)}/approvals/${approvalId}`, {decision, note}); }
  catch (error) { assistant.error = await errorText(error); }
  fetchRun(assistant.run.id);
}
async function saveKey(value) {
  try { assistant.status = (await postWithReason('/observer/api/assistant/key', {api_key: value})).status; assistant.error = null; }
  catch (error) { assistant.error = await errorText(error); }
  renderAssistant();
}

function richText(text) {
  // Bold and inline code only; everything else stays plain text.
  return text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/).map(part =>
    part.startsWith('**') && part.endsWith('**') && part.length > 4 ? h('strong', {}, part.slice(2, -2)) :
    part.startsWith('`') && part.endsWith('`') && part.length > 2 ? h('code', {}, part.slice(1, -1)) : part);
}
function toolSummary(item) {
  const input = item.input || {};
  return Object.entries(input).filter(([key, value]) => value !== '' && !['reason', 'expected_effect', 'cleanup'].includes(key))
    .map(([key, value]) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`).join(' · ');
}
function stepNode(item) {
  const time = h('span', {class: 'muted', style: 'font-size:.72rem'}, new Date(item.at).toLocaleTimeString());
  switch (item.type) {
    case 'prompt': return h('div', {class: 'step you'}, item.text);
    case 'text': return h('div', {class: 'step claude'}, richText(item.text));
    case 'thinking': return h('details', {class: 'thinking'}, h('summary', {}, 'Claude’s reasoning (summary)'), h('div', {style: 'white-space:pre-wrap'}, item.text));
    case 'tool': {
      const tone = {ok: 'ok', error: 'bad', running: 'warn'}[item.status] || '';
      return h('div', {class: 'step tool'},
        h('div', {class: 'row'}, h('strong', {}, item.name), h('span', {class: `badge ${tone}`}, item.status === 'running' ? 'running…' : item.status), time,
          item.seconds !== undefined ? h('span', {class: 'muted', style: 'font-size:.72rem'}, `${item.seconds}s`) : null),
        toolSummary(item) ? h('div', {class: 'muted', style: 'overflow-wrap:anywhere'}, toolSummary(item)) : null,
        h('div', {class: 'fact-source'}, item.source),
        item.result !== undefined && item.result !== null ? h('details', {}, h('summary', {}, item.name === 'Claude Code' ? 'Result' : item.status === 'error' ? 'Error sent to Claude' : 'Evidence sent to Claude'), h('pre', {}, item.result)) : null);
    }
    case 'display': {
      const component = byId(item.component);
      return h('div', {class: 'step display'}, h('div', {class: 'row'}, '👁 Showing ', h('strong', {}, component ? displayName(component) : item.component), time,
        h('button', {class: 'small', type: 'button', onclick: () => showScreen(item.component, item.path)}, 'Show again')),
        item.path ? h('div', {class: 'muted', style: 'overflow-wrap:anywhere'}, item.path) : null);
    }
    case 'browser': {
      const payload = item.payload || {};
      const verb = {signin: `Signed your view in as the test account${payload.path ? ` and opened ${payload.path}` : ''}`, read: 'Read the screen', click: `Click ${payload.label ? `“${payload.label}”` : payload.ref}`,
        type: `Type “${payload.text}”${payload.press_enter ? ' + Enter' : ''} into ${payload.label ? `“${payload.label}”` : payload.ref}`,
        select: `Choose “${payload.value}” in ${payload.label ? `“${payload.label}”` : payload.ref}`,
        upload: `Choose file ${payload.file} in ${payload.ref}`}[item.action] || item.action;
      const tone = {done: 'ok', failed: 'bad', pending: 'warn'}[item.status] || 'warn';
      const waiting = item.status === 'pending' && pageRun.paused;
      return h('div', {class: 'step tool'}, h('div', {class: 'row'}, h('strong', {}, `🖱 ${verb}`),
        h('span', {class: `badge ${tone}`}, waiting ? 'waiting for you' : item.status), time),
        h('div', {class: 'muted'}, `${payload.component}${payload.why ? ` · ${payload.why}` : ''}`),
        item.summary ? h('div', {class: 'fact-source'}, item.summary) : null);
    }
    case 'check': {
      const tone = {pass: 'ok', fail: 'bad', unverified: 'warn'}[item.result] || '';
      return h('div', {class: 'step tool'}, h('div', {class: 'row'}, h('strong', {}, `☑ ${item.title}`), h('span', {class: `badge ${item.accepted ? 'warn' : tone}`}, item.accepted ? 'known failure' : item.result), time),
        h('div', {class: 'muted'}, item.detail, item.accepted ? ` · accepted by the owner: ${item.accepted}` : ''),
        item.evidence_steps?.length ? h('div', {class: 'fact-source'}, `Steps ${item.evidence_steps.map(seq => `#${seq}`).join(', ')} · ${item.check}`) : null);
    }
    case 'coverage': {
      const tone = {pass: 'ok', fail: 'bad', unverified: 'warn'}[item.result] || '';
      return h('div', {class: 'step tool'}, h('div', {class: 'row'}, h('strong', {}, `☑ Coverage: ${item.item} · ${item.case}`), h('span', {class: `badge ${tone}`}, item.result), time),
        h('div', {class: 'muted'}, `${item.app}${item.note ? ` · ${item.note}` : ''}`),
        item.evidence_steps?.length ? h('div', {class: 'fact-source'}, `Steps ${item.evidence_steps.map(seq => `#${seq}`).join(', ')}`) : null);
    }
    case 'control': return h('div', {class: 'muted'}, `${new Date(item.at).toLocaleTimeString()} · ${item.text}`);
    case 'evidence': {
      const src = `/observer/api/assistant/runs/${encodeURIComponent(assistant.run.id)}/evidence/${item.file}`;
      return h('div', {class: 'step tool'}, h('div', {class: 'row'}, h('strong', {}, `📷 ${item.caption}`), time),
        h('a', {href: src, target: '_blank', rel: 'noopener'}, h('img', {src, alt: item.caption, loading: 'lazy', style: 'width:100%;border-radius:.3rem;margin-top:.3rem'})),
        h('div', {class: 'fact-source'}, `${item.component} ${item.page || ''} · ${item.source} · kept with this run, not sent to Claude`));
    }
    case 'verdict': {
      const tone = {pass: 'ok', fail: 'bad', inconclusive: 'warn'}[item.verdict] || '';
      return h('div', {class: 'step', style: 'white-space:normal'}, h('div', {class: 'row'}, h('strong', {}, 'Verdict'), h('span', {class: `badge ${tone}`}, item.verdict), time),
        h('div', {}, item.summary),
        h('div', {class: 'muted', style: 'font-size:.75rem'}, 'Supported by steps ', (item.evidence_steps || []).map((seq, index) =>
          [index ? ', ' : '', h('a', {href: '#', onclick: event => { event.preventDefault(); trail.querySelector(`[data-seq="${seq}"]`)?.scrollIntoView({block: 'center'}); }}, `#${seq}`)])));
    }
    case 'approval': {
      const details = item.details || {};
      if (item.kind === 'plan' || item.kind === 'checkpoint') {
        const note = h('input', {type: 'text', placeholder: 'Optional note to Claude', 'aria-label': 'Note to Claude'});
        const decided = item.decision !== 'pending';
        const plan = item.kind === 'plan';
        const outcome = {approved: plan ? 'started' : 'continued', declined: plan ? 'not started' : 'stopped here'}[item.decision] || item.decision;
        return h('div', {class: 'step approval', role: 'group', 'aria-label': plan ? 'Walkthrough plan' : 'Walkthrough checkpoint'},
          h('div', {class: 'row'}, h('strong', {}, plan ? `Walkthrough: ${details.goal}` : `Step done: ${details.step_done}`),
            h('span', {class: `badge ${item.decision === 'approved' ? 'ok' : decided ? 'warn' : 'warn'}`}, decided ? outcome : 'waiting for you'), time),
          plan && details.versions ? details.versions.map(entry => entry.error ? h('div', {class: 'notice'}, `${entry.app}: ${entry.error}`) :
            h('div', {class: 'muted', style: 'font-size:.8rem'}, h('strong', {}, entry.label), ` · source ${entry.source.version}${entry.source.build ? ` build ${entry.source.build}` : ''} (${entry.source.ref}) · installed `,
              [...new Set(entry.installed.map(item => `${item.version}${item.build ? ` build ${item.build}` : ''}`))].join(', ') || 'nowhere',
              entry.installed.some(item => !item.matches_source) ? h('span', {class: 'badge warn', style: 'margin-left:.3rem'}, 'differs from source') : h('span', {class: 'badge ok', style: 'margin-left:.3rem'}, 'matches source'))) : null,
          plan ? h('ol', {}, (details.steps || []).map(step => h('li', {}, step)))
            : h('dl', {}, h('dt', {}, 'Saw'), h('dd', {}, details.observed || '—'), h('dt', {}, 'Next'), h('dd', {}, details.next_step || 'Finished')),
          item.note ? h('div', {class: 'muted'}, `Your note: ${item.note}`) : null,
          decided ? null : [note, h('div', {class: 'row', style: 'margin-top:.4rem'},
            h('button', {class: 'primary', type: 'button', onclick: () => decide(item.approval_id, 'approve', note.value)}, plan ? 'Start walkthrough' : (details.next_step ? 'Continue' : 'Finish')),
            h('button', {class: 'danger', type: 'button', onclick: () => decide(item.approval_id, 'deny', note.value)}, plan ? 'Not now' : 'Stop here'))]);
      }
      const note = h('input', {type: 'text', placeholder: 'Optional note to Claude', 'aria-label': 'Note to Claude'});
      const decided = item.decision !== 'pending';
      const tone = {approved: 'ok', declined: 'bad', expired: 'warn', stopped: 'warn'}[item.decision] || 'warn';
      return h('div', {class: 'step approval', role: 'group', 'aria-label': 'Approval request'},
        h('div', {class: 'row'}, h('strong', {}, decided ? 'Change request' : 'Claude asks to change the lab'), h('span', {class: `badge ${tone}`}, item.decision), time),
        h('dl', {}, h('dt', {}, 'Action'), h('dd', {}, h('code', {}, item.action)),
          h('dt', {}, 'Reason'), h('dd', {}, details.reason || '—'),
          h('dt', {}, 'Expected effect'), h('dd', {}, details.expected_effect || '—'),
          h('dt', {}, 'Cleanup'), h('dd', {}, details.cleanup || '—'),
          item.note ? [h('dt', {}, 'Your note'), h('dd', {}, item.note)] : null),
        decided ? null : [note, h('div', {class: 'row', style: 'margin-top:.4rem'},
          h('button', {class: 'primary', type: 'button', onclick: () => decide(item.approval_id, 'approve', note.value)}, 'Approve'),
          h('button', {class: 'danger', type: 'button', onclick: () => decide(item.approval_id, 'deny', note.value)}, 'Decline'))]);
    }
    case 'summary': return h('div', {class: 'step'}, h('strong', {}, 'Changes made in this run'),
      h('ul', {}, item.changes.map(change => h('li', {}, `${change.at}: ${change.description}; cleanup: ${change.cleanup}`))),
      item.unresolved.length ? h('div', {class: 'notice'}, 'Not yet restored: ', item.unresolved.join('; ')) : h('div', {class: 'muted'}, 'No container is left stopped. Check that each Splunk change’s cleanup was done if you wanted it undone.'));
    case 'error': return h('div', {class: 'step error'}, item.text);
    case 'note': return h('div', {class: 'muted'}, item.text);
    default: return null;
  }
}
// Everything kept for a run: lab state and versions at its start, accounts, changes, screenshots, verdict.
function runRecord(run) {
  const events = [...assistant.events.values()];
  const shots = events.filter(item => item.type === 'evidence').length;
  const failures = events.filter(item => (item.type === 'tool' && item.status === 'error') || item.type === 'error').length;
  const state = run.lab_state;
  const verdict = run.verdict;
  return h('div', {class: 'row', style: 'font-size:.78rem'},
    verdict ? h('span', {class: `badge ${{pass: 'ok', fail: 'bad', inconclusive: 'warn'}[verdict.verdict] || ''}`}, `verdict: ${verdict.verdict}`) : null,
    h('button', {class: 'small', type: 'button', 'aria-pressed': String(Boolean(run.pinned)), title: run.pinned ? 'Kept until you unpin it' : 'Runs are kept for 30 days unless pinned',
      onclick: async () => { await postWithReason(`/observer/api/assistant/runs/${encodeURIComponent(run.id)}/pin`, {pinned: !run.pinned}); fetchRun(run.id); loadAssistantRuns(); }},
      run.pinned ? '📌 Pinned' : 'Pin run'),
    h('details', {style: 'flex:1 0 100%'}, h('summary', {}, `Run record · ${events.filter(item => item.type === 'tool').length} tool steps · ${shots} screenshot(s) · ${failures} failure(s)`),
      h('div', {class: 'muted'}, `Accounts: ${(run.accounts || []).join(', ') || 'none'} · changes: ${(run.changes || []).length} · `,
        run.pinned ? 'pinned' : `kept until ${new Date(Date.parse(run.created_at) + 30 * 86400000).toLocaleDateString()}`, ' · ',
        h('a', {href: `/observer/api/assistant/runs/${encodeURIComponent(run.id)}/record`}, 'Download record (JSON)')),
      state ? h('details', {}, h('summary', {}, `Lab at the start (${new Date(state.checked_at).toLocaleString()})`),
        h('table', {}, h('tbody', {}, state.components.filter(item => item.kind === 'splunk_enterprise' || item.kind === 'universal_forwarder').map(item => h('tr', {},
          h('td', {}, item.id), h('td', {}, item.state || ''), h('td', {}, item.splunk_health || ''), h('td', {}, item.version || ''),
          h('td', {class: 'muted'}, Object.entries(item.apps || {}).filter(([app]) => !/^(splunk_|search|launcher|learned|introspection|legacy|sample|alert_|appsbrowser|journald|python_upgrade|SplunkLight|splunk-|framework|gettingstarted|user-prefs|dmc|tos|default)/i.test(app)).map(([app, version]) => `${app} ${version || ''}`).join(', '))))))) : null));
}
function renderAssistant() {
  if (!assistant.open) return;
  const status = assistant.status;
  const run = assistant.run;
  const usage = [...assistant.events.values()].filter(item => item.type === 'usage');
  const tokens = usage.reduce((sum, item) => [sum[0] + (item.input_tokens || 0), sum[1] + (item.output_tokens || 0)], [0, 0]);
  const runPicker = h('select', {'aria-label': 'Conversation', onchange: event => selectRun(event.target.value || null)},
    h('option', {value: '', selected: !run}, 'New conversation'),
    assistant.runs.map(item => h('option', {value: item.id, selected: run && run.id === item.id}, `${item.pinned ? '📌 ' : ''}${item.origin === 'terminal' ? '⌨ ' : item.origin === 'check' ? '☑ ' : ''}${item.verdict ? `[${item.verdict}] ` : ''}${new Date(item.created_at).toLocaleString()} · ${item.title.slice(0, 50)}`)));
  assistantHead.replaceChildren(
    h('div', {class: 'row'}, h('strong', {style: 'flex:1'}, 'Claude'),
      status ? h('span', {class: 'muted', style: 'font-size:.75rem'}, `${status.model} · effort ${status.effort}`) : null,
      h('button', {class: 'small', type: 'button', onclick: () => setAssistantOpen(false)}, 'Close')),
    runPicker,
    h('div', {class: 'muted', style: 'font-size:.75rem'},
      checkRun() ? 'A round of checks the observer ran itself, read-only and without an AI model. Each reading is a step; each result names the steps it rests on.' : terminalRun() ? `Claude Code ${liveRun() ? 'working' : 'session'} from the terminal on the lab PC; you approve its changes there. This page follows a live session: Claude Code signs your focused view in as the test account and reads and clicks in it, each element highlighted. Pause or Take over holds its next action.` : status ? `Reads the lab as ${status.read_account || 'the observer account'}${status.change_account ? `, changes Splunk as ${status.change_account}` : ''}; every change waits for your approval. Open “Evidence sent to Claude” on any step to see exactly what left this workstation.` : '',
      run ? ` · Run ${run.id}, ${run.status.replaceAll('_', ' ')}${usage.length ? `, ${tokens[0].toLocaleString()} in / ${tokens[1].toLocaleString()} out tokens` : ''}` : ''));
  if (run && liveRun()) assistantHead.append(h('div', {class: 'row'},
    pageRun.paused
      ? h('button', {type: 'button', title: 'Let Claude act in the shared view again', onclick: () => controlRun('resume')}, 'Hand back to Claude')
      : [h('button', {type: 'button', title: 'Hold Claude’s next action in the shared view', onclick: () => controlRun('pause')}, 'Pause'),
         h('button', {type: 'button', title: 'Use the view yourself; Claude waits until you hand it back', onclick: () => controlRun('takeover')}, 'Take over')],
    h('span', {class: 'muted', style: 'font-size:.75rem'}, pageRun.paused ? 'Claude’s next action waits for you.' : 'Claude acts in your focused view.')));
  if (run) assistantHead.append(runRecord(run));
  const nearBottom = trail.scrollHeight - trail.scrollTop - trail.clientHeight < 80;
  const steps = [...assistant.events.values()].sort((a, b) => a.seq - b.seq).map(item => {
    const node = stepNode(item);
    if (node) { node.dataset.seq = item.seq; node.title = node.title || `Step #${item.seq}`; }
    return node;
  }).filter(Boolean);
  if (liveRun() && assistant.run.status === 'running') steps.push(h('div', {class: 'muted'}, checkRun() ? 'Checks are running…' : terminalRun() ? 'Claude Code is working in the terminal…' : 'Claude is working…'));
  if (!steps.length) steps.push(h('div', {class: 'muted'}, 'Ask a question about the lab (“Why is p-hq-sh1 red?”), or ask for something to be done (“Restart the alpha indexers one at a time and show me the cluster recovering”). Claude opens the screens it is looking at in this window.'));
  trail.replaceChildren(...steps);
  if (nearBottom) trail.scrollTop = trail.scrollHeight;
  const parts = [];
  if (assistant.error) parts.push(h('div', {class: 'notice'}, assistant.error));
  if (status && !status.sdk_available) parts.push(h('div', {class: 'notice'}, 'The anthropic Python package is not installed for this observer. Start it with the project’s .venv/bin/python.'));
  if (status && !status.configured) {
    const keyInput = h('input', {type: 'password', placeholder: 'sk-ant-…', autocomplete: 'off', 'aria-label': 'Anthropic API key'});
    parts.push(h('div', {}, h('div', {class: 'muted', style: 'margin-bottom:.3rem'}, 'Add an Anthropic API key (console.anthropic.com → API keys). It is saved only on the lab PC in a file only you can read, and never shown again.'),
      keyInput, h('div', {class: 'row', style: 'margin-top:.4rem'}, h('button', {class: 'primary', type: 'button', onclick: () => saveKey(keyInput.value)}, 'Save key'))));
  } else if (status) {
    parts.push(promptInput, h('div', {class: 'row'},
      h('button', {class: 'primary', type: 'button', disabled: assistant.busy || activeRun(), onclick: sendPrompt}, run && !activeRun() && !terminalRun() && !checkRun() ? 'Send follow-up' : 'Send'),
      activeRun() ? h('button', {class: 'danger', type: 'button', onclick: async () => { await post(`/observer/api/assistant/runs/${encodeURIComponent(run.id)}/stop`); fetchRun(run.id); }}, 'Stop') : null,
      h('span', {class: 'muted', style: 'font-size:.75rem;flex:1'}, '⌘/Ctrl + Enter to send'),
      h('button', {class: 'small', type: 'button', title: `Key ${status.hint || ''} from ${status.source || ''}`, onclick: () => { if (confirm('Remove the saved Anthropic API key from the lab PC?')) saveKey(''); }}, 'Remove key')));
  }
  composer.replaceChildren(...parts);
}
document.getElementById('assistant-toggle').addEventListener('click', () => setAssistantOpen(!assistant.open));
try { if (localStorage.getItem('assistant-open')) setAssistantOpen(true); } catch (_error) { /* storage unavailable */ }

// --- wiring -------------------------------------------------------------------------
for (const button of document.querySelectorAll('nav button')) button.addEventListener('click', () => {
  tab = button.dataset.tab;
  if (tab === 'inbox') loadInbox();
  render();
});
document.getElementById('discover').addEventListener('click', async () => { await post('/observer/api/discover'); setTimeout(refresh, 8000); });
document.getElementById('capture').addEventListener('click', async () => { await post('/observer/api/captures'); refresh(); });
window.addEventListener('hashchange', () => { readAddress(); render(); });
(async () => {
  await loadLayout();
  await refresh();
  connectEvents();
  loadInbox();
  // Without the event stream the page asks every 20 seconds; with it, this only renews the shown times.
  setInterval(() => { if (!eventsOpen()) refresh(); else renderStatusbar(); }, 20000);
})();
