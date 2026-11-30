const express = require('express');
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { fetch, ProxyAgent, Agent } = require('undici');
const { SocksClient } = require('socks');

process.on('uncaughtException', (err) => {
  console.error('UNCAUGHT EXCEPTION:', err);
});

process.on('unhandledRejection', (err) => {
  console.error('UNHANDLED REJECTION:', err);
});

const app = express();
const PORT = process.env.PORT || 3000;

const SELF_PING_MS = 8 * 60 * 1000;
const MAX_RETRIES_ON_LOST = Number(process.env.MAX_RETRIES_ON_LOST || 3);
const RETRY_GAP_MS = Number(process.env.RETRY_GAP_MS || 200);
const ACTIVE_CONCURRENT = Number(process.env.ACTIVE_CONCURRENT || 1000);
const SCAN_CONCURRENT = Number(process.env.SCAN_CONCURRENT || 1000);
const SCAN_INTERVAL_MS = Number(process.env.SCAN_INTERVAL_MS || 250);
const MAX_CACHED_AGENTS = 100;
const MAX_ACTIVE_PROXIES = Number(process.env.MAX_ACTIVE_PROXIES || Infinity);

const UA_FAMILIES = [
  (v) =>
    `Mozilla/5.0 (Linux; Android ${v.android}; ${v.device}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Mobile Safari/537.36`,
  (v) =>
    `Mozilla/5.0 (Linux; Android ${v.android}; ${v.device}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Safari/537.36`,
  (v) =>
    `Mozilla/5.0 (iPhone; CPU iPhone OS ${v.ios} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${v.safari}.0 Mobile/15E148 Safari/604.1`,
  (v) =>
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Safari/537.36`,
  (v) =>
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${v.ff}.0) Gecko/20100101 Firefox/${v.ff}.0`,
  (v) =>
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Safari/537.36 Edg/${v.chrome}.0.${v.build}.${v.patch}`,
  (v) =>
    `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Safari/537.36`,
  (v) =>
    `Mozilla/5.0 (Macintosh; Intel Mac OS X 14_${v.macMinor}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${v.safari}.0 Safari/605.1.15`,
  (v) =>
    `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v.chrome}.0.${v.build}.${v.patch} Safari/537.36`,
  (v) =>
    `Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:${v.ff}.0) Gecko/20100101 Firefox/${v.ff}.0`,
];

const ANDROID_VERSIONS = ['11', '12', '13', '14', '15'];
const ANDROID_DEVICES = [
  'SM-S928B',
  'SM-S918B',
  'SM-A546E',
  'SM-A556B',
  'Pixel 8 Pro',
  'Pixel 8',
  'Pixel 7a',
  '23127PN0CG',
  'M2101K6G',
  'CPH2581',
];
const IOS_VERSIONS = ['16_6', '17_2', '17_4', '17_5', '18_0', '18_1'];
const SAFARI_VERSIONS = ['16', '17', '18'];
const CHROME_VERSIONS = [122, 123, 124, 125, 126, 127, 128];
const FIREFOX_VERSIONS = [125, 126, 127, 128, 129];
const MAC_MINORS = ['2', '3', '4', '5'];
const ACCEPT_LANGUAGES = [
  'en-US,en;q=0.9',
  'en-GB,en;q=0.8',
  'fil-PH,fil;q=0.9,en;q=0.8',
];

function randInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randItem(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

function pickUserAgent() {
  const family = randItem(UA_FAMILIES);
  return family({
    android: randItem(ANDROID_VERSIONS),
    device: randItem(ANDROID_DEVICES),
    ios: randItem(IOS_VERSIONS),
    safari: randItem(SAFARI_VERSIONS),
    chrome: randItem(CHROME_VERSIONS),
    ff: randItem(FIREFOX_VERSIONS),
    macMinor: randItem(MAC_MINORS),
    build: randInt(5800, 6650),
    patch: randInt(20, 190),
  });
}

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function normalizeProxyEntry(rawLine) {
  const trimmed = String(rawLine || '').trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  if (/^[a-z0-9+.-]+:\/\//i.test(trimmed)) {
    if (/^(https?|socks[45]):\/\//i.test(trimmed)) {
      return trimmed;
    }
    return null;
  }

  return `http://${trimmed}`;
}

function loadProxies(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const rawLines = fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .map(normalizeProxyEntry)
    .filter(Boolean);

  const unique = Array.from(new Set(rawLines));

  for (let i = unique.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [unique[i], unique[j]] = [unique[j], unique[i]];
  }
  return unique;
}

const fallbackList = loadProxies(path.join(__dirname, 'list.txt'));
const agentCache = new Map();
const inFlightProxies = new Set();

function getProxyModeLabel(proxyUrl) {
  if (!proxyUrl || proxyUrl === 'DIRECT') return 'DIRECT';
  const match = String(proxyUrl).match(/^(https?|socks[45]):\/\//i);
  return match ? match[1].toUpperCase() : 'HTTP';
}

function parseSocksProxy(proxyUrl) {
  const parsed = new URL(proxyUrl);
  const type = parsed.protocol.startsWith('socks4') ? 4 : 5;
  const proxy = {
    ipaddress: parsed.hostname,
    port: Number(parsed.port || 1080),
    type,
  };
  if (parsed.username) proxy.userId = decodeURIComponent(parsed.username);
  if (parsed.password) proxy.password = decodeURIComponent(parsed.password);
  return proxy;
}

function createSocksUndiciAgent(proxyUrl, timeoutMs) {
  const proxy = parseSocksProxy(proxyUrl);
  return new Agent({
    keepAliveTimeout: 45_000,
    keepAliveMaxTimeout: 90_000,
    pipelining: 1,
    connect({ hostname, port, protocol }, callback) {
      const destPort = Number(port || (protocol === 'https:' ? 443 : 80));
      SocksClient.createConnection({
        proxy,
        command: 'connect',
        destination: {
          host: hostname,
          port: destPort,
        },
        timeout: Math.max(1500, timeoutMs),
      })
        .then((info) => {
          if (protocol === 'https:') {
            const tlsSocket = tls.connect({
              socket: info.socket,
              servername: hostname,
              rejectUnauthorized: false,
            });
            tlsSocket.once('secureConnect', () => callback(null, tlsSocket));
            tlsSocket.once('error', (err) => {
              info.socket.destroy();
              callback(err);
            });
            return;
          }
          callback(null, info.socket);
        })
        .catch((err) => {
          callback(err || new Error('SOCKS_CONNECT_FAILED'));
        });
    },
  });
}

function createDispatcher(proxyUrl, timeoutMs = 4500) {
  if (!proxyUrl || proxyUrl === 'DIRECT') return undefined;
  if (/^socks[45]:\/\//i.test(proxyUrl)) {
    return createSocksUndiciAgent(proxyUrl, timeoutMs);
  }
  const isHttpsProxy = /^https:\/\//i.test(proxyUrl);
  return new ProxyAgent({
    uri: proxyUrl,
    keepAliveTimeout: 45_000,
    keepAliveMaxTimeout: 90_000,
    pipelining: 1,
    ...(isHttpsProxy
      ? {
          requestTls: { rejectUnauthorized: false },
          proxyTls: { rejectUnauthorized: false },
        }
      : {}),
  });
}

function closeDispatcher(dispatcher) {
  if (dispatcher && typeof dispatcher.close === 'function') {
    dispatcher.close().catch(() => {});
  }
}

function getPinnedAgent(proxyUrl, timeoutMs = 4500) {
  if (!proxyUrl || proxyUrl === 'DIRECT') return undefined;
  if (!agentCache.has(proxyUrl)) {
    if (agentCache.size >= MAX_CACHED_AGENTS) {
      const oldestKey = agentCache.keys().next().value;
      dropProxyAgent(oldestKey);
    }
    agentCache.set(proxyUrl, createDispatcher(proxyUrl, timeoutMs));
  }
  return agentCache.get(proxyUrl);
}

function dropProxyAgent(proxyUrl) {
  const existing = agentCache.get(proxyUrl);
  if (existing) {
    agentCache.delete(proxyUrl);
    closeDispatcher(existing);
  }
}

function withProtocol(proxyUrl, proto) {
  try {
    const u = new URL(proxyUrl);
    u.protocol = `${proto}:`;
    return u.toString();
  } catch {
    return null;
  }
}

function buildFallbackCandidates(proxyUrl) {
  const match = String(proxyUrl || '').match(/^(https?|socks[45]):\/\//i);
  if (!match) return [];
  const current = match[1].toLowerCase();
  const order =
    current === 'https'
      ? ['http', 'socks5', 'socks4']
      : current === 'http'
        ? ['socks5', 'socks4']
        : current === 'socks5'
          ? ['socks4', 'http']
          : ['socks5', 'http'];

  const list = [];
  for (const proto of order) {
    const alt = withProtocol(proxyUrl, proto);
    if (alt && alt !== proxyUrl && !list.includes(alt)) {
      list.push(alt);
    }
    if (list.length >= 2) break;
  }
  return list;
}

function normalizeUrl(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('Empty URL');
  if (!/^https?:\/\//i.test(raw)) {
    raw = `https://${raw}`;
  }
  const parsed = new URL(raw);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Invalid protocol');
  }
  return parsed.toString();
}

let runner = {
  running: false,
  activeWorkers: 0,
  scanWorkers: 0,
  targetUrl: process.env.TARGET_URL || '',
  publicUrl: process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_URL || '',
  intervalMs: Number(process.env.INTERVAL_MS || 250),
  timeoutMs: Number(process.env.TIMEOUT_MS || 4500),
  fallbackIndex: 0,
  workingIndex: 0,
  activeTimerId: null,
  scanTimerId: null,
  keepAliveId: null,
  totalReq: 0,
  keepAlivePings: 0,
  workingList: new Map(), // proxy -> { lastRefreshAt, hits } (no expiration)
  logs: [],
  errorLogs: [],
};

function addLog(text, isErr = false) {
  const time = new Date().toLocaleTimeString([], {
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });
  const entry = { line: `[${time}] ${text}`, isErr };

  if (isErr) {
    runner.errorLogs.unshift(entry);
    if (runner.errorLogs.length > 5) {
      runner.errorLogs.length = 5;
    }
  } else {
    runner.logs.unshift(entry);
    if (runner.logs.length > 5) {
      runner.logs.length = 5;
    }
  }

  console.log(`[${time}] ${text}`);
}

function addWorkingProxy(proxyUrl) {
  if (runner.workingList.has(proxyUrl)) {
    const existing = runner.workingList.get(proxyUrl);
    existing.lastRefreshAt = Date.now();
    return;
  }
  if (runner.workingList.size >= MAX_ACTIVE_PROXIES) {
    const oldestKey = runner.workingList.keys().next().value;
    runner.workingList.delete(oldestKey);
    dropProxyAgent(oldestKey);
  }
  runner.workingList.set(proxyUrl, {
    lastRefreshAt: Date.now(),
    hits: 1,
  });
}

function getPinnedList() {
  const now = Date.now();
  const list = [];
  for (const [proxy, meta] of runner.workingList.entries()) {
    list.push({
      proxy,
      mode: getProxyModeLabel(proxy),
      persistent: true,
      hits: meta?.hits || 1,
      secSinceRefresh: Math.max(0, Math.floor((now - (meta?.lastRefreshAt || now)) / 1000)),
    });
  }
  return list;
}

function pickNextFallbackProxy() {
  if (fallbackList.length === 0) return 'DIRECT';
  const total = fallbackList.length;
  for (let i = 0; i < 20; i += 1) {
    const candidate = fallbackList[runner.fallbackIndex % total];
    runner.fallbackIndex += 1;
    if (!inFlightProxies.has(candidate) && !runner.workingList.has(candidate)) {
      return candidate;
    }
  }
  const fallback = fallbackList[runner.fallbackIndex % total];
  runner.fallbackIndex += 1;
  return fallback;
}

function pickNextWorkingProxy() {
  const keys = Array.from(runner.workingList.keys()).filter(
    (p) => !inFlightProxies.has(p)
  );
  if (keys.length === 0) return null;
  const proxy = keys[runner.workingIndex % keys.length];
  runner.workingIndex += 1;
  return proxy;
}

function formatErrorReason(err) {
  if (err?.name === 'AbortError') return 'TIMEOUT';
  const code = err?.cause?.code || err?.code;
  if (code) return String(code).slice(0, 24);
  return String(err?.cause?.message || err?.message || 'LOST CONN').slice(0, 28);
}

async function sendSingleGet(proxyUrl, useCachedAgent = false) {
  runner.totalReq += 1;
  const tempDispatcher = useCachedAgent
    ? undefined
    : createDispatcher(proxyUrl, runner.timeoutMs);
  const dispatcher = useCachedAgent
    ? getPinnedAgent(proxyUrl, runner.timeoutMs)
    : tempDispatcher;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), runner.timeoutMs);

  try {
    const res = await fetch(runner.targetUrl, {
      method: 'GET',
      dispatcher,
      signal: controller.signal,
      headers: {
        'User-Agent': pickUserAgent(),
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': randItem(ACCEPT_LANGUAGES),
        Connection: 'keep-alive',
      },
    });

    await res.arrayBuffer().catch(() => {});

    if (res.status >= 200 && res.status < 400) {
      return { ok: true, status: res.status };
    }
    return { ok: false, reason: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, reason: formatErrorReason(err) };
  } finally {
    clearTimeout(timer);
    if (tempDispatcher) {
      closeDispatcher(tempDispatcher);
    }
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function runActiveKeepAliveTask() {
  if (!runner.running || !runner.targetUrl) return;
  if (runner.activeWorkers >= ACTIVE_CONCURRENT) return;

  const activeProxy = pickNextWorkingProxy();
  if (!activeProxy) return;

  runner.activeWorkers += 1;
  inFlightProxies.add(activeProxy);

  const mode = getProxyModeLabel(activeProxy);
  const cleanActive = activeProxy.replace(/^(https?|socks[45]):\/\//i, '');

  try {
    const initial = await sendSingleGet(activeProxy, true);

    if (initial.ok) {
      const meta = runner.workingList.get(activeProxy);
      if (meta) {
        meta.lastRefreshAt = Date.now();
        meta.hits += 1;
      }
      addLog(`${initial.status} REFRESH [${mode}] // ${cleanActive}`, false);
      return;
    }

    for (let attempt = 1; attempt <= MAX_RETRIES_ON_LOST; attempt += 1) {
      if (!runner.running) return;
      addLog(
        `LOST [${mode}] // ${cleanActive} (${initial.reason}) -> RETRY ${attempt}/${MAX_RETRIES_ON_LOST}`,
        true
      );
      await sleep(RETRY_GAP_MS);
      const retryRes = await sendSingleGet(activeProxy, true);
      if (retryRes.ok) {
        const meta = runner.workingList.get(activeProxy);
        if (meta) {
          meta.lastRefreshAt = Date.now();
          meta.hits += 1;
        }
        addLog(
          `${retryRes.status} RECOVERED [${mode}] // ${cleanActive}`,
          false
        );
        return;
      }
    }

    runner.workingList.delete(activeProxy);
    dropProxyAgent(activeProxy);
    addLog(`DROP [${mode}] // ${cleanActive} -> KUHA SA LIST.TXT`, true);
  } finally {
    inFlightProxies.delete(activeProxy);
    runner.activeWorkers = Math.max(0, runner.activeWorkers - 1);
  }
}

async function runScannerTask() {
  if (!runner.running || !runner.targetUrl) return;
  if (runner.scanWorkers >= SCAN_CONCURRENT) return;

  // Kapag marami nang active na nire-refresh, bahagyang magpapahinahon ang scanner
  // para nakatutok sa active multitask habang tuloy pa rin ang pag-scan.
  const activeCount = runner.workingList.size;
  if (activeCount >= MAX_ACTIVE_PROXIES) return;
  if (activeCount >= 20 && runner.scanWorkers >= Math.max(2, Math.floor(SCAN_CONCURRENT / 2))) {
    return;
  }

  runner.scanWorkers += 1;
  const nextProxy = pickNextFallbackProxy();
  inFlightProxies.add(nextProxy);

  try {
    let result = await sendSingleGet(nextProxy, false);
    let finalProxy = nextProxy;

    if (!result.ok) {
      const candidates = buildFallbackCandidates(nextProxy);
      for (const altProxy of candidates) {
        if (!runner.running) return;
        const altTry = await sendSingleGet(altProxy, false);
        if (altTry.ok) {
          result = altTry;
          finalProxy = altProxy;
          break;
        }
      }
    }

    const finalMode = getProxyModeLabel(finalProxy);
    const cleanFinal = finalProxy.replace(/^(https?|socks[45]):\/\//i, '');

    if (result.ok) {
      addWorkingProxy(finalProxy);
      getPinnedAgent(finalProxy, runner.timeoutMs);
      addLog(
        `${result.status} OK [${finalMode}] // ${cleanFinal} -> ADDED TO ACTIVE`,
        false
      );
    } else {
      addLog(`ERR [${finalMode}] // ${cleanFinal} -> ${result.reason}`, true);
    }
  } finally {
    inFlightProxies.delete(nextProxy);
    runner.scanWorkers = Math.max(0, runner.scanWorkers - 1);
  }
}

async function sendKeepAlivePing() {
  if (!runner.running) return;
  const baseUrl = runner.publicUrl || `http://127.0.0.1:${PORT}`;
  const healthUrl = `${baseUrl.replace(/\/+$/, '')}/api/health`;

  try {
    await fetch(healthUrl, { signal: AbortSignal.timeout(5000) });
    runner.keepAlivePings += 1;
  } catch {
    // Ignore transient keep-alive ping errors
  }
}

function startKeepAlive() {
  stopKeepAlive();
  sendKeepAlivePing();
  runner.keepAliveId = setInterval(sendKeepAlivePing, SELF_PING_MS);
}

function stopKeepAlive() {
  if (runner.keepAliveId) {
    clearInterval(runner.keepAliveId);
    runner.keepAliveId = null;
  }
}

function startLoop() {
  stopLoop();
  runner.running = true;
  runActiveKeepAliveTask();
  runScannerTask();
  runner.activeTimerId = setInterval(runActiveKeepAliveTask, runner.intervalMs);
  runner.scanTimerId = setInterval(runScannerTask, SCAN_INTERVAL_MS);
  startKeepAlive();
}

function stopLoop() {
  if (runner.activeTimerId) {
    clearInterval(runner.activeTimerId);
    runner.activeTimerId = null;
  }
  if (runner.scanTimerId) {
    clearInterval(runner.scanTimerId);
    runner.scanTimerId = null;
  }
  stopKeepAlive();
  runner.running = false;
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true, running: runner.running, ts: Date.now() });
});

app.get('/api/status', (req, res) => {
  const pinned = getPinnedList();
  res.json({
    running: runner.running,
    targetUrl: runner.targetUrl,
    proxyCount: fallbackList.length,
    workingCount: pinned.length,
    totalReq: runner.totalReq,
    keepAlivePings: runner.keepAlivePings,
    pinned,
    logs: runner.logs,
    errorLogs: runner.errorLogs,
  });
});

app.post('/api/start', (req, res) => {
  try {
    const cleanUrl = normalizeUrl(req.body?.targetUrl);
    runner.targetUrl = cleanUrl;
    startLoop();
    res.json({ ok: true, running: runner.running, targetUrl: runner.targetUrl });
  } catch {
    res.status(400).json({ error: 'Invalid website URL.' });
  }
});

app.post('/api/stop', (req, res) => {
  stopLoop();
  res.json({ ok: true, running: runner.running });
});

app.post('/api/reset', (req, res) => {
  runner.totalReq = 0;
  runner.keepAlivePings = 0;
  runner.workingList.clear();
  for (const agent of agentCache.values()) {
    closeDispatcher(agent);
  }
  agentCache.clear();
  runner.logs = [];
  runner.errorLogs = [];
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(
    `Server listening on port ${PORT} (${fallbackList.length} proxies loaded from list.txt).`
  );
});
