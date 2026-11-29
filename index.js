const express = require('express');
const fs = require('fs');
const path = require('path');
const { fetch, ProxyAgent } = require('undici');

const app = express();
const PORT = process.env.PORT || 3000;

const KEEP_ALIVE_MS = 35_000; // Tagal ng kapit ng gumaganang proxy
const SELF_PING_MS = 8 * 60 * 1000; // Para gising ang instance habang tumatakbo
const MAX_RETRIES_ON_LOST = 2; // Ilang beses agad ire-retry bago bumitaw
const RETRY_GAP_MS = 200; // Maikling pagitan bago mag-retry para smooth
const MAX_CONCURRENT = 3; // Sabay-sabay na workers para hindi mabitin ang flow

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function loadProxies(filePath) {
  if (!fs.existsSync(filePath)) return [];
  return fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((raw) =>
      raw.startsWith('http://') || raw.startsWith('https://') ? raw : `http://${raw}`
    );
}

const fallbackList = loadProxies(path.join(__dirname, 'list.txt'));
const agentCache = new Map();
const inFlightProxies = new Set();

function getAgentForProxy(proxyUrl) {
  if (!proxyUrl || proxyUrl === 'DIRECT') return undefined;
  if (!agentCache.has(proxyUrl)) {
    agentCache.set(
      proxyUrl,
      new ProxyAgent({
        uri: proxyUrl,
        keepAliveTimeout: 45_000,
        keepAliveMaxTimeout: 90_000,
        pipelining: 1,
      })
    );
  }
  return agentCache.get(proxyUrl);
}

function dropProxyAgent(proxyUrl) {
  const existing = agentCache.get(proxyUrl);
  if (existing) {
    agentCache.delete(proxyUrl);
    existing.close().catch(() => {});
  }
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
  targetUrl: process.env.TARGET_URL || '',
  publicUrl: process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_URL || '',
  intervalMs: Number(process.env.INTERVAL_MS || 1200),
  timeoutMs: Number(process.env.TIMEOUT_MS || 6500),
  fallbackIndex: 0,
  workingIndex: 0,
  timerId: null,
  keepAliveId: null,
  totalReq: 0,
  keepAlivePings: 0,
  workingList: new Map(), // gumanang proxy list: proxy -> expiresAt (ms)
  logs: [], // max 5 items: { line, isErr }
};

function addLog(text, isErr = false) {
  const time = new Date().toLocaleTimeString([], {
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });
  runner.logs.unshift({ line: `[${time}] ${text}`, isErr });
  if (runner.logs.length > 5) {
    runner.logs.length = 5;
  }
  console.log(`[${time}] ${text}`);
}

function pruneExpiredWorking() {
  const now = Date.now();
  for (const [proxy, exp] of runner.workingList.entries()) {
    if (exp <= now) {
      runner.workingList.delete(proxy);
      dropProxyAgent(proxy);
    }
  }
}

function getPinnedList() {
  pruneExpiredWorking();
  const now = Date.now();
  const list = [];
  for (const [proxy, exp] of runner.workingList.entries()) {
    list.push({
      proxy,
      secLeft: Math.max(1, Math.ceil((exp - now) / 1000)),
    });
  }
  return list;
}

function pickNextFallbackProxy() {
  if (fallbackList.length === 0) return 'DIRECT';
  const total = fallbackList.length;
  for (let i = 0; i < total; i += 1) {
    const candidate = fallbackList[runner.fallbackIndex % total];
    runner.fallbackIndex += 1;
    if (!inFlightProxies.has(candidate)) {
      return candidate;
    }
  }
  const fallback = fallbackList[runner.fallbackIndex % total];
  runner.fallbackIndex += 1;
  return fallback;
}

function pickNextWorkingProxy() {
  pruneExpiredWorking();
  const keys = Array.from(runner.workingList.keys()).filter(
    (p) => !inFlightProxies.has(p)
  );
  if (keys.length === 0) return null;
  const proxy = keys[runner.workingIndex % keys.length];
  runner.workingIndex += 1;
  return proxy;
}

async function sendSingleGet(proxyUrl) {
  runner.totalReq += 1;
  const dispatcher = getAgentForProxy(proxyUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), runner.timeoutMs);

  try {
    const res = await fetch(runner.targetUrl, {
      method: 'GET',
      dispatcher,
      signal: controller.signal,
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        Connection: 'keep-alive',
      },
    });

    await res.arrayBuffer().catch(() => {});

    if (res.status >= 200 && res.status < 400) {
      return { ok: true, status: res.status };
    }
    return { ok: false, reason: `HTTP ${res.status}` };
  } catch (err) {
    const reason =
      err?.name === 'AbortError'
        ? 'TIMEOUT'
        : (err?.message || 'LOST CONN').slice(0, 28);
    return { ok: false, reason };
  } finally {
    clearTimeout(timer);
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function runWorkerTask() {
  if (!runner.running || !runner.targetUrl) return;
  if (runner.activeWorkers >= MAX_CONCURRENT) return;

  runner.activeWorkers += 1;
  let lockedProxy = null;

  try {
    // 1. Subukan muna ang gumanang proxy mula sa workingList
    const activeProxy = pickNextWorkingProxy();
    if (activeProxy) {
      lockedProxy = activeProxy;
      inFlightProxies.add(activeProxy);

      const cleanActive = activeProxy.replace(/^https?:\/\//i, '');
      const initial = await sendSingleGet(activeProxy);

      if (initial.ok) {
        runner.workingList.set(activeProxy, Date.now() + KEEP_ALIVE_MS);
        addLog(`${initial.status} OK // ${cleanActive} -> NAKAKAPIT`, false);
        return;
      }

      // 2. Nag-lost connection / error -> agad na i-retry nang smooth
      let recovered = false;
      for (let attempt = 1; attempt <= MAX_RETRIES_ON_LOST; attempt += 1) {
        if (!runner.running) return;
        addLog(
          `LOST // ${cleanActive} (${initial.reason}) -> RETRY ${attempt}/${MAX_RETRIES_ON_LOST}`,
          true
        );
        await sleep(RETRY_GAP_MS);
        const retryRes = await sendSingleGet(activeProxy);
        if (retryRes.ok) {
          runner.workingList.set(activeProxy, Date.now() + KEEP_ALIVE_MS);
          addLog(`${retryRes.status} RECOVERED // ${cleanActive} -> NAKAKAPIT`, false);
          recovered = true;
          break;
        }
      }

      if (recovered) return;

      // 3. Kung bigo pa rin sa retry, alisin sa workingList at palitan mula sa List.txt
      runner.workingList.delete(activeProxy);
      dropProxyAgent(activeProxy);
      inFlightProxies.delete(activeProxy);
      lockedProxy = null;
      addLog(`DROP // ${cleanActive} -> KUHA SA LIST.TXT`, true);
    }

    // 4. Kumuha ng proxy mula sa ibang list (List.txt)
    const nextProxy = pickNextFallbackProxy();
    lockedProxy = nextProxy;
    inFlightProxies.add(nextProxy);

    const cleanNext = nextProxy.replace(/^https?:\/\//i, '');
    const result = await sendSingleGet(nextProxy);

    if (result.ok) {
      runner.workingList.set(nextProxy, Date.now() + KEEP_ALIVE_MS);
      addLog(`${result.status} OK // ${cleanNext} -> ADDED TO ACTIVE`, false);
    } else {
      runner.workingList.delete(nextProxy);
      dropProxyAgent(nextProxy);
      addLog(`ERR // ${cleanNext} -> ${result.reason}`, true);
    }
  } finally {
    if (lockedProxy) {
      inFlightProxies.delete(lockedProxy);
    }
    runner.activeWorkers = Math.max(0, runner.activeWorkers - 1);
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
  runWorkerTask();
  runner.timerId = setInterval(runWorkerTask, runner.intervalMs);
  startKeepAlive();
}

function stopLoop() {
  if (runner.timerId) {
    clearInterval(runner.timerId);
    runner.timerId = null;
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
    agent.close().catch(() => {});
  }
  agentCache.clear();
  runner.logs = [];
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(
    `Server listening on port ${PORT} (${fallbackList.length} proxies in List.txt).`
  );
});
