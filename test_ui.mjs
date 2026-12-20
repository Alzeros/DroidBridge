import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const browserCandidates = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe'),
  path.join(process.env.LOCALAPPDATA || '', 'Microsoft\\Edge\\Application\\msedge.exe'),
];

const state = {
  proxy: {
    enabled: true,
    host: '127.0.0.1',
    port: 5038,
    listen_port: 10086,
    rules_file: 'rules.yaml',
    app_whitelist_enabled: true,
  },
  proxy_online: true,
  proxy_url: 'http://127.0.0.1:10086',
  proxy_latency_ms: 12,
  proxy_upstream_online: true,
  proxy_upstream_url: 'http://127.0.0.1:5038',
  routing_rules_error: '',
  routing_rules_file: 'rules.yaml',
  proxy_upstream_latency_ms: 8,
  tray_active: false,
  adb_serial: '',
  proxy_events: [
    { time: '14:02:11', host: 'www.xiaohongshu.com', action: 'PROXY', ok: true, rule: 'DOMAIN-SUFFIX,xiaohongshu.com,PROXY' },
    { time: '14:02:09', host: 'www.baidu.com', action: 'DIRECT', ok: true, rule: 'DOMAIN-SUFFIX,baidu.com,DIRECT' },
    { time: '14:01:58', host: 'example.com', action: 'ERROR', ok: false, error: '无法建立代理隧道' },
  ],
  adb_path: 'C:\\fake\\adb.exe',
  apps: [{
    id: 'sample-app',
    name: '示例应用',
    exe: 'C:\\Apps\\Example\\app.exe',
    args: '',
    kind: 'electron',
    effective_kind: 'electron',
    exists: true,
    resolved_exe: 'C:\\Apps\\Example\\app.exe',
    running: true,
    profile_running: false,
    note: '用于界面布局验证',
    detected_kind: 'electron',
    evidence: ['package.json'],
  }, {
    id: 'sample-app-no-note',
    name: '无备注应用',
    exe: 'C:\\Apps\\Other\\other.exe',
    args: '',
    kind: 'electron',
    effective_kind: 'electron',
    exists: true,
    resolved_exe: 'C:\\Apps\\Other\\other.exe',
    running: false,
    profile_running: false,
    note: '',
    detected_kind: 'electron',
    evidence: ['package.json'],
  }],
};

const adbState = {
  adb_found: true,
  adb_path: 'C:\\fake\\adb.exe',
  adb_source: 'bundled',
  devices: [{ serial: 'SERIAL123', model: 'Test Phone', state: 'device' }],
  forwards: [{ serial: 'SERIAL123', local: 'tcp:5038', remote: 'tcp:5038' }],
  upstream_port: 5038,
  error: '',
};

const desktopToken = 'ui-test-token';

function findBrowser() {
  const browser = process.env.DROIDBRIDGE_TEST_BROWSER || browserCandidates.find((candidate) => candidate && requireExists(candidate));
  assert.ok(browser, 'Chrome or Edge is required for UI tests');
  return browser;
}

function requireExists(filePath) {
  return existsSync(filePath);
}

async function startServer() {
  const html = (await readFile(path.join(root, 'index.html'), 'utf8')).replace('__DROIDBRIDGE_TOKEN__', desktopToken);
  const iconSvg = await readFile(path.join(root, 'droidbridge.svg'));
  const iconPng = await readFile(path.join(root, 'droidbridge.png'));
  const iconIco = await readFile(path.join(root, 'droidbridge.ico'));
  const requests = [];
  const wsMessages = [];
  const wsClients = new Set();
  let rulesText = 'rules:\n  - DOMAIN-SUFFIX,baidu.com,DIRECT\n  - MATCH,PROXY\n';
  let exitIpCalls = 0;
  let activeConnections = [
    {
      id: 'c1',
      host: 'api.anthropic.com',
      port: 443,
      target: 'api.anthropic.com:443',
      protocol: 'HTTPS',
      action: 'PROXY',
      rule: 'DOMAIN-SUFFIX,anthropic.com,PROXY',
      client: '127.0.0.1:53120',
      pid: 1672,
      process: 'app.exe',
      process_path: 'C:\\Apps\\Example\\app.exe',
      ancestors: [],
      started_time: '11:15:02',
      duration_s: 138,
      tx_bytes: 18432,
      rx_bytes: 1542144,
      tx_bps: 4096,
      rx_bps: 122880,
      active: true,
    },
    {
      id: 'c3',
      host: 'daily-cloudcode-pa.googleapis.com',
      port: 443,
      target: 'daily-cloudcode-pa.googleapis.com:443',
      protocol: 'HTTPS',
      action: 'PROXY',
      rule: 'MATCH,PROXY',
      client: '127.0.0.1:53121',
      pid: 13608,
      process: 'agy.EXE',
      process_path: 'C:\\Users\\SR\\.mirasim\\agents\\antigravity\\current\\bin\\agy.EXE',
      ancestors: [
        { pid: 1672, process: 'app.exe', process_path: 'C:\\Apps\\Example\\app.exe' },
      ],
      started_time: '11:15:20',
      duration_s: 120,
      tx_bytes: 6144,
      rx_bytes: 51200,
      tx_bps: 4096,
      rx_bps: 40960,
      active: true,
    },
    {
      id: 'c2',
      host: 'www.baidu.com',
      port: 443,
      target: 'www.baidu.com:443',
      protocol: 'HTTPS',
      action: 'DIRECT',
      rule: 'DOMAIN-SUFFIX,baidu.com,DIRECT',
      client: '127.0.0.1:53124',
      pid: 8820,
      process: 'chrome.exe',
      process_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      ancestors: [],
      started_time: '11:16:10',
      duration_s: 70,
      tx_bytes: 4096,
      rx_bytes: 98304,
      tx_bps: 0,
      rx_bps: 0,
      active: false,
    },
  ];
  let endedConnections = [
    {
      ...activeConnections[1], id: 'c-ended-recent', host: 'recent.example.test', target: 'recent.example.test:443',
      ended_at: 1796267820, ended_time: '12-03 11:17:00', tx_bytes: 1024, rx_bytes: 2 * 1048576,
    },
    {
      ...activeConnections[1], id: 'c-ended-upload', host: 'upload.example.test', target: 'upload.example.test:443',
      ended_at: 1796267760, ended_time: '12-03 11:16:00', tx_bytes: 321 * 1048576, rx_bytes: 4096,
    },
    {
      ...activeConnections[2], id: 'c-ended-other', host: 'direct.example.test', target: 'direct.example.test:443',
      ended_at: 1796267700, ended_time: '12-03 11:15:00', tx_bytes: 2048, rx_bytes: 512,
    },
  ];
  const initialEndedConnections = endedConnections;
  let endedRevision = 1;
  let processStats = [
    {
      process: 'app.exe',
      process_path: 'C:\\Apps\\Example\\app.exe',
      ancestors: [],
      tx_bytes: 30720,
      rx_bytes: 2097152,
      tx_by_action: { PROXY: 28672, DIRECT: 2048 },
      rx_by_action: { PROXY: 2048000, DIRECT: 49152 },
      tx_bps: 4096,
      rx_bps: 122880,
      conn_count: 5,
      last_seen_time: '11:16:15',
    },
    {
      process: 'agy.EXE',
      process_path: 'C:\\Users\\SR\\.mirasim\\agents\\antigravity\\current\\bin\\agy.EXE',
      ancestors: [
        { process: 'app.exe', process_path: 'C:\\Apps\\Example\\app.exe' },
      ],
      tx_bytes: 20480,
      rx_bytes: 524288,
      tx_by_action: { PROXY: 20480, DIRECT: 0 },
      rx_by_action: { PROXY: 524288, DIRECT: 0 },
      tx_bps: 4096,
      rx_bps: 40960,
      conn_count: 8,
      last_seen_time: '11:16:18',
    },
    {
      process: 'chrome.exe',
      process_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      ancestors: [],
      tx_bytes: 4096,
      rx_bytes: 98304,
      tx_by_action: { PROXY: 0, DIRECT: 4096 },
      rx_by_action: { PROXY: 0, DIRECT: 98304 },
      tx_bps: 0,
      rx_bps: 0,
      conn_count: 2,
      last_seen_time: '11:16:10',
    },
  ];
  const initialProcessStats = processStats;
  const connSnapshot = () => {
    const activeProcs = new Set(activeConnections.map((c) => c.process.toLowerCase()));
    const ps = processStats.map((p) => ({
      ...p,
      tx_bps: activeProcs.has(p.process.toLowerCase()) ? p.tx_bps : 0,
      rx_bps: activeProcs.has(p.process.toLowerCase()) ? p.rx_bps : 0,
    }));
    return {
      ok: true,
      connections: activeConnections,
      total: activeConnections.length,
      total_tx: activeConnections.reduce((acc, c) => acc + c.tx_bytes, 0),
      total_rx: activeConnections.reduce((acc, c) => acc + c.rx_bytes, 0),
      tx_bps: ps.reduce((acc, p) => acc + p.tx_bps, 0),
      rx_bps: ps.reduce((acc, p) => acc + p.rx_bps, 0),
      cumulative_tx: ps.reduce((acc, p) => acc + p.tx_bytes, 0),
      cumulative_rx: ps.reduce((acc, p) => acc + p.rx_bytes, 0),
      stats_since: '11:10:00',
      process_stats: ps,
    };
  };
  let pinnedPhoneApps = [];
  let virtualSessions = [];
  let phoneStatus = {
    ok: true,
    session_id: 'main',
    is_virtual: false,
    package: '',
    app_name: '',
    preset: '',
    running: false,
    starting: false,
    serial: '',
    device_name: '',
    width: 0,
    height: 0,
    screen_off: false,
    quality: '1080',
    max_fps: 60,
    clients: 0,
    server_ready: true,
    error: '',
    sessions: [],
  };
  const sendWsText = (sock, text) => {
    const payload = Buffer.from(text, 'utf8');
    let header;
    if (payload.length < 126) {
      header = Buffer.from([0x81, payload.length]);
    } else {
      header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 126;
      header.writeUInt16BE(payload.length, 2);
    }
    try { sock.write(Buffer.concat([header, payload])); } catch {}
  };
  const broadcastPhoneStatus = () => {
    const text = JSON.stringify({ type: 'status', ...phoneStatus });
    for (const sock of wsClients) sendWsText(sock, text);
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(html);
      return;
    }
    if (url.pathname === '/icon.svg') {
      res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
      res.end(iconSvg);
      return;
    }
    if (url.pathname === '/icon.png') {
      res.setHeader('Content-Type', 'image/png');
      res.end(iconPng);
      return;
    }
    if (url.pathname === '/favicon.ico') {
      res.setHeader('Content-Type', 'image/x-icon');
      res.end(iconIco);
      return;
    }
    if (url.pathname === '/api/app/icon') {
      requests.push({ path: url.pathname, hasUrlToken: url.searchParams.has('token') });
      if (url.searchParams.has('token') || req.headers['x-droidbridge-token'] !== desktopToken) {
        res.writeHead(403).end('{}');
        return;
      }
      res.setHeader('Content-Type', 'image/png');
      res.end(iconPng);
      return;
    }
    if (url.pathname === '/api/state') {
      requests.push({ path: url.pathname });
      res.end(JSON.stringify({
        ...state,
        active_connections: activeConnections.length,
        phone_apps: pinnedPhoneApps,
        phone_sessions: virtualSessions,
      }));
      return;
    }
    if (url.pathname === '/api/connections') {
      requests.push({ path: url.pathname });
      res.end(JSON.stringify(connSnapshot()));
      return;
    }
    if (url.pathname === '/api/connections/history') {
      const revision = url.searchParams.get('revision');
      requests.push({ path: url.pathname, revision });
      const snapshot = { ok: true, revision: endedRevision };
      res.end(JSON.stringify(revision === String(endedRevision)
        ? { ...snapshot, unchanged: true }
        : { ...snapshot, connections: endedConnections, total: endedConnections.length }));
      return;
    }
    if (url.pathname === '/api/connections/close') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      let closed = 0;
      if (parsed.all) {
        closed = activeConnections.length;
        activeConnections = [];
      } else if (parsed.id) {
        const before = activeConnections.length;
        activeConnections = activeConnections.filter((c) => c.id !== parsed.id);
        closed = before - activeConnections.length;
      }
      res.end(JSON.stringify({ ok: true, closed, ...connSnapshot() }));
      return;
    }
    if (url.pathname === '/api/connections/reset-stats') {
      requests.push({ path: url.pathname });
      endedConnections = [];
      endedRevision += 1;
      const activeProcs = new Set(activeConnections.map((c) => c.process.toLowerCase()));
      processStats = processStats
        .filter((p) => activeProcs.has(p.process.toLowerCase()))
        .map((p) => ({ ...p, tx_bytes: 0, rx_bytes: 0, tx_by_action: { PROXY: 0, DIRECT: 0 }, rx_by_action: { PROXY: 0, DIRECT: 0 }, conn_count: activeConnections.filter((c) => c.process.toLowerCase() === p.process.toLowerCase()).length }));
      res.end(JSON.stringify(connSnapshot()));
      return;
    }
    if (url.pathname === '/api/adb/state') {
      res.end(JSON.stringify(adbState));
      return;
    }
    if (url.pathname === '/api/phone/status') {
      const sid = url.searchParams.get('session') || 'main';
      if (sid !== 'main') {
        const hit = virtualSessions.find((s) => s.session_id === sid);
        res.end(JSON.stringify(hit ? {
          ok: true,
          ...hit,
          screen_off: false,
          quality: '1080',
          max_fps: 60,
          clients: 1,
          server_ready: true,
          error: '',
          sessions: virtualSessions,
        } : {
          ok: true,
          session_id: sid,
          is_virtual: true,
          package: '',
          app_name: '',
          preset: '',
          running: false,
          starting: false,
          serial: '',
          device_name: '',
          width: 0,
          height: 0,
          screen_off: false,
          quality: '1080',
          max_fps: 60,
          clients: 0,
          server_ready: true,
          error: '',
          sessions: virtualSessions,
        }));
        return;
      }
      res.end(JSON.stringify({ ...phoneStatus, sessions: virtualSessions }));
      return;
    }
    if (url.pathname === '/api/phone/apps') {
      requests.push({ path: url.pathname });
      res.end(JSON.stringify({
        ok: true,
        serial: 'SERIAL123',
        apps: [
          { name: 'FlClash', package: 'com.follow.clash', system: false },
          { name: '微信', package: 'com.tencent.mm', system: false },
          { name: '三星浏览器', package: 'com.sec.android.app.sbrowser', system: true },
        ],
        sessions: virtualSessions,
      }));
      return;
    }
    if (url.pathname === '/api/phone/app/open') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      const sid = 'app_' + String(parsed.package || '').replace(/[^A-Za-z0-9_]/g, '_');
      const preset = parsed.custom_display ? 'custom' : (parsed.preset || 'phone');
      const presetMap = {
        phone: { dims: [480, 856], win_w: 510, win_h: 947 },
        phone_hd: { dims: [720, 1280], win_w: 500, win_h: 930 },
        tablet: { dims: [960, 600], win_w: 990, win_h: 691 },
        tablet_hd: { dims: [1280, 720], win_w: 1310, win_h: 811 },
        tablet_fhd: { dims: [1600, 900], win_w: 1630, win_h: 991 },
      };
      let dims, winW, winH;
      if (parsed.custom_display) {
        const m = String(parsed.custom_display).match(/^(\d+)x(\d+)/);
        dims = m ? [Number(m[1]), Number(m[2])] : [960, 600];
        winW = 0; winH = 0;
      } else {
        const cfg = presetMap[preset] || presetMap.phone;
        dims = cfg.dims;
        winW = cfg.win_w;
        winH = cfg.win_h;
      }
      const sess = {
        session_id: sid,
        running: true,
        starting: false,
        is_virtual: true,
        serial: parsed.serial || 'SERIAL123',
        device_name: 'SM-G9730',
        package: parsed.package,
        app_name: parsed.name || parsed.package,
        preset,
        ime_policy: parsed.ime_policy || 'local',
        width: dims[0],
        height: dims[1],
        clients: 1,
      };
      virtualSessions = virtualSessions.filter((s) => s.session_id !== sid).concat([sess]);
      res.end(JSON.stringify({
        ok: true,
        session_id: sid,
        status: { ok: true, ...sess, sessions: virtualSessions },
        window_url: `http://127.0.0.1:${server.address().port}/?phone_window=${sid}`,
        focused_existing: false,
        win_w: winW,
        win_h: winH,
      }));
      return;
    }
    if (url.pathname === '/api/phone/window/resize') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, resized: true, width: parsed.width, height: parsed.height }));
      return;
    }
    if (url.pathname === '/api/phone/app/pin') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      const item = {
        id: 'papp_' + String(parsed.package || '').replace(/[^A-Za-z0-9_]/g, '_'),
        name: parsed.name || parsed.package,
        package: parsed.package,
        preset: parsed.preset || 'phone',
        max_fps: 60,
      };
      pinnedPhoneApps = pinnedPhoneApps.filter((x) => x.package !== item.package).concat([item]);
      res.end(JSON.stringify({
        ok: true,
        item,
        state: { ...state, active_connections: activeConnections.length, phone_apps: pinnedPhoneApps, phone_sessions: virtualSessions },
      }));
      return;
    }
    if (url.pathname === '/api/phone/app/unpin') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      pinnedPhoneApps = pinnedPhoneApps.filter((x) => x.package !== parsed.package);
      res.end(JSON.stringify({
        ok: true,
        state: { ...state, active_connections: activeConnections.length, phone_apps: pinnedPhoneApps, phone_sessions: virtualSessions },
      }));
      return;
    }
    if (url.pathname === '/api/phone/start') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      const q = parsed.quality || '1080';
      const dims = q === '720' ? [344, 720] : q === 'native' ? [1440, 3040] : [512, 1080];
      phoneStatus = {
        ...phoneStatus,
        running: true,
        serial: parsed.serial || 'SERIAL123',
        device_name: 'SM-G9730',
        width: dims[0],
        height: dims[1],
        quality: q,
        max_fps: Number(parsed.max_fps || 60),
        screen_off: !!parsed.screen_off,
        error: '',
      };
      broadcastPhoneStatus();
      res.end(JSON.stringify({ ok: true, status: phoneStatus }));
      return;
    }
    if (url.pathname === '/api/phone/stop') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      const sid = parsed.session || url.searchParams.get('session') || 'main';
      requests.push({ path: url.pathname, session: sid, hasHeaderToken: req.headers['x-droidbridge-token'] === desktopToken, hasUrlToken: url.searchParams.has('token') });
      if (sid !== 'main') {
        virtualSessions = virtualSessions.filter((s) => s.session_id !== sid);
        res.end(JSON.stringify({ ok: true, status: { ok: true, session_id: sid, running: false, sessions: virtualSessions } }));
        return;
      }
      phoneStatus = {
        ...phoneStatus,
        running: false,
        serial: '',
        device_name: '',
        width: 0,
        height: 0,
        screen_off: false,
        error: '',
      };
      broadcastPhoneStatus();
      res.end(JSON.stringify({ ok: true, status: { ...phoneStatus, sessions: virtualSessions } }));
      return;
    }
    if (url.pathname === '/api/phone/info') {
      requests.push({ path: url.pathname });
      res.end(JSON.stringify({
        ok: true,
        serial: 'SERIAL123',
        model: 'SM_G9730',
        battery: { level: 84, temp_c: 22.6, charging: false, full: false, plugged: true, status: 4 },
        network: { type: 'Wi-Fi', ip: '172.20.10.4', wifi_ip: '172.20.10.4', cellular_ip: '' },
        proxy_apps: [{ package: 'com.follow.clash', label: 'FlClash' }],
      }));
      return;
    }
    if (url.pathname === '/api/phone/launch-app') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, serial: parsed.serial || 'SERIAL123', package: parsed.package, component: `${parsed.package}/.MainActivity` }));
      return;
    }
    if (url.pathname === '/api/phone/upload') {
      let totalBytes = 0;
      for await (const chunk of req) totalBytes += chunk.length;
      const name = url.searchParams.get('name') || 'upload.bin';
      const isApk = /\.apk$/i.test(name);
      requests.push({ path: url.pathname, name, size: totalBytes });
      res.end(JSON.stringify({
        ok: true,
        mode: isApk ? 'install' : 'push',
        filename: name,
        size: totalBytes,
        message: isApk ? `已安装 APK：${name}` : `已发送至手机 /sdcard/Download/${name}`,
      }));
      return;
    }
    if (url.pathname === '/api/exit-ip') {
      exitIpCalls += 1;
      requests.push({ path: url.pathname, call: exitIpCalls });
      const first = exitIpCalls === 1;
      res.end(JSON.stringify({
        ok: true,
        ip: first ? '203.0.113.42' : '198.51.100.77',
        country_code: first ? 'JP' : 'SG',
        country: first ? 'Japan' : 'Singapore',
        region: first ? 'Tokyo' : '',
        city: first ? 'Tokyo' : 'Singapore',
        location: first ? 'Japan, Tokyo' : 'Singapore',
        isp: first ? 'HYW' : 'Cloudflare',
        asn: first ? 11421 : 13335,
        timezone: first ? 'Asia/Tokyo' : 'Asia/Singapore',
        fraud_score: first ? 7 : 0,
        is_residential: first,
        is_broadcast: !first,
        error: '',
        source: first ? 'https://api.ip.sb/geoip' : 'https://my.ippure.com/v1/info',
        tag_source: 'https://my.ippure.com/v1/info',
        via: 'http://127.0.0.1:5038',
        latency_ms: first ? 185 : 142,
        checked_at: first ? '14:02:15' : '14:02:29',
      }));
      return;
    }
    if (url.pathname === '/api/adb/forward' || url.pathname === '/api/adb/unforward') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, serial: parsed.serial || 'SERIAL123', local: 'tcp:5038', remote: 'tcp:5038' }));
      return;
    }
    if (url.pathname === '/api/rules' && req.method === 'GET') {
      res.end(JSON.stringify({ ok: true, path: 'rules.yaml', content: rulesText, error: '', rule_count: 2, upstream: 'http://127.0.0.1:5038' }));
      return;
    }
    if (url.pathname === '/api/rules' && req.method === 'POST') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      if (!String(parsed.content || '').includes('MATCH,')) {
        res.statusCode = 400;
        res.end(JSON.stringify({ ok: false, error: 'rules 最后一条必须是 MATCH' }));
        return;
      }
      rulesText = parsed.content;
      res.end(JSON.stringify({ ok: true, path: 'rules.yaml', rule_count: 3, state }));
      return;
    }
    if (url.pathname === '/api/rules/test') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, host: parsed.host, action: 'DIRECT', rule: 'DOMAIN-SUFFIX,baidu.com,DIRECT', rule_index: 1 }));
      return;
    }
    if (url.pathname === '/api/rules/quick-add') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, rule: `DOMAIN,${parsed.host},${parsed.action}`, changed: true, message: `已添加规则：DOMAIN,${parsed.host},${parsed.action}`, state }));
      return;
    }
    if (url.pathname === '/api/events/clear') {
      requests.push({ path: url.pathname });
      const cleared = state.proxy_events.length;
      state.proxy_events = [];
      res.end(JSON.stringify({ ok: true, cleared, state }));
      return;
    }
    if (url.pathname === '/api/app/firefox/sync') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      res.end(JSON.stringify({ ok: true, message: '已同步本机配置（含 3 个扩展）', state }));
      return;
    }
    if (url.pathname === '/api/app/firefox/open-profile') {
      res.end(JSON.stringify({ ok: true, path: 'S:\\Mydevelop\\DroidBridge\\profiles\\ff' }));
      return;
    }
    if (url.pathname === '/api/settings') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      if (parsed.proxy && typeof parsed.proxy === 'object') Object.assign(state.proxy, parsed.proxy);
      res.end(JSON.stringify({ ok: true, state }));
      return;
    }
    if (['/api/app/delete', '/api/app/add', '/api/app/update'].includes(url.pathname)) {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = body ? JSON.parse(body) : {};
      requests.push({ path: url.pathname, body: parsed });
      let deletedApp = null;
      let deletedApps = [];
      if (url.pathname === '/api/app/delete') {
        deletedApp = state.apps.find((app) => app.id === parsed.id) || null;
        if (deletedApp) {
          deletedApps = [deletedApp, ...state.apps.filter((app) => app !== deletedApp && app.parent_id === parsed.id)];
          state.apps = state.apps.filter((app) => !deletedApps.includes(app));
        }
      } else if (url.pathname === '/api/app/update') {
        const target = state.apps.find((app) => app.id === parsed.id);
        Object.assign(target, parsed);
        if (!parsed.parent_id) delete target.parent_id;
      } else {
        const added = {
          id: parsed.id || `app_${Date.now()}`,
          name: parsed.name || '未命名应用',
          exe: parsed.exe || '',
          args: parsed.args || '',
          kind: parsed.kind || 'auto',
          allow_proxy_children: parsed.allow_proxy_children === true,
          effective_kind: parsed.kind === 'auto' ? 'generic' : (parsed.kind || 'generic'),
          note: parsed.note || '',
          exists: true,
          resolved_exe: parsed.exe || '',
          running: false,
          profile_running: false,
          detected_kind: 'generic',
          evidence: [],
        };
        if (parsed.parent_id) added.parent_id = parsed.parent_id;
        state.apps.push(added);
      }
      res.end(JSON.stringify({ ok: true, removed: deletedApps.length || 1, deleted_app: deletedApp, deleted_apps: deletedApps, state }));
      return;
    }
    if (url.pathname === '/api/quit') {
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'not found' }));
  });
  server.on('upgrade', (req, socket) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname !== '/api/phone/ws') {
      socket.destroy();
      return;
    }
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${accept}\r\n`
      + 'Sec-WebSocket-Protocol: droidbridge\r\n\r\n'
    );
    wsClients.add(socket);
    const wsUrlObj = new URL(req.url, 'http://127.0.0.1');
    const wsSid = wsUrlObj.searchParams.get('session') || 'main';
    const initStatus = wsSid === 'main'
      ? { ...phoneStatus, sessions: virtualSessions }
      : { ...(virtualSessions.find((s) => s.session_id === wsSid) || { session_id: wsSid, running: false, is_virtual: true }), sessions: virtualSessions };
    sendWsText(socket, JSON.stringify({ type: 'status', ...initStatus }));
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0F;
        const masked = !!(buf[1] & 0x80);
        let len = buf[1] & 0x7F;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const need = offset + (masked ? 4 : 0) + len;
        if (buf.length < need) return;
        let payload = buf.subarray(offset + (masked ? 4 : 0), need);
        if (masked) {
          const mask = buf.subarray(offset, offset + 4);
          payload = Buffer.from(payload.map((b, i) => b ^ mask[i & 3]));
        }
        buf = buf.subarray(need);
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (opcode === 0x1) {
          try {
            const msg = JSON.parse(payload.toString('utf8'));
            wsMessages.push(msg);
            if (msg.type === 'display_power') {
              phoneStatus.screen_off = !msg.on;
              broadcastPhoneStatus();
            } else if (msg.type === 'get_clipboard') {
              sendWsText(socket, JSON.stringify({ type: 'clipboard', text: '验证码 884210', time: '19:15:00' }));
            } else if (msg.type === 'clipboard') {
              // Mirror the real bridge: report the sequence that was used, then ACK that same one
              const seq = wsMessages.length;
              sendWsText(socket, JSON.stringify({ type: 'clipboard_sent', seq, ref: msg.ref ?? null }));
              sendWsText(socket, JSON.stringify({ type: 'ack_clipboard', seq }));
            }
          } catch {}
        }
      }
    });
    socket.on('close', () => wsClients.delete(socket));
    socket.on('error', () => wsClients.delete(socket));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const setConnections = ({ active, ended, stats } = {}) => {
    if (active !== undefined) activeConnections = active;
    if (ended !== undefined) {
      endedConnections = ended;
      endedRevision += 1;
    }
    if (stats !== undefined) processStats = stats;
  };
  return { server, requests, wsMessages, setConnections, url: `http://127.0.0.1:${server.address().port}`, initialProcessStats, initialEndedConnections };
}

async function startBrowser(browser) {
  const profile = await mkdtemp(path.join(os.tmpdir(), 'droidbridge-ui-'));
  const child = spawn(browser, [
    '--headless=new',
    '--disable-gpu',
    '--disable-extensions',
    '--no-first-run',
    '--no-default-browser-check',
    '--no-sandbox',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });

  const wsUrl = await new Promise((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for DevTools: ${stderr}`)), 10000);
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
      const match = stderr.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    child.once('error', reject);
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Browser exited before DevTools was ready: ${code}\n${stderr}`));
    });
  });

  const httpUrl = wsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
  const target = await fetch(`${httpUrl}/json/new?about:blank`, { method: 'PUT' }).then((response) => response.json());
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  const runtimeErrors = [];
  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    if (message.method === 'Runtime.exceptionThrown') {
      runtimeErrors.push(message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text);
    }
    if (message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') {
      runtimeErrors.push(message.params.args.map((arg) => arg.value || arg.description || '').join(' '));
    }
    if (!message.id) return;
    const handler = pending.get(message.id);
    if (!handler) return;
    pending.delete(message.id);
    if (message.error) handler.reject(new Error(`${message.error.message} (${message.error.code})`));
    else handler.resolve(message.result);
  });

  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });

  const evaluate = async (expression) => {
    const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (result.exceptionDetails) {
      throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
    }
    return result.result.value;
  };

  const waitFor = async (expression, timeout = 5000) => {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      if (await evaluate(expression)) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error(`Timed out waiting for: ${expression}`);
  };

  await send('Page.enable');
  await send('Runtime.enable');
  return {
    child,
    profile,
    socket,
    send,
    evaluate,
    waitFor,
    runtimeErrors,
    async close() {
      try { socket.close(); } catch {}
      child.kill();
      await new Promise((resolve) => child.once('exit', resolve));
      await rm(profile, { recursive: true, force: true });
    },
  };
}

test('DroidBridge dashboard keeps ADB settings independent from proxy settings', { timeout: 30000 }, async (t) => {
  const { server, requests, url } = await startServer();
  const browser = await startBrowser(findBrowser());
  t.after(async () => {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  });

  await browser.send('Emulation.setDeviceMetricsOverride', { width: 1120, height: 780, deviceScaleFactor: 1, mobile: false });
  await browser.send('Page.navigate', { url });
  await browser.waitFor("document.readyState === 'complete'");
  await browser.waitFor("document.querySelector('#adbPath')?.textContent.includes('fake')");
  assert.equal(await browser.evaluate("document.querySelector('#adbSourceBadge')?.textContent?.trim()"), '内置预置');
  assert.equal(await browser.evaluate("document.querySelector('#adbSourceBadge')?.hidden"), false);

  await t.test('renders sidebar navigation, main workspace, and status rail', async () => {
    const shell = await browser.evaluate(`(() => ({
      navCount: document.querySelectorAll('#mainNav .nav-item').length,
      workspace: !!document.querySelector('#dashboard #appWorkspace'),
      statusRail: !!document.querySelector('#dashboard #statusRail'),
      railPanels: document.querySelectorAll('#statusRail > .panel').length,
      appsVisible: !document.querySelector('#viewApps').hidden,
      trafficHidden: document.querySelector('#viewTraffic').hidden,
      phoneHidden: document.querySelector('#viewPhone').hidden,
      settingsHidden: document.querySelector('#viewSettings').hidden,
    }))()`);
    assert.deepEqual(shell, {
      navCount: 4,
      workspace: true,
      statusRail: true,
      railPanels: 1,
      appsVisible: true,
      trafficHidden: true,
      phoneHidden: true,
      settingsHidden: true,
    });
  });

  await t.test('renders application icons without putting the management token in URLs', async () => {
    await browser.waitFor("document.querySelector('.avatar.has-icon img')?.naturalWidth > 0");
    assert.ok(requests.some((request) => request.path === '/api/app/icon'));
    assert.ok(requests.every((request) => !request.hasUrlToken));
  });

  await t.test('stacks rows vertically and aligns right action columns when only one row has a note', async () => {
    const aligned = await browser.evaluate(`(() => {
      const cards = [...document.querySelectorAll('.card')];
      const first = cards.find(card => card.querySelector('.card-note'));
      const second = cards.find(card => !card.querySelector('.card-note'));
      const firstRect = first.getBoundingClientRect();
      const secondRect = second.getBoundingClientRect();
      const firstActions = first.querySelector('.card-actions').getBoundingClientRect();
      const secondActions = second.querySelector('.card-actions').getBoundingClientRect();
      const firstLaunch = first.querySelector('[data-act="launch"]').getBoundingClientRect();
      const secondLaunch = second.querySelector('[data-act="launch"]').getBoundingClientRect();
      return {
        stacked: secondRect.top >= firstRect.bottom - 1,
        actionsAligned: Math.abs(firstActions.right - secondActions.right) < 1,
        launchAligned: Math.abs(firstLaunch.right - secondLaunch.right) < 1,
      };
    })()`);
    assert.deepEqual(aligned, { stacked: true, actionsAligned: true, launchAligned: true });
  });

  await t.test('keeps secondary card actions quiet and on one row', async () => {
    const secondary = await browser.evaluate(`(() => {
      const preview = document.querySelector('.card [data-act="preview"]');
      const edit = document.querySelector('.card [data-act="edit"]');
      const remove = document.querySelector('.card [data-act="del"]');
      const row = preview.closest('.card-secondary').getBoundingClientRect();
      const previewRect = preview.getBoundingClientRect();
      const removeRect = remove.getBoundingClientRect();
      return {
        sameRow: Math.abs(previewRect.top - removeRect.top) < 1,
        previewLabel: preview.getAttribute('aria-label'),
        editLabel: edit.getAttribute('aria-label'),
        previewWidth: previewRect.width,
        previewHeight: previewRect.height,
        deleteWidth: removeRect.width,
        deleteHeight: removeRect.height,
        deleteRightGap: row.right - removeRect.right,
      };
    })()`);
    assert.equal(secondary.sameRow, true);
    assert.equal(secondary.previewLabel, '注入详情');
    assert.equal(secondary.editLabel, '编辑');
    assert.ok(secondary.previewWidth >= 32, `preview target width: ${secondary.previewWidth}px`);
    assert.ok(secondary.previewHeight >= 32, `preview target height: ${secondary.previewHeight}px`);
    assert.ok(secondary.deleteWidth >= 32, `delete target width: ${secondary.deleteWidth}px`);
    assert.ok(secondary.deleteHeight >= 32, `delete target height: ${secondary.deleteHeight}px`);
    assert.ok(secondary.deleteRightGap < 2, `delete action is not right-aligned: ${secondary.deleteRightGap}px`);
  });

  await t.test('owns the adb path field inside the ADB panel and separates proxy settings', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    const panels = await browser.evaluate(`(() => ({
      adbOwnsPath: !!document.querySelector('#adbPanel #sAdbPath'),
      proxyOwnsPath: !!document.querySelector('#proxyPanel #sAdbPath'),
      adbBadge: document.querySelector('#adbSummaryBadge')?.textContent,
      proxyBadge: document.querySelector('#proxyPanelBadge')?.textContent,
    }))()`);
    assert.equal(panels.adbOwnsPath, true);
    assert.equal(panels.proxyOwnsPath, false);
    assert.equal(panels.adbBadge, '已连接');
    assert.match(panels.proxyBadge, /^在线/);
  });

  await t.test('uses rules.yaml as the only routing source', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    const settings = await browser.evaluate(`(() => ({
      rulesFile: document.querySelector('#sRulesFile').value,
      help: document.querySelector('#proxyPanel .field-help').textContent.trim(),
      hasRouterToggle: !!document.querySelector('#sRouterEnabled'),
      hasGlobalBypass: !!document.querySelector('#sBypass'),
      hasAppBypass: !!document.querySelector('#fBypass'),
      hint: document.querySelector('#settingsHint').textContent,
    }))()`);
    assert.equal(settings.rulesFile, 'rules.yaml');
    assert.match(settings.help, /所有请求统一进入本地分流网关/);
    assert.equal(settings.hasRouterToggle, false);
    assert.equal(settings.hasGlobalBypass, false);
    assert.equal(settings.hasAppBypass, false);
    assert.match(settings.hint, /127\.0\.0\.1:10086/);
    if (process.env.DROIDBRIDGE_UI_SCREENSHOT) {
      const screenshot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SCREENSHOT, Buffer.from(screenshot.data, 'base64'));
    }
  });

  await t.test('proxy settings save without adb configuration', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    await browser.evaluate("document.querySelector('#btnSettingsSave').click()");
    const deadline = Date.now() + 5000;
    let saved;
    while (Date.now() < deadline) {
      saved = requests.findLast((request) => request.path === '/api/settings');
      if (saved) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.ok(saved, 'proxy settings request was sent');
    assert.equal(Object.hasOwn(saved.body, 'adb_path'), false);
    assert.deepEqual(Object.keys(saved.body.proxy).sort(), [
      'enabled', 'host', 'listen_port', 'port', 'rules_file',
    ]);
  });

  await t.test('app whitelist toggle defaults on and can be switched off from proxy settings', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    const initial = await browser.evaluate(`(() => ({
      checked: document.querySelector('#appWhitelistEnabled').checked,
      hint: document.querySelector('#appWhitelistHint').textContent,
    }))()`);
    assert.equal(initial.checked, true);
    assert.match(initial.hint, /已开启/);

    await browser.evaluate("document.querySelector('#appWhitelistEnabled').click()");
    const deadline = Date.now() + 5000;
    let saved;
    while (Date.now() < deadline) {
      saved = requests.findLast((request) =>
        request.path === '/api/settings' && request.body.proxy?.app_whitelist_enabled === false);
      if (saved) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.ok(saved, 'whitelist toggle request was sent');
    assert.deepEqual(saved.body, { proxy: { app_whitelist_enabled: false } });
    await browser.waitFor("document.querySelector('#appWhitelistHint').textContent.includes('已关闭')");
    const off = await browser.evaluate(`(() => ({
      checked: document.querySelector('#appWhitelistEnabled').checked,
      hint: document.querySelector('#appWhitelistHint').textContent,
      state: document.querySelector('#appWhitelistState').textContent,
      cardOpen: document.querySelector('#appWhitelistCard').classList.contains('is-open'),
    }))()`);
    assert.equal(off.checked, false);
    assert.match(off.hint, /已关闭/);
    assert.equal(off.state, '已关闭');
    assert.equal(off.cardOpen, true);
    if (process.env.DROIDBRIDGE_UI_SHOT_WHITELIST_OFF) {
      const screenshot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_WHITELIST_OFF, Buffer.from(screenshot.data, 'base64'));
    }

    await browser.evaluate("document.querySelector('#appWhitelistEnabled').click()");
    const restoreDeadline = Date.now() + 5000;
    let restored;
    while (Date.now() < restoreDeadline) {
      restored = requests.findLast((request) =>
        request.path === '/api/settings' && request.body.proxy?.app_whitelist_enabled === true);
      if (restored) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.ok(restored, 'whitelist restore request was sent');
    await browser.waitFor("document.querySelector('#appWhitelistHint').textContent.includes('已开启')");
    const on = await browser.evaluate(`(() => ({
      checked: document.querySelector('#appWhitelistEnabled').checked,
      stateValue: STATE.proxy.app_whitelist_enabled,
      state: document.querySelector('#appWhitelistState').textContent,
      cardOpen: document.querySelector('#appWhitelistCard').classList.contains('is-open'),
    }))()`);
    assert.equal(on.checked, true);
    assert.equal(on.stateValue, true);
    assert.equal(on.state, '已开启');
    assert.equal(on.cardOpen, false);
  });

  await t.test('saves adb path independently from the ADB panel', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    await browser.evaluate(`document.querySelector('#sAdbPath').value = ${JSON.stringify('D:\\tools\\adb.exe')}`);
    await browser.evaluate("document.querySelector('#btnAdbSettingsSave').click()");
    const deadline = Date.now() + 5000;
    let saved;
    while (Date.now() < deadline) {
      saved = requests.findLast((request) => request.path === '/api/settings' && Object.hasOwn(request.body, 'adb_path'));
      if (saved) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.ok(saved, 'ADB settings request was sent');
    assert.deepEqual(saved.body, { adb_path: 'D:\\tools\\adb.exe' });
  });

  assert.deepEqual(browser.runtimeErrors, []);
});

test('DroidBridge dashboard live chain, search, routing feed and undo', { timeout: 60000 }, async (t) => {
  const { server, requests, wsMessages, setConnections, url, initialProcessStats, initialEndedConnections } = await startServer();
  const browser = await startBrowser(findBrowser());
  t.after(async () => {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  });

  await browser.send('Emulation.setDeviceMetricsOverride', { width: 1120, height: 780, deviceScaleFactor: 1, mobile: false });
  await browser.send('Page.navigate', { url });
  await browser.waitFor("document.readyState === 'complete'");
  await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 2");

  await t.test('renders a four-hop live chain with statuses and supports keyboard 1-4 view switching', async () => {
    if (process.env.DROIDBRIDGE_UI_SHOT_DESKTOP) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_DESKTOP, Buffer.from(shot.data, 'base64'));
    }
    const chain = await browser.evaluate(`(() => {
      const active = {
        hops: document.querySelectorAll('#chain li.hop').length,
        entry: document.querySelector('#hopEntryState').textContent,
        clash: document.querySelector('#hopClashState').textContent,
        badge: document.querySelector('#chainBadge').textContent,
        appsFlow: document.querySelector('#hopApps').classList.contains('flow'),
        entryFlow: document.querySelector('#hopEntry').classList.contains('flow'),
        clashFlow: document.querySelector('#hopClash').classList.contains('flow'),
      };
      const prevRunning = STATE.apps[0].running;
      STATE.apps[0].running = false;
      renderChain();
      const idleAppsFlow = document.querySelector('#hopApps').classList.contains('flow');
      const idleEntryFlow = document.querySelector('#hopEntry').classList.contains('flow');
      STATE.apps[0].running = prevRunning;
      const prevEnabled = STATE.proxy.enabled;
      STATE.proxy.enabled = false;
      renderChain();
      const disabledAppsFlow = document.querySelector('#hopApps').classList.contains('flow');
      STATE.proxy.enabled = prevEnabled;
      renderChain();
      return { ...active, idleAppsFlow, idleEntryFlow, disabledAppsFlow };
    })()`);
    assert.equal(chain.hops, 4);
    assert.equal(chain.entry, '12ms');
    assert.equal(chain.clash, '8ms');
    assert.equal(chain.badge, '畅通');
    assert.equal(chain.appsFlow, true);
    assert.equal(chain.entryFlow, true);
    assert.equal(chain.clashFlow, true);
    assert.equal(chain.idleAppsFlow, false);
    assert.equal(chain.idleEntryFlow, true);
    assert.equal(chain.disabledAppsFlow, false);

    await browser.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: '2', bubbles: true }))");
    assert.equal(await browser.evaluate("document.querySelector('#viewTraffic').hidden"), false);
    await browser.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: '3', bubbles: true }))");
    assert.equal(await browser.evaluate("document.querySelector('#viewPhone').hidden"), false);
    await browser.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: '4', bubbles: true }))");
    assert.equal(await browser.evaluate("document.querySelector('#viewSettings').hidden"), false);
    await browser.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: '1', bubbles: true }))");
    assert.equal(await browser.evaluate("document.querySelector('#viewApps').hidden"), false);
  });

  await t.test('renders exit IP details and the current query source on refresh', async () => {
    await browser.waitFor("document.querySelector('#exitIpVal')?.textContent === '203.0.113.42'");
    const initial = await browser.evaluate(`(() => ({
      val: document.querySelector('#exitIpVal').textContent,
      dockVal: document.querySelector('#dockExitIp').textContent,
      disabled: document.querySelector('#exitIpVal').disabled,
      cc: document.querySelector('#exitIpCountryCode').textContent,
      ccHidden: document.querySelector('#exitIpCountryCode').hidden,
      loc: document.querySelector('#exitIpLoc').textContent,
      isp: document.querySelector('#exitIpIsp').textContent,
      meta: document.querySelector('#exitIpMeta').textContent,
      tags: [...document.querySelectorAll('#exitIpTags .badge')].filter(el => el.getClientRects().length).map(el => el.textContent),
    }))()`);
    assert.equal(initial.val, '203.0.113.42');
    assert.equal(initial.dockVal, '203.0.113.42');
    assert.equal(initial.disabled, false);
    assert.equal(initial.cc, 'JP');
    assert.equal(initial.ccHidden, false);
    assert.equal(initial.loc, 'Japan, Tokyo');
    assert.equal(initial.isp, 'HYW · AS11421');
    assert.deepEqual(initial.tags, ['风险分 7', '住宅 IP', '原生 IP']);
    const nativeColor = await browser.evaluate("getComputedStyle(document.querySelector('#exitIpBroadcast')).backgroundColor");
    assert.match(initial.meta, /api\.ip\.sb/);
    assert.match(initial.meta, /my\.ippure\.com/);
    assert.match(initial.meta, /14:02:15/);

    await browser.evaluate("document.querySelector('#btnRefreshExitIp').click()");
    await browser.waitFor("document.querySelector('#exitIpVal')?.textContent === '198.51.100.77'");
    const refreshed = await browser.evaluate(`(() => ({
      val: document.querySelector('#exitIpVal').textContent,
      dockVal: document.querySelector('#dockExitIp').textContent,
      cc: document.querySelector('#exitIpCountryCode').textContent,
      loc: document.querySelector('#exitIpLoc').textContent,
      isp: document.querySelector('#exitIpIsp').textContent,
      ispLabel: document.querySelector('#exitIpIspRow span').textContent,
      meta: document.querySelector('#exitIpMeta').textContent,
      tags: [...document.querySelectorAll('#exitIpTags .badge')].filter(el => el.getClientRects().length).map(el => el.textContent),
    }))()`);
    assert.equal(refreshed.val, '198.51.100.77');
    assert.equal(refreshed.dockVal, '198.51.100.77');
    assert.equal(refreshed.cc, 'SG');
    assert.equal(refreshed.loc, 'Singapore');
    assert.equal(refreshed.isp, 'Cloudflare · AS13335');
    assert.equal(refreshed.ispLabel, 'ASN 组织');
    assert.deepEqual(refreshed.tags, ['风险分 0', '非住宅 IP', '广播 IP']);
    const broadcastColor = await browser.evaluate("getComputedStyle(document.querySelector('#exitIpBroadcast')).backgroundColor");
    assert.notEqual(broadcastColor, nativeColor);
    assert.match(refreshed.meta, /my\.ippure\.com/);
    assert.match(refreshed.meta, /14:02:29/);
    assert.equal(requests.filter((r) => r.path === '/api/exit-ip').length, 2);
  });

  await t.test('colors IPPure risk bands and renders each available IP tag independently', async () => {
    const bands = [
      ['极度纯净', 0, 15],
      ['纯净', 16, 25],
      ['中性', 26, 40],
      ['轻度风险', 41, 50],
      ['中度风险', 51, 70],
      ['极度风险', 71, 100],
    ];
    const scores = bands.flatMap(([, first, last]) => [first, last]);
    const rendered = await browser.evaluate(`(() => {
      const previous = EXIT_IP_STATE;
      const scoreTag = document.querySelector('#exitIpFraudScore');
      const residentialTag = document.querySelector('#exitIpResidential');
      const tags = document.querySelector('#exitIpTags');
      const render = (score, residential, broadcast = null) => {
        EXIT_IP_STATE = {...previous, fraud_score: score, is_residential: residential, is_broadcast: broadcast};
        renderExitIp();
        return {
          score: scoreTag.hidden ? null : scoreTag.textContent,
          level: scoreTag.title.split(' · ')[1],
          scoreColor: getComputedStyle(scoreTag).backgroundColor,
          residential: residentialTag.hidden ? null : residentialTag.textContent,
          residentialColor: getComputedStyle(residentialTag).backgroundColor,
          broadcast: tags.querySelector('#exitIpBroadcast:not([hidden])')?.textContent ?? null,
          hidden: tags.hidden,
        };
      };
      try {
        return {
          scores: ${JSON.stringify(scores)}.map(score => render(score, true)),
          nonResidential: render(null, false),
          nativeOnly: render(null, null, false),
          missing: render(null, null),
        };
      } finally {
        EXIT_IP_STATE = previous;
        renderExitIp();
      }
    })()`);
    assert.deepEqual(rendered.scores.map(({score}) => score), scores.map(score => `风险分 ${score}`));
    assert.deepEqual(rendered.scores.map(({level}) => level), bands.flatMap(([label]) => [label, label]));
    assert.equal(new Set(rendered.scores.map(({scoreColor}) => scoreColor)).size, bands.length);
    assert.equal(rendered.scores[0].residential, '住宅 IP');
    assert.equal(rendered.nonResidential.residential, '非住宅 IP');
    assert.notEqual(rendered.nonResidential.residentialColor, rendered.scores[0].residentialColor);
    assert.equal(rendered.nonResidential.score, null);
    assert.equal(rendered.nativeOnly.broadcast, '原生 IP');
    assert.equal(rendered.nativeOnly.hidden, false);
    assert.equal(rendered.missing.broadcast, null);
    assert.equal(rendered.missing.hidden, true);
  });

  await t.test('labels native Chromium browsers without a marker count', async () => {
    const nativeBrowser = await browser.evaluate(`(() => {
      const sampleCard = document.querySelector('.card[data-id="sample-app"]');
      const sampleRunning = sampleCard.querySelector('.status-pill.running')?.textContent?.trim() || '';
      const app = {
        ...STATE.apps[0],
        id: 'chrome-preview',
        name: 'Chrome',
        kind: 'auto',
        detected_kind: 'electron',
        effective_kind: 'electron',
        native_browser: true,
        running: false,
        evidence: ['browser binary'],
      };
      const invalidApp = {
        ...STATE.apps[1],
        id: 'invalid-preview',
        name: '失效应用',
        exists: false,
        running: false,
      };
      STATE.apps.push(app, invalidApp);
      renderGrid();
      const card = document.querySelector('.card[data-id="chrome-preview"]');
      const tagEl = card.querySelector('.stack-tag');
      const tagText = tagEl?.textContent?.trim() || '';
      const tagTitle = tagEl?.getAttribute('title') || '';
      const visibleText = card.textContent.replace(/\\s+/g, ' ').trim();
      const invalidCard = document.querySelector('.card[data-id="invalid-preview"]');
      const invalidStatus = invalidCard.querySelector('.status-pill.bad')?.textContent?.trim() || '';
      const invalidLaunchDisabled = !!invalidCard.querySelector('[data-act="launch"]')?.disabled;
      STATE.apps = STATE.apps.filter((item) => item.id !== 'chrome-preview' && item.id !== 'invalid-preview');
      renderGrid();
      return {
        sampleRunning,
        tagText,
        tagTitle,
        visibleText,
        invalidStatus,
        invalidLaunchDisabled,
        count: document.querySelectorAll('#appGrid .card').length,
      };
    })()`);
    assert.equal(nativeBrowser.sampleRunning, '运行中');
    assert.equal(nativeBrowser.tagText, 'Chromium');
    assert.match(nativeBrowser.tagTitle, /原生 Chromium 浏览器/);
    assert.doesNotMatch(nativeBrowser.tagTitle, /项特征/);
    assert.doesNotMatch(nativeBrowser.visibleText, /文件存在/);
    assert.doesNotMatch(nativeBrowser.visibleText, /项特征/);
    assert.equal(nativeBrowser.invalidStatus, '路径失效');
    assert.equal(nativeBrowser.invalidLaunchDisabled, true);
    assert.equal(nativeBrowser.count, 2);
  });

  await t.test('draws the latency sparkline from upstream samples', async () => {
    const initialHistory = await browser.evaluate('LATENCY_HISTORY.slice()');
    assert.deepEqual(initialHistory, [8]);
    const spark = await browser.evaluate(`(() => {
      LATENCY_HISTORY.length = 0;
      LATENCY_HISTORY.push(14, 9, 18, 11);
      renderSpark();
      return {
        line: document.querySelector('#sparkLine').getAttribute('d').length > 10,
        area: document.querySelector('#sparkArea').getAttribute('d').length > 10,
        now: document.querySelector('#sparkNow').textContent,
        min: document.querySelector('#sparkMin').textContent,
      };
    })()`);
    assert.equal(spark.line, true);
    assert.equal(spark.area, true);
    assert.equal(spark.now, '11ms');
    assert.equal(spark.min, '最低 9ms');
  });

  await t.test('search filters cards live and clears', async () => {
    await browser.evaluate(`(() => {
      const input = document.querySelector('#appSearch');
      input.value = '无备注';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#appGrid .card').length"), 1);
    assert.equal(await browser.evaluate("document.querySelector('#appGrid .card .card-name').textContent"), '无备注应用');
    await browser.evaluate("document.querySelector('#btnSearchClear').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#appGrid .card').length"), 2);
  });

  await t.test('issue filter shows a recoverable empty state', async () => {
    await browser.evaluate("document.querySelector('#appChips [data-filter=\"issue\"]').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#appGrid .card').length"), 0);
    assert.equal(await browser.evaluate("!!document.querySelector('#btnClearFilters')"), true);
    await browser.evaluate("document.querySelector('#btnClearFilters').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#appGrid .card').length"), 2);
  });

  await t.test('child apps nest under their parent, collapse, filter, edit, and cascade delete with undo', async () => {
    const originalApps = state.apps.map((app) => ({ ...app }));
    state.apps = [...state.apps, {
      id: 'sample-child', name: '子进程助手', exe: 'C:\\Apps\\Example\\helper-bun.exe', args: '', kind: 'auto',
      effective_kind: 'generic', exists: true, resolved_exe: 'C:\\Apps\\Example\\helper-bun.exe', running: true,
      profile_running: false, note: '', detected_kind: 'generic', evidence: [], parent_id: 'sample-app',
    }];
    await browser.evaluate("localStorage.removeItem('droidbridge.collapsedApps'); refresh()");
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 3");
    const layout = await browser.evaluate(`(() => {
      const ids = [...document.querySelectorAll('#appGrid .card')].map((c) => c.dataset.id);
      const parent = document.querySelector('#appGrid .card[data-id="sample-app"]');
      const child = document.querySelector('#appGrid .card.child');
      const toggle = parent.querySelector('[data-act="toggle-children"]');
      return {
        childAfterParent: ids.indexOf('sample-child') === ids.indexOf('sample-app') + 1,
        childId: child.dataset.id,
        childParent: child.dataset.parentId,
        childHasLaunch: !!child.querySelector('[data-act="launch"]'),
        childHasEdit: !!child.querySelector('[data-act="edit"]'),
        childRunning: !!child.querySelector('.status-pill.running'),
        toggleText: toggle.textContent.trim(),
        expanded: toggle.getAttribute('aria-expanded'),
        indented: child.querySelector('.avatar').getBoundingClientRect().left > parent.querySelector('.avatar').getBoundingClientRect().left,
        actionsAligned: Math.abs(child.querySelector('.card-secondary').getBoundingClientRect().left
          - parent.querySelector('.card-secondary').getBoundingClientRect().left) < 1,
        allCount: document.querySelector('#nAll').textContent,
      };
    })()`);
    assert.deepEqual(layout, {
      childAfterParent: true, childId: 'sample-child', childParent: 'sample-app', childHasLaunch: false,
      childHasEdit: true, childRunning: true, toggleText: '1 个子应用', expanded: 'true', indented: true,
      actionsAligned: true, allCount: '3',
    });

    const toggleParent = "document.querySelector('#appGrid .card[data-id=\"sample-app\"] [data-act=\"toggle-children\"]').click()";
    await browser.evaluate(toggleParent);
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 2");
    assert.equal(await browser.evaluate("localStorage.getItem('droidbridge.collapsedApps')"), '["sample-app"]');
    assert.equal(await browser.evaluate("document.querySelector('#appGrid .card[data-id=\"sample-app\"] [data-act=\"toggle-children\"]').getAttribute('aria-expanded')"), 'false');

    await browser.evaluate(`(() => {
      const input = document.querySelector('#appSearch');
      input.value = '子进程助手';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.deepEqual(await browser.evaluate("[...document.querySelectorAll('#appGrid .card')].map((c) => c.dataset.id)"), ['sample-app', 'sample-child']);
    await browser.evaluate("document.querySelector('#btnSearchClear').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#appGrid .card').length"), 2);
    await browser.evaluate(toggleParent);
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 3");

    await browser.evaluate("document.querySelector('#appGrid .card.child [data-act=\"edit\"]').click()");
    await browser.waitFor("document.querySelector('#editor').hidden === false");
    const childEditor = await browser.evaluate(`({
      value: document.querySelector('#fParent').value,
      options: [...document.querySelectorAll('#fParent option')].map((o) => o.value),
      disabled: document.querySelector('#fParent').disabled,
    })`);
    assert.deepEqual(childEditor, { value: 'sample-app', options: ['', 'sample-app', 'sample-app-no-note'], disabled: false });
    await browser.evaluate("document.querySelector('#btnCancel').click()");
    await browser.evaluate("document.querySelector('#appGrid .card[data-id=\"sample-app\"] [data-act=\"edit\"]').click()");
    await browser.waitFor("document.querySelector('#editor').hidden === false");
    assert.deepEqual(await browser.evaluate(`({
      disabled: document.querySelector('#fParent').disabled,
      hint: document.querySelector('#fParentHint').hidden,
    })`), { disabled: true, hint: false });
    await browser.evaluate("document.querySelector('#btnCancel').click()");

    await browser.evaluate("document.querySelector('#appGrid .card[data-id=\"sample-app\"] [data-act=\"del\"]').click()");
    await browser.waitFor("document.querySelector('#confirm').hidden === false");
    assert.match(await browser.evaluate("document.querySelector('#confirmBody').textContent"), /将同时移除 1 个子应用：子进程助手/);
    await browser.evaluate("document.querySelector('#confirmOk').click()");
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 1");
    await browser.waitFor("!!document.querySelector('#toast button')");
    assert.match(await browser.evaluate("document.querySelector('#toast span').textContent"), /及 1 个子应用/);
    const addsBefore = requests.filter((r) => r.path === '/api/app/add').length;
    await browser.evaluate("document.querySelector('#toast button').click()");
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 3");
    const restored = requests.filter((r) => r.path === '/api/app/add').slice(addsBefore).map((r) => [r.body.id, r.body.parent_id]);
    assert.deepEqual(restored, [['sample-app', undefined], ['sample-child', 'sample-app']]);

    state.apps = originalApps;
    await browser.evaluate('refresh()');
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 2");
  });

  await t.test('traffic view defaults to routing, switches to logs, searches, renders >40 rows, quick-adds and clears', async () => {
    await browser.evaluate("document.querySelector('#btnJumpTraffic').click()");
    await browser.waitFor("document.querySelector('#viewTraffic').hidden === false");
    if (process.env.DROIDBRIDGE_UI_SHOT_TRAFFIC) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_TRAFFIC, Buffer.from(shot.data, 'base64'));
    }

    const initial = await browser.evaluate(`(() => ({
      eventsTabActive: document.querySelector('#tabEvents').classList.contains('active'),
      eventsVisible: !document.querySelector('#eventsBody').hidden,
      logsHidden: document.querySelector('#logPanel').hidden,
      eventToolsVisible: !document.querySelector('#eventChips').hidden,
      logToolsHidden: document.querySelector('#logTools').hidden,
    }))()`);
    assert.deepEqual(initial, {
      eventsTabActive: true,
      eventsVisible: true,
      logsHidden: true,
      eventToolsVisible: true,
      logToolsHidden: true,
    });

    await browser.evaluate("document.querySelector('#tabLogs').click()");
    const logs = await browser.evaluate(`(() => ({
      logsVisible: !document.querySelector('#logPanel').hidden,
      eventsHidden: document.querySelector('#eventsBody').hidden,
      eventToolsHidden: document.querySelector('#eventChips').hidden,
      logToolsVisible: !document.querySelector('#logTools').hidden,
      selected: document.querySelector('#tabLogs').getAttribute('aria-selected'),
    }))()`);
    assert.deepEqual(logs, {
      logsVisible: true,
      eventsHidden: true,
      eventToolsHidden: true,
      logToolsVisible: true,
      selected: 'true',
    });

    const wrap = await browser.evaluate(`(() => {
      log('X'.repeat(400), 'dim');
      const msg = document.querySelector('#logList .log-row .log-msg');
      const style = getComputedStyle(msg);
      return { wordBreak: style.wordBreak, whiteSpace: style.whiteSpace, overflows: msg.scrollWidth > msg.clientWidth + 1 };
    })()`);
    assert.equal(wrap.wordBreak, 'break-word');
    assert.equal(wrap.overflows, false);
    await browser.evaluate("document.querySelector('#logChips [data-lfilter=\"err\"]').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#logList .log-row.err').length"), 0);
    await browser.evaluate("document.querySelector('#logChips [data-lfilter=\"all\"]').click()");

    await browser.evaluate("document.querySelector('#tabEvents').click()");
    assert.equal(await browser.evaluate("document.querySelector('#logPanel').hidden"), true);
    assert.equal(await browser.evaluate("document.querySelectorAll('#eventsBody .event-row').length"), 3);

    await browser.evaluate("document.querySelector('#eventChips [data-efilter=\"DIRECT\"]').click()");
    const rows = await browser.evaluate(`(() => ({
      count: document.querySelectorAll('#eventsBody .event-row').length,
      host: document.querySelector('#eventsBody .event-host .h').textContent,
      badge: document.querySelector('#eventsBody .badge').textContent,
      quickLabel: document.querySelector('#eventsBody .event-quick-btn')?.textContent?.trim(),
    }))()`);
    assert.equal(rows.count, 1);
    assert.equal(rows.host, 'www.baidu.com');
    assert.equal(rows.badge, '直连');
    assert.equal(rows.quickLabel, '改代理');
    await browser.evaluate("document.querySelector('#eventsBody .event-quick-btn').click()");
    const deadline = Date.now() + 5000;
    let quickReq;
    while (Date.now() < deadline) {
      quickReq = requests.findLast((r) => r.path === '/api/rules/quick-add');
      if (quickReq) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.deepEqual(quickReq?.body, { host: 'www.baidu.com', action: 'PROXY' });
    await browser.evaluate("document.querySelector('#eventChips [data-efilter=\"all\"]').click()");

    await browser.evaluate(`(() => {
      const input = document.querySelector('#eventSearch');
      input.value = 'xiaohongshu';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#eventsBody .event-row').length"), 1);
    assert.equal(await browser.evaluate("document.querySelector('#eventsBody .event-host .h').textContent"), 'www.xiaohongshu.com');
    assert.equal(await browser.evaluate("document.querySelector('#btnEventSearchClear').hidden"), false);

    await browser.evaluate(`(() => {
      const input = document.querySelector('#eventSearch');
      input.value = 'no-such-domain-xyz';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#eventsBody .event-row').length"), 0);
    assert.equal(await browser.evaluate("!!document.querySelector('#btnClearEventFilters')"), true);
    await browser.evaluate("document.querySelector('#btnClearEventFilters').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#eventsBody .event-row').length"), 3);

    const blockedEvent = {
      time: '14:03:12', host: '', action: 'REJECT', ok: false, pid: 5151,
      process: 'helper.exe', process_path: 'C:\\Apps\\Bin\\helper.exe', error: '进程没有网关访问权限',
      ancestors: [{ process: 'app.exe', process_path: 'C:\\Apps\\Example\\app.exe' }],
    };
    state.proxy_events.unshift(blockedEvent);
    await browser.evaluate('refresh()');
    await browser.evaluate("document.querySelector('#eventChips [data-efilter=\"REJECT\"]').click()");
    const block = await browser.evaluate(`(() => {
      const row = document.querySelector('#eventsBody .event-row');
      return {
        count: document.querySelectorAll('#eventsBody .event-row').length,
        title: row.querySelector('.h').textContent,
        path: row.querySelector('.r').textContent,
        reason: row.querySelector('.e').textContent,
        badge: row.querySelector('.badge').textContent,
        hasRuleAction: !!row.querySelector('[data-qhost]'),
        hasAppAction: !!row.querySelector('[data-qapp-path]'),
      };
    })()`);
    assert.deepEqual(block, {
      count: 1, title: 'helper.exe · PID 5151', path: blockedEvent.process_path,
      reason: blockedEvent.error, badge: '拦截', hasRuleAction: false, hasAppAction: true,
    });
    const addFromEvent = "document.querySelector('#eventsBody [data-qapp-path]').click()";
    const addRequestsBefore = requests.filter(r => r.path === '/api/app/add').length;
    await browser.evaluate(addFromEvent);
    await browser.waitFor("document.querySelector('#editor').hidden === false");
    const appDraft = await browser.evaluate(`({
      name: document.querySelector('#fName').value,
      exe: document.querySelector('#fExe').value,
      title: document.querySelector('#editorTitle').textContent,
      allowChildren: document.querySelector('#fAllowProxyChildren').checked,
      parent: document.querySelector('#fParent').value,
    })`);
    assert.deepEqual(appDraft, {name: 'helper.exe', exe: blockedEvent.process_path, title: '添加应用', allowChildren: false, parent: 'sample-app'});
    await browser.evaluate("document.querySelector('#btnCancel').click()");
    assert.equal(requests.filter(r => r.path === '/api/app/add').length, addRequestsBefore);
    await browser.evaluate(addFromEvent);
    await browser.evaluate("document.querySelector('#btnSave').click()");
    await browser.waitFor("document.querySelector('#editor').hidden === true");
    const savedApp = requests.findLast(r => r.path === '/api/app/add').body;
    assert.equal(savedApp.exe, blockedEvent.process_path);
    assert.equal(savedApp.from_rejection, true);
    assert.equal(savedApp.allow_proxy_children, false);
    assert.equal(savedApp.parent_id, 'sample-app');
    assert.equal(await browser.evaluate("document.querySelector('#eventsBody [data-qapp-path]') === null"), true);
    await browser.evaluate(`(() => {
      const input = document.querySelector('#eventSearch');
      input.value = '5151';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#eventsBody .event-row').length"), 1);
    state.apps = state.apps.filter(app => app.exe !== blockedEvent.process_path);
    state.proxy_events = state.proxy_events.filter(event => event.action !== 'REJECT');
    await browser.evaluate('refresh()');
    await browser.evaluate(`(() => {
      document.querySelector('#btnEventSearchClear').click();
      document.querySelector('#eventChips [data-efilter="all"]').click();
    })()`);

    const largeRenderCount = await browser.evaluate(`(() => {
      const backup = STATE.proxy_events.slice();
      STATE.proxy_events = Array.from({ length: 60 }, (_, i) => ({
        time: '14:10:00',
        host: 'svc-' + i + '.example',
        action: i % 2 === 0 ? 'PROXY' : 'DIRECT',
        ok: true,
        rule: 'MATCH,PROXY',
      }));
      renderEvents();
      const rendered = document.querySelectorAll('#eventsBody .event-row').length;
      STATE.proxy_events = backup;
      renderEvents();
      return rendered;
    })()`);
    assert.equal(largeRenderCount, 60);

    const savedEvents = state.proxy_events.slice();
    await browser.evaluate("document.querySelector('#btnClearEvents').click()");
    await browser.waitFor("document.querySelectorAll('#eventsBody .event-row').length === 0");
    assert.equal(await browser.evaluate("document.querySelector('#btnClearEvents').disabled"), true);
    assert.equal(await browser.evaluate("document.querySelector('#eventsCount').textContent"), '0');
    assert.ok(requests.some((r) => r.path === '/api/events/clear'));
    state.proxy_events = savedEvents;
    await browser.evaluate(`STATE.proxy_events = ${JSON.stringify(savedEvents)}; renderEvents();`);
  });

  await t.test('opens an app’s ended connections from its cumulative traffic and sorts by upload or download', async () => {
    await browser.evaluate("document.querySelector('#navTraffic').click(); document.querySelector('#tabConnections').click()");
    await browser.waitFor("document.querySelector('#connsBody .conn-group[data-gkey=\"app:sample-app\"] .conn-group-bytes')");
    assert.equal(await browser.evaluate("document.querySelector('[data-history-app=\"app:sample-app\"]')?.tagName"), 'BUTTON');
    await browser.evaluate(`(() => {
      const apps = STATE.apps;
      const other = {id: 'other-agy', name: '同名应用', resolved_exe: 'C:/Other/agy.EXE'};
      STATE.apps = [...apps, other];
      try {
        const owner = connAttribution(ACTIVE_CONNS.connections.find(c => c.id === 'c3'));
        return owner.key;
      } finally {
        STATE.apps = apps;
      }
    })()`).then(key => assert.equal(key, 'app:sample-app'));
    await browser.evaluate("document.querySelector('[data-history-app=\"app:sample-app\"]').click()");
    await browser.waitFor("document.querySelector('#connsBody .conn-row[data-cid=\"c-ended-upload\"]')");
    assert.ok(requests.some((r) => r.path === '/api/connections/history'));
    const view = await browser.evaluate(`(() => {
      const rows = [...document.querySelectorAll('#connsBody .conn-row')];
      return {
        rows: rows.map(row => row.dataset.cid),
        score: rows[0].querySelector('.conn-bytes').textContent,
        owner: rows[0].querySelector('.conn-proc').textContent,
        details: rows[0].querySelector('.conn-meta').textContent,
        liveSpeed: rows[0].querySelector('.conn-row-speed')?.textContent || '',
        actions: document.querySelectorAll('#connsBody [data-qhost], #connsBody .conn-close-btn').length,
        allHidden: document.querySelector('#btnCloseAllConns').hidden,
        app: document.querySelector('#connAppFilter').value,
        sort: document.querySelector('#connHistorySort').value,
      };
    })()`);
    assert.deepEqual(view.rows, ['c-ended-upload', 'c-ended-recent']);
    assert.equal(view.score, '↑ 321.00 MB · ↓ 4.0 KB');
    assert.match(view.owner, /示例应用.*agy\.EXE/);
    assert.match(view.details, /12-03 11:16:00/);
    assert.match(view.details, /PID 13608/);
    assert.equal(view.liveSpeed, '');
    assert.equal(view.actions, 0);
    assert.equal(view.allHidden, true);
    assert.equal(view.app, 'app:sample-app');
    assert.equal(view.sort, 'tx_bytes');

    await browser.evaluate(`(() => {
      const sort = document.querySelector('#connHistorySort');
      sort.value = 'rx_bytes';
      sort.dispatchEvent(new Event('change'));
    })()`);
    assert.equal(await browser.evaluate("document.querySelector('#connsBody .conn-row').dataset.cid"), 'c-ended-recent');
    await browser.evaluate(`(() => {
      const input = document.querySelector('#connSearch');
      input.value = 'upload.example';
      input.dispatchEvent(new Event('input'));
    })()`);
    assert.deepEqual(await browser.evaluate("[...document.querySelectorAll('#connsBody .conn-row')].map(row => row.dataset.cid)"), ['c-ended-upload']);

    await browser.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    const contentWidth = await browser.evaluate("document.documentElement.scrollWidth");
    const historyOverflows = await browser.evaluate("(() => {const list = document.querySelector('#connsBody'); return list.scrollWidth > list.clientWidth;})()");
    assert.ok(contentWidth <= 390, `history page width: ${contentWidth}px`);
    assert.equal(historyOverflows, false);
    await browser.send('Emulation.setDeviceMetricsOverride', { width: 1120, height: 780, deviceScaleFactor: 1, mobile: false });

    const refreshDeadline = Date.now() + 3000;
    while (!requests.some((r) => r.path === '/api/connections/history' && r.revision === '1') && Date.now() < refreshDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.ok(requests.some((r) => r.path === '/api/connections/history' && r.revision === '1'));
    await browser.evaluate(`(() => {
      document.querySelector('#btnConnSearchClear').click();
      const app = document.querySelector('#connAppFilter');
      app.value = 'all';
      app.dispatchEvent(new Event('change'));
      document.querySelector('#btnConnViewActive').click();
    })()`);
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-row').length === 3");
  });

  await t.test('active connections tab merges child processes into parent app group, filters by app/action, toggles flat mode, and supports per-app/single/all disconnect', async () => {
    await browser.evaluate("document.querySelector('#navTraffic').click()");
    await browser.waitFor("document.querySelector('#viewTraffic').hidden === false");
    await browser.evaluate("document.querySelector('#tabConnections').click()");
    await browser.waitFor("document.querySelector('#connsPanel').hidden === false && document.querySelectorAll('#connsBody .conn-group').length === 2");

    const info = await browser.evaluate(`(() => ({
      selected: document.querySelector('#tabConnections').getAttribute('aria-selected'),
      eventsHidden: document.querySelector('#eventsBody').hidden,
      closeAllVisible: !document.querySelector('#btnCloseAllConns').hidden,
      clearEventsHidden: document.querySelector('#btnClearEvents').hidden,
      summary: document.querySelector('#connsSummaryCount').textContent,
      groupNames: [...document.querySelectorAll('#connsBody .conn-group-name')].map(el => el.textContent.trim()),
      groupKeys: [...document.querySelectorAll('#connsBody .conn-group')].map(el => el.dataset.gkey),
      rowCount: document.querySelectorAll('#connsBody .conn-row').length,
      appOptions: [...document.querySelectorAll('#connAppFilter option')].map(o => o.value),
      parentHasIcon: !!document.querySelector('#connsBody .conn-group[data-gkey="app:sample-app"] .conn-group-avatar img'),
      directRowPill: !!document.querySelector('#connsBody .conn-row[data-cid="c1"] .conn-proc'),
      childRowPill: document.querySelector('#connsBody .conn-row[data-cid="c3"] .conn-proc.child')?.textContent?.trim() || '',
      summarySpeed: document.querySelector('#connsSummarySpeed')?.textContent?.trim() || '',
      summaryTraffic: document.querySelector('#connsSummaryTraffic')?.textContent?.trim() || '',
      parentGroupSpeed: document.querySelector('#connsBody .conn-group[data-gkey="app:sample-app"] .conn-speed-pill')?.textContent?.trim() || '',
      parentGroupBytes: document.querySelector('#connsBody .conn-group[data-gkey="app:sample-app"] .conn-group-bytes')?.textContent?.trim() || '',
      rowSpeed: document.querySelector('#connsBody .conn-row[data-cid="c1"] .conn-row-speed')?.textContent?.trim() || '',
    }))()`);
    assert.equal(info.selected, 'true');
    assert.equal(info.eventsHidden, true);
    assert.equal(info.closeAllVisible, true);
    assert.equal(info.clearEventsHidden, true);
    assert.equal(info.summary, '3 条活跃连接 · 2 个应用');
    assert.deepEqual(info.groupNames, ['示例应用', 'chrome.exe']);
    assert.deepEqual(info.groupKeys, ['app:sample-app', 'proc:chrome.exe']);
    assert.equal(info.rowCount, 3);
    assert.deepEqual(info.appOptions, ['all', 'app:sample-app', 'proc:chrome.exe']);
    assert.equal(info.parentHasIcon, true);
    assert.equal(info.directRowPill, false);
    assert.equal(info.childRowPill, 'agy.EXE');
    assert.equal(info.summarySpeed, '↑ 8.0 KB/s · ↓ 160.0 KB/s');
    assert.equal(info.summaryTraffic, '累计 ↑ 54.0 KB · ↓ 2.59 MB');
    assert.equal(info.parentGroupSpeed, '↑ 8.0 KB/s · ↓ 160.0 KB/s');
    assert.equal(info.parentGroupBytes, '累计 ↑ 50.0 KB · ↓ 2.50 MB');
    assert.equal(info.rowSpeed, '↑ 4.0 KB/s · ↓ 120.0 KB/s');

    if (process.env.DROIDBRIDGE_UI_SHOT_CONNS) {
      await new Promise((resolve) => setTimeout(resolve, 220));
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_CONNS, Buffer.from(shot.data, 'base64'));
    }

    // Collapse & expand one app group
    await browser.evaluate("document.querySelector('#connsBody .conn-group-toggle[data-gtoggle=\"app:sample-app\"]').click()");
    assert.equal(await browser.evaluate("document.querySelector('#connsBody .conn-group[data-gkey=\"app:sample-app\"]').classList.contains('collapsed')"), true);
    await browser.evaluate("document.querySelector('#connsBody .conn-group-toggle[data-gtoggle=\"app:sample-app\"]').click()");
    assert.equal(await browser.evaluate("document.querySelector('#connsBody .conn-group[data-gkey=\"app:sample-app\"]').classList.contains('collapsed')"), false);

    // Filter by app dropdown (shows both direct app.exe and child agy.EXE)
    await browser.evaluate(`(() => {
      const sel = document.querySelector('#connAppFilter');
      sel.value = 'app:sample-app';
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-group').length"), 1);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-row').length"), 2);
    await browser.evaluate(`(() => {
      const sel = document.querySelector('#connAppFilter');
      sel.value = 'all';
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);

    // Toggle flat mode and back to group mode
    await browser.evaluate("document.querySelector('#btnConnModeFlat').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-group').length"), 0);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-proc').length"), 3);
    await browser.evaluate("document.querySelector('#btnConnModeGroup').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-group').length"), 2);

    // Search by child process name 'agy' matches only child row inside parent app group
    await browser.evaluate(`(() => {
      const input = document.querySelector('#connSearch');
      input.value = 'agy';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-row').length"), 1);
    assert.equal(await browser.evaluate("document.querySelector('#connsBody .conn-group')?.dataset.gkey"), 'app:sample-app');

    // Search by parent app name matches both parent and child rows
    await browser.evaluate(`(() => {
      const input = document.querySelector('#connSearch');
      input.value = '示例应用';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-row').length"), 2);
    await browser.evaluate("document.querySelector('#btnConnSearchClear').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-row').length"), 3);

    // Filter by DIRECT chip
    await browser.evaluate("document.querySelector('#connChips [data-cfilter=\"DIRECT\"]').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-row').length"), 1);
    await browser.evaluate("document.querySelector('#connChips [data-cfilter=\"all\"]').click()");

    // Close entire app group (示例应用 with app.exe + child agy.EXE -> confirm modal closes both,
    // and 示例应用 remains visible in disconnected cumulative section!)
    await browser.evaluate("document.querySelector('#connsBody .conn-close-btn[data-gclose=\"app:sample-app\"]').click()");
    await browser.waitFor("document.querySelector('#confirm').hidden === false");
    assert.match(await browser.evaluate("document.querySelector('#confirmTitle').textContent"), /示例应用/);
    await browser.evaluate("document.querySelector('#confirmOk').click()");
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-row').length === 1");
    assert.ok(requests.some((r) => r.path === '/api/connections/close' && r.body?.id === 'c1'));
    assert.ok(requests.some((r) => r.path === '/api/connections/close' && r.body?.id === 'c3'));
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-group.idle[data-gkey=\"app:sample-app\"]').length"), 1);
    assert.equal(
      await browser.evaluate("document.querySelector('#connsBody .conn-group.idle[data-gkey=\"app:sample-app\"] .conn-group-bytes')?.textContent?.trim()"),
      '累计 ↑ 50.0 KB · ↓ 2.50 MB',
    );

    // Close all remaining connections with confirmation modal
    await browser.evaluate("document.querySelector('#btnCloseAllConns').click()");
    await browser.waitFor("document.querySelector('#confirm').hidden === false");
    assert.equal(await browser.evaluate("document.querySelector('#confirmTitle').textContent"), '断开全部活跃连接');
    await browser.evaluate("document.querySelector('#confirmOk').click()");
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-row').length === 0");
    assert.ok(requests.some((r) => r.path === '/api/connections/close' && r.body?.all === true));
    assert.equal(await browser.evaluate("document.querySelector('#btnCloseAllConns').disabled"), true);
    // Disconnected apps still show cumulative totals until reset
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-group.idle').length"), 2);

    // Reset cumulative stats clears idle cards and zeroes counters
    await browser.evaluate("document.querySelector('#btnResetConnStats').click()");
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-group.idle').length === 0");
    assert.ok(requests.some((r) => r.path === '/api/connections/reset-stats'));
    assert.equal(await browser.evaluate("document.querySelector('#connsSummaryTraffic').textContent.trim()"), '累计 ↑ 0 B · ↓ 0 B');
    assert.equal(await browser.evaluate("document.querySelector('#btnResetConnStats').disabled"), true);
    await browser.evaluate("document.querySelector('[data-cview=\"ended\"]').click()");
    await browser.waitFor("document.querySelector('#connsBody').textContent.includes('暂无有流量的已结束连接')");
    await browser.evaluate("document.querySelector('#btnConnViewActive').click()");

    // Verify segmented tab buttons never shift horizontally across all 4 traffic center subtabs
    const tabRects = await browser.evaluate(`(() => {
      const read = () => ({
        c: document.querySelector('#tabConnections').getBoundingClientRect().left,
        e: document.querySelector('#tabEvents').getBoundingClientRect().left,
        r: document.querySelector('#tabRules').getBoundingClientRect().left,
        l: document.querySelector('#tabLogs').getBoundingClientRect().left,
      });
      setDiagnosticTab('connections'); const onConns = read();
      setDiagnosticTab('events'); const onEvents = read();
      setDiagnosticTab('rules'); const onRules = read();
      setDiagnosticTab('logs'); const onLogs = read();
      setDiagnosticTab('connections');
      return { onConns, onEvents, onRules, onLogs };
    })()`);
    for (const k of ['c', 'e', 'r', 'l']) {
      assert.ok(Math.abs(tabRects.onConns[k] - tabRects.onEvents[k]) < 0.5, `tab ${k} shifted between connections & events`);
      assert.ok(Math.abs(tabRects.onConns[k] - tabRects.onRules[k]) < 0.5, `tab ${k} shifted between connections & rules`);
      assert.ok(Math.abs(tabRects.onConns[k] - tabRects.onLogs[k]) < 0.5, `tab ${k} shifted between connections & logs`);
    }

    // Return to events tab so subsequent tests start cleanly
    await browser.evaluate("document.querySelector('#tabEvents').click()");
  });

  await t.test('app traffic overview ranks apps by usage, splits proxy/direct, and keeps filtered disconnected apps visible', async () => {
    // The previous subtest reset the stats; restore the fixture and keep only c3 (agy.EXE, child of 示例应用) active
    setConnections({
      stats: initialProcessStats,
      ended: initialEndedConnections,
      active: [{
      id: 'c3',
      host: 'daily-cloudcode-pa.googleapis.com',
      port: 443,
      target: 'daily-cloudcode-pa.googleapis.com:443',
      protocol: 'HTTPS',
      action: 'PROXY',
      rule: 'MATCH,PROXY',
      client: '127.0.0.1:53121',
      pid: 13608,
      process: 'agy.EXE',
      process_path: 'C:\\Users\\SR\\.mirasim\\agents\\antigravity\\current\\bin\\agy.EXE',
      ancestors: [{ pid: 1672, process: 'app.exe', process_path: 'C:\\Apps\\Example\\app.exe' }],
      started_time: '11:15:20',
      duration_s: 120,
      tx_bytes: 6144,
      rx_bytes: 51200,
      tx_bps: 4096,
      rx_bps: 40960,
      active: true,
    }] });
    await browser.evaluate(`(() => {
      document.querySelector('#navTraffic').click();
      document.querySelector('#tabConnections').click();
      document.querySelector('[data-cview="apps"]').click();
    })()`);
    await browser.waitFor("document.querySelectorAll('#connsBody [data-akey]').length === 2");

    const overview = await browser.evaluate(`(() => ({
      selected: document.querySelector('[data-cview="apps"]').getAttribute('aria-pressed'),
      keys: [...document.querySelectorAll('#connsBody [data-akey]')].map((el) => el.dataset.akey),
      totals: [...document.querySelectorAll('#connsBody .app-stat-side .app-stat-total:nth-child(2)')].map((el) => el.textContent.trim()),
      pcts: [...document.querySelectorAll('#connsBody .app-stat-pct')].map((el) => el.textContent.trim()),
      activeBadges: [...document.querySelectorAll('#connsBody [data-akey]')].map((el) => el.querySelectorAll('.badge.good').length),
      legend: document.querySelector('#connsBody .app-stat-legend')?.textContent.replace(/\\s+/g, ' ').trim() || '',
      proxySegWidths: [...document.querySelectorAll('#connsBody .app-stat-bar .seg-proxy')].map((el) => el.style.width),
      summary: document.querySelector('#connsSummaryCount').textContent,
      traffic: document.querySelector('#connsSummaryTraffic').textContent.trim(),
      layoutModeHidden: document.querySelector('#connLayoutMode').hidden,
      closeAllHidden: document.querySelector('#btnCloseAllConns').hidden,
    }))()`);
    assert.equal(overview.selected, 'true');
    // Ranked by total bytes: 示例应用 (2.55 MB) before chrome.exe (100.0 KB)
    assert.deepEqual(overview.keys, ['app:sample-app', 'proc:chrome.exe']);
    assert.deepEqual(overview.totals, ['2.55 MB', '100.0 KB']);
    assert.equal(overview.pcts[0], '96.3%');
    assert.equal(overview.pcts[1], '3.7%');
    assert.deepEqual(overview.activeBadges, [1, 0]);
    assert.match(overview.legend, /走代理 2\.50 MB/);
    assert.match(overview.legend, /直连 150\.0 KB/);
    // 示例应用 is nearly all proxy; chrome.exe is all direct
    assert.equal(overview.proxySegWidths[0], '98.08%');
    assert.equal(overview.proxySegWidths[1], '0%');
    assert.equal(overview.summary, '2 个应用 · 1 个活跃');
    assert.equal(overview.traffic, '累计 ↑ 54.0 KB · ↓ 2.59 MB');
    assert.equal(overview.layoutModeHidden, true);
    assert.equal(overview.closeAllHidden, true);

    // PROXY filter scopes every number to the proxied share only
    await browser.evaluate("document.querySelector('#connChips [data-cfilter=\"PROXY\"]').click()");
    const proxied = await browser.evaluate(`(() => ({
      keys: [...document.querySelectorAll('#connsBody [data-akey]')].map((el) => el.dataset.akey),
      totals: [...document.querySelectorAll('#connsBody .app-stat-side .app-stat-total:nth-child(2)')].map((el) => el.textContent.trim()),
      traffic: document.querySelector('#connsSummaryTraffic').textContent.trim(),
      legendPresent: !!document.querySelector('#connsBody .app-stat-legend'),
    }))()`);
    assert.deepEqual(proxied.keys, ['app:sample-app']);
    assert.deepEqual(proxied.totals, ['2.50 MB']);
    assert.equal(proxied.traffic, '代理累计 ↑ 48.0 KB · ↓ 2.45 MB');
    assert.equal(proxied.legendPresent, false);

    // DIRECT filter surfaces the disconnected app.exe share that the old idle section used to hide
    await browser.evaluate("document.querySelector('#connChips [data-cfilter=\"DIRECT\"]').click()");
    const direct = await browser.evaluate(`(() => ({
      keys: [...document.querySelectorAll('#connsBody [data-akey]')].map((el) => el.dataset.akey),
      totals: [...document.querySelectorAll('#connsBody .app-stat-side .app-stat-total:nth-child(2)')].map((el) => el.textContent.trim()),
      traffic: document.querySelector('#connsSummaryTraffic').textContent.trim(),
      segClass: document.querySelector('#connsBody .app-stat-bar i')?.className || '',
    }))()`);
    assert.deepEqual(direct.keys, ['proc:chrome.exe', 'app:sample-app']);
    assert.deepEqual(direct.totals, ['100.0 KB', '50.0 KB']);
    assert.equal(direct.traffic, '直连累计 ↑ 6.0 KB · ↓ 144.0 KB');
    assert.equal(direct.segClass, 'seg-direct');

    // Back to "all", then expand a row in place: active + ended details load without leaving the overview
    await browser.evaluate("document.querySelector('#connChips [data-cfilter=\"all\"]').click()");
    await browser.evaluate("document.querySelector('#connsBody [data-atoggle=\"app:sample-app\"]').click()");
    await browser.waitFor("document.querySelector('#connsBody [data-akey=\"app:sample-app\"] .app-stat-detail .conn-row') !== null");
    // Ended connections are fetched on demand after the row expands
    await browser.waitFor("document.querySelectorAll('#connsBody [data-akey=\"app:sample-app\"] .app-stat-detail .conn-idle-divider').length === 2");
    const expanded = await browser.evaluate(`(() => ({
      ariaExpanded: document.querySelector('#connsBody [data-atoggle=\"app:sample-app\"]').getAttribute('aria-expanded'),
      viewStillApps: document.querySelector('[data-cview="apps"]').getAttribute('aria-pressed'),
      appFilterUntouched: document.querySelector('#connAppFilter').value,
      dividers: [...document.querySelectorAll('#connsBody [data-akey=\"app:sample-app\"] .conn-idle-divider')].map((el) => el.textContent.trim()),
      rowIds: [...document.querySelectorAll('#connsBody [data-akey=\"app:sample-app\"] .app-stat-detail .conn-row')].map((el) => el.dataset.cid),
      otherRowStillCollapsed: document.querySelectorAll('#connsBody [data-akey=\"proc:chrome.exe\"] .app-stat-detail').length,
    }))()`);
    assert.equal(expanded.ariaExpanded, 'true');
    assert.equal(expanded.viewStillApps, 'true');
    assert.equal(expanded.appFilterUntouched, 'all');
    assert.deepEqual(expanded.dividers, ['活跃 1 条', '已结束 2 条']);
    // c3 is live; c-ended-upload/c-ended-recent belong to 示例应用 via agy.EXE, sorted by upload
    assert.deepEqual(expanded.rowIds, ['c3', 'c-ended-upload', 'c-ended-recent']);
    assert.equal(expanded.otherRowStillCollapsed, 0);

    await browser.evaluate("document.querySelector('#connsBody [data-atoggle=\"app:sample-app\"]').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .app-stat-detail').length"), 0);

    await browser.evaluate("document.querySelector('#tabEvents').click()");
  });

  await t.test('collapses repeated target connections in both ended and active views with aggregate sorting and batch close', async () => {
    const baseChild = {
      protocol: 'HTTPS', action: 'PROXY', rule: 'MATCH,PROXY', client: '127.0.0.1:54000',
      process: 'agy.EXE', process_path: 'C:\\Users\\SR\\.mirasim\\agents\\antigravity\\current\\bin\\agy.EXE',
      ancestors: [{ pid: 1672, process: 'app.exe', process_path: 'C:\\Apps\\Example\\app.exe' }],
    };
    setConnections({
      ended: [
        { ...baseChild, id: 'ce1', host: 'daily-cloudcode-pa.googleapis.com', target: 'daily-cloudcode-pa.googleapis.com:443', pid: 13800, duration_s: 900, started_time: '09:26:04', ended_at: 1796268064, ended_time: '12-09 09:41:04', tx_bytes: 10 * 1048576, rx_bytes: 200 * 1024 },
        { ...baseChild, id: 'ce2', host: 'daily-cloudcode-pa.googleapis.com', target: 'daily-cloudcode-pa.googleapis.com:443', pid: 13800, duration_s: 600, started_time: '09:22:52', ended_at: 1796267572, ended_time: '12-09 09:32:52', tx_bytes: 8 * 1048576, rx_bytes: 100 * 1024 },
        { ...baseChild, id: 'ce3', host: 'daily-cloudcode-pa.googleapis.com', target: 'daily-cloudcode-pa.googleapis.com:443', pid: 13801, duration_s: 300, started_time: '09:14:04', ended_at: 1796266744, ended_time: '12-09 09:19:04', tx_bytes: 6 * 1048576, rx_bytes: 50 * 1024 },
        { ...baseChild, id: 'ce4', host: 'single-large.example.test', target: 'single-large.example.test:443', pid: 13802, duration_s: 120, started_time: '09:10:00', ended_at: 1796266200, ended_time: '12-09 09:12:00', tx_bytes: 15 * 1048576, rx_bytes: 1024 * 1024 },
      ],
      active: [
        { ...baseChild, id: 'ca1', host: 'daily-cloudcode-pa.googleapis.com', target: 'daily-cloudcode-pa.googleapis.com:443', pid: 13800, started_time: '09:40:00', duration_s: 120, tx_bytes: 20480, rx_bytes: 102400, tx_bps: 4096, rx_bps: 20480, active: true },
        { ...baseChild, id: 'ca2', host: 'daily-cloudcode-pa.googleapis.com', target: 'daily-cloudcode-pa.googleapis.com:443', pid: 13800, started_time: '09:41:00', duration_s: 60, tx_bytes: 10240, rx_bytes: 51200, tx_bps: 2048, rx_bps: 10240, active: false },
        { id: 'ca3', host: 'www.baidu.com', port: 443, target: 'www.baidu.com:443', protocol: 'HTTPS', action: 'DIRECT', rule: 'DOMAIN-SUFFIX,baidu.com,DIRECT', client: '127.0.0.1:54010', pid: 8820, process: 'chrome.exe', process_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', ancestors: [], started_time: '09:41:10', duration_s: 45, tx_bytes: 1024, rx_bytes: 2048, tx_bps: 0, rx_bps: 0, active: false },
      ],
    });

    // 1. Ended connections: 3 repeated target requests collapse into 1 cluster and sort ahead of 15 MB single row (24 MB > 15 MB)
    await browser.evaluate(`(() => {
      document.querySelector('#navTraffic').click();
      document.querySelector('#tabConnections').click();
      document.querySelector('[data-cview="ended"]').click();
      document.querySelector('#connHistorySort').value = 'tx_bytes';
      loadClosedConnections(true);
    })()`);
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-cluster').length === 1");
    const endedSummary = await browser.evaluate(`(() => {
      const children = [...document.querySelector('#connsBody').children];
      const cluster = document.querySelector('#connsBody .conn-cluster');
      return {
        topOrder: children.map((el) => el.classList.contains('conn-cluster') ? 'cluster:' + el.querySelector('.conn-target').textContent : 'row:' + el.dataset.cid),
        expanded: cluster.querySelector('.conn-cluster-toggle').getAttribute('aria-expanded'),
        countText: cluster.querySelector('.conn-count-pill').textContent.trim(),
        bytesText: cluster.querySelector('.conn-cluster-head .conn-bytes').textContent.trim(),
        metaText: cluster.querySelector('.conn-cluster-head .conn-meta').textContent,
        visibleDetailRows: cluster.querySelectorAll('.conn-cluster-body .conn-row').length,
        detailHidden: getComputedStyle(cluster.querySelector('.conn-cluster-body')).display === 'none',
      };
    })()`);
    assert.deepEqual(endedSummary.topOrder, ['cluster:daily-cloudcode-pa.googleapis.com:443', 'row:ce4']);
    assert.equal(endedSummary.expanded, 'false');
    assert.equal(endedSummary.countText, '3 次');
    assert.equal(endedSummary.bytesText, '↑ 24.00 MB · ↓ 350.0 KB');
    assert.match(endedSummary.metaText, /最近结束 12-09 09:41:04/);
    assert.match(endedSummary.metaText, /累计持续 30:00/);
    assert.match(endedSummary.metaText, /2 个 PID/);
    assert.equal(endedSummary.detailHidden, true);

    // Expand cluster to inspect individual ended rows, then collapse back
    await browser.evaluate("document.querySelector('#connsBody .conn-cluster-toggle').click()");
    const expandedInfo = await browser.evaluate(`(() => {
      const cluster = document.querySelector('#connsBody .conn-cluster');
      return {
        expanded: cluster.querySelector('.conn-cluster-toggle').getAttribute('aria-expanded'),
        detailVisible: getComputedStyle(cluster.querySelector('.conn-cluster-body')).display !== 'none',
        detailIds: [...cluster.querySelectorAll('.conn-cluster-body .conn-row')].map((r) => r.dataset.cid),
      };
    })()`);
    assert.equal(expandedInfo.expanded, 'true');
    assert.equal(expandedInfo.detailVisible, true);
    assert.deepEqual(expandedInfo.detailIds, ['ce1', 'ce2', 'ce3']);

    // Sort by download: single-large (1 MB) moves ahead of cluster (350 KB)
    await browser.evaluate(`(() => {
      const sel = document.querySelector('#connHistorySort');
      sel.value = 'rx_bytes';
      sel.dispatchEvent(new Event('change'));
    })()`);
    assert.deepEqual(await browser.evaluate("[...document.querySelector('#connsBody').children].map((el) => el.classList.contains('conn-cluster') ? 'cluster' : el.dataset.cid)"), ['ce4', 'cluster']);

    // Mobile 390px: no horizontal overflow while expanded
    await browser.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    assert.equal(await browser.evaluate("document.querySelector('#connsBody').scrollWidth > document.querySelector('#connsBody').clientWidth"), false);
    await browser.send('Emulation.setDeviceMetricsOverride', { width: 1120, height: 780, deviceScaleFactor: 1, mobile: false });

    // Searching a unique PID leaves 1 match -> renders as a plain single row without cluster wrapper
    await browser.evaluate(`(() => {
      const input = document.querySelector('#connSearch');
      input.value = '13801';
      input.dispatchEvent(new Event('input'));
    })()`);
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-cluster').length"), 0);
    assert.deepEqual(await browser.evaluate("[...document.querySelectorAll('#connsBody .conn-row')].map((r) => r.dataset.cid)"), ['ce3']);
    await browser.evaluate("document.querySelector('#btnConnSearchClear').click()");

    // 2. Active connections: grouped mode collapses repeated target under app group, shows aggregate speed/bytes and batch close
    await browser.evaluate("document.querySelector('#btnConnViewActive').click(); loadConnections()");
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-cluster').length === 1");
    const activeCluster = await browser.evaluate(`(() => {
      const cluster = document.querySelector('#connsBody .conn-group[data-gkey="app:sample-app"] .conn-cluster');
      return {
        expanded: cluster.querySelector('.conn-cluster-toggle').getAttribute('aria-expanded'),
        countText: cluster.querySelector('.conn-count-pill').textContent.trim(),
        liveDot: cluster.querySelector('.conn-dot').classList.contains('live'),
        speedText: cluster.querySelector('.conn-row-speed')?.textContent?.trim() || '',
        bytesText: cluster.querySelector('.conn-cluster-head .conn-bytes')?.textContent?.trim() || '',
        hasQuickRule: !!cluster.querySelector('.conn-cluster-head [data-qhost="daily-cloudcode-pa.googleapis.com"]'),
        closeBtnText: cluster.querySelector('.conn-cluster-head .conn-close-btn')?.textContent?.trim() || '',
        closeIds: cluster.querySelector('.conn-cluster-head .conn-close-btn')?.dataset.gids || '',
      };
    })()`);
    assert.deepEqual(activeCluster, {
      expanded: 'false',
      countText: '2 次',
      liveDot: true,
      speedText: '↑ 6.0 KB/s · ↓ 30.0 KB/s',
      bytesText: '↑ 30.0 KB · ↓ 150.0 KB',
      hasQuickRule: true,
      closeBtnText: '断开全部',
      closeIds: 'ca1,ca2',
    });

    // Flat mode also collapses repeated target by app + target
    await browser.evaluate("document.querySelector('#btnConnModeFlat').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#connsBody .conn-cluster').length"), 1);
    assert.equal(await browser.evaluate("document.querySelector('#connsBody .conn-cluster .conn-proc').textContent.trim()"), 'agy.EXE');
    await browser.evaluate("document.querySelector('#btnConnModeGroup').click()");

    // Batch close from cluster header asks confirmation then closes both connections
    await browser.evaluate("document.querySelector('#connsBody .conn-cluster-head .conn-close-btn').click()");
    await browser.waitFor("document.querySelector('#confirm').hidden === false");
    assert.match(await browser.evaluate("document.querySelector('#confirmBody').textContent"), /2 条活跃连接/);
    await browser.evaluate("document.querySelector('#confirmOk').click()");
    await browser.waitFor("document.querySelectorAll('#connsBody .conn-cluster').length === 0 && document.querySelectorAll('#connsBody .conn-row').length === 1");

    // Clean up for subsequent tests
    setConnections({ active: [], ended: [] });
    await browser.evaluate("loadConnections(); document.querySelector('#tabEvents').click()");
  });

  await t.test('rules subtab in traffic center provides code editor with line numbers, Tab/Shift+Tab, Enter auto-indent, Ctrl+/, and domain testing', async () => {
    await browser.evaluate("document.querySelector('#navTraffic').click()");
    await browser.waitFor("document.querySelector('#viewTraffic').hidden === false");
    await browser.evaluate("document.querySelector('#tabRules').click()");
    await browser.waitFor("document.querySelector('#rulesPane').hidden === false");
    await browser.waitFor("document.querySelector('#rulesContent').value.includes('MATCH,PROXY')");

    // Verify line-number gutter, syntax highlight overlay, and matched rule highlighting
    await browser.evaluate("document.querySelector('#ruleTestHost').value = 'https://www.baidu.com/s'");
    await browser.evaluate("document.querySelector('#btnRuleTest').click()");
    await browser.waitFor("document.querySelector('#ruleTestResult').hidden === false");
    const testInfo = await browser.evaluate(`(() => ({
      testText: document.querySelector('#ruleTestResult').textContent,
      gutterCount: document.querySelectorAll('#rulesGutter .gutter-num').length,
      highlightLines: document.querySelectorAll('#rulesHighlight .code-line').length,
      matchedGutter: document.querySelector('#rulesGutter .gutter-num.is-match')?.textContent || '',
      hasDirectToken: !!document.querySelector('#rulesHighlight .tok-direct'),
      hasProxyToken: !!document.querySelector('#rulesHighlight .tok-proxy'),
    }))()`);
    assert.match(testInfo.testText, /DOMAIN-SUFFIX,baidu\.com,DIRECT/);
    assert.equal(testInfo.gutterCount, 4);
    assert.equal(testInfo.highlightLines, 4);
    assert.equal(testInfo.matchedGutter, '2');
    assert.equal(testInfo.hasDirectToken, true);
    assert.equal(testInfo.hasProxyToken, true);
    if (process.env.DROIDBRIDGE_UI_SHOT_RULES) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_RULES, Buffer.from(shot.data, 'base64'));
    }

    // Verify real code editor keyboard shortcuts: Tab indent, Shift+Tab outdent, Enter smart indent, Ctrl+/ comment toggle, template insert
    const editorBehavior = await browser.evaluate(`(() => {
      const ta = document.querySelector('#rulesContent');
      ta.value = 'rules:\\n- DOMAIN,a.test,DIRECT\\n- MATCH,PROXY';
      syncRulesEditor();

      // 1) Multi-line Tab indent on lines 2-3
      const line2Start = ta.value.indexOf('- DOMAIN');
      ta.focus();
      ta.setSelectionRange(line2Start, ta.value.length);
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
      const afterTab = ta.value;

      // 2) Shift+Tab outdent back
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }));
      const afterShiftTab = ta.value;

      // 3) Re-indent then Ctrl+/ toggle comment on line 2
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
      const l2 = ta.value.indexOf('  - DOMAIN');
      ta.setSelectionRange(l2 + 3, l2 + 3);
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: '/', ctrlKey: true, bubbles: true, cancelable: true }));
      const afterComment = ta.value;
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: '/', ctrlKey: true, bubbles: true, cancelable: true }));
      const afterUncomment = ta.value;

      // 4) Enter at end of rule line auto-inserts "  - "
      const l2End = ta.value.indexOf('DIRECT') + 'DIRECT'.length;
      ta.setSelectionRange(l2End, l2End);
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      const afterEnter = ta.value;

      // 5) Template button inserts rule above MATCH
      ta.value = 'rules:\\n  - MATCH,PROXY\\n';
      syncRulesEditor();
      document.querySelector('.editor-tpl-btn[data-rtpl="DOMAIN,example.com,DIRECT"]').click();
      const afterTpl = ta.value;
      const dirtyVisible = !document.querySelector('#rulesDirtyBadge').hidden;
      const cursorText = document.querySelector('#rulesCursorPos').textContent;
      return { afterTab, afterShiftTab, afterComment, afterUncomment, afterEnter, afterTpl, dirtyVisible, cursorText };
    })()`);
    assert.equal(editorBehavior.afterTab, 'rules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,PROXY');
    assert.equal(editorBehavior.afterShiftTab, 'rules:\n- DOMAIN,a.test,DIRECT\n- MATCH,PROXY');
    assert.equal(editorBehavior.afterComment, 'rules:\n  # - DOMAIN,a.test,DIRECT\n  - MATCH,PROXY');
    assert.equal(editorBehavior.afterUncomment, 'rules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,PROXY');
    assert.equal(editorBehavior.afterEnter, 'rules:\n  - DOMAIN,a.test,DIRECT\n  - \n  - MATCH,PROXY');
    assert.equal(editorBehavior.afterTpl, 'rules:\n  - DOMAIN,example.com,DIRECT\n  - MATCH,PROXY\n');
    assert.equal(editorBehavior.dirtyVisible, true);
    assert.match(editorBehavior.cursorText, /第 2 行/);

    // Verify Ctrl+S saves rules directly
    await browser.evaluate(`(() => {
      const ta = document.querySelector('#rulesContent');
      ta.value = 'rules:\\n  - DOMAIN,new.test,DIRECT\\n  - MATCH,PROXY\\n';
      syncRulesEditor();
      ta.focus();
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, bubbles: true, cancelable: true }));
    })()`);
    const deadline = Date.now() + 5000;
    let saveReq;
    while (Date.now() < deadline) {
      saveReq = requests.findLast((r) => r.path === '/api/rules');
      if (saveReq) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.ok(saveReq);
    assert.match(saveReq.body.content, /DOMAIN,new\.test,DIRECT/);
  });

  await t.test('phone screen view connects via WS, forwards controls, guards IME composition Enter, and pauses off-tab', async () => {
    await browser.evaluate("document.querySelector('#navPhone').click()");
    await browser.waitFor("document.querySelector('#viewPhone').hidden === false");

    const idle = await browser.evaluate(`(() => ({
      emptyVisible: !document.querySelector('#phoneEmpty').hidden,
      liveHidden: document.querySelector('#phoneLiveWrap').hidden,
      liveDotHidden: document.querySelector('#navPhoneLive').hidden,
      qualityLabels: [...document.querySelectorAll('#phoneQuality option')].map(o => o.textContent.trim()),
      fpsLabels: [...document.querySelectorAll('#phoneMaxFps option')].map(o => o.textContent.trim()),
      emptyDesc: document.querySelector('#phoneEmptyDesc').textContent,
    }))()`);
    assert.equal(idle.emptyVisible, true);
    assert.equal(idle.liveHidden, true);
    assert.equal(idle.liveDotHidden, true);
    assert.ok(idle.qualityLabels.some((s) => s.includes('长边 1080')));
    assert.ok(idle.fpsLabels.some((s) => s.includes('上限 60 FPS')));
    assert.match(idle.emptyDesc, /Test Phone/);
    if (process.env.DROIDBRIDGE_UI_SHOT_PHONE_IDLE) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_PHONE_IDLE, Buffer.from(shot.data, 'base64'));
    }

    // Connect phone mirror
    await browser.evaluate("document.querySelector('#btnPhoneToggle').click()");
    await browser.waitFor("document.querySelector('#phoneLiveWrap').hidden === false && PHONE_WS && PHONE_WS.readyState === 1");
    const connected = await browser.evaluate(`(() => ({
      liveDotVisible: !document.querySelector('#navPhoneLive').hidden,
      statSize: document.querySelector('#phoneStatSize').textContent,
      statBattery: document.querySelector('#phoneStatBattery').textContent,
      statNet: document.querySelector('#phoneStatNet').textContent,
      quickRowRemoved: !document.querySelector('#btnPhoneLaunchClash') && !document.querySelector('#btnPhoneUpload') && !document.querySelector('#btnPopUpload'),
      shotVisible: !document.querySelector('#btnPhoneShot').hidden,
      recVisible: !document.querySelector('#btnPhoneRec').hidden,
      metaSub: document.querySelector('#phoneMetaSub').textContent,
      toggleText: document.querySelector('#btnPhoneToggle').textContent,
    }))()`);
    assert.equal(connected.liveDotVisible, true);
    assert.equal(connected.statSize, '512×1080');
    assert.equal(connected.statBattery, '84% · 已插电 · 22.6°C');
    assert.equal(connected.statNet, 'Wi-Fi · 172.20.10.4');
    assert.equal(connected.quickRowRemoved, true);
    assert.equal(connected.shotVisible, true);
    assert.equal(connected.recVisible, true);
    assert.match(connected.metaSub, /SM-G9730.*512×1080.*上限 60/);
    assert.equal(connected.toggleText, '断开连接');

    // Pull phone clipboard -> displays synced text and enables copy button
    await browser.evaluate("document.querySelector('#btnPhoneClipPull').click()");
    await browser.waitFor("document.querySelector('#phoneClipPreview').textContent.includes('884210')");
    assert.equal(await browser.evaluate("document.querySelector('#btnPhoneClipCopy').disabled"), false);

    // File / APK upload via uploadPhoneFiles
    await browser.evaluate("uploadPhoneFiles([new File(['PK-demo'], 'demo.apk', { type: 'application/vnd.android.package-archive' })])");
    const upDeadline = Date.now() + 4000;
    let upReq;
    while (Date.now() < upDeadline) {
      upReq = requests.findLast((r) => r.path === '/api/phone/upload');
      if (upReq) break;
      await new Promise((resolve) => setTimeout(resolve, 40));
    }
    assert.equal(upReq?.name, 'demo.apk');
    assert.equal(upReq?.size, 7);

    // Paint a mock phone frame so live screenshot looks realistic if captured
    if (process.env.DROIDBRIDGE_UI_SHOT_PHONE_LIVE) {
      await browser.evaluate(`(() => {
        const c = document.querySelector('#phoneCanvas');
        const ctx = c.getContext('2d');
        const g = ctx.createLinearGradient(0, 0, c.width, c.height);
        g.addColorStop(0, '#1e3a8a'); g.addColorStop(1, '#0f766e');
        ctx.fillStyle = g; ctx.fillRect(0, 0, c.width, c.height);
        ctx.fillStyle = '#fff'; ctx.font = 'bold 42px sans-serif';
        ctx.fillText('12:30', 44, 160);
        ctx.font = '24px sans-serif'; ctx.fillStyle = 'rgba(255,255,255,.82)';
        ctx.fillText('Samsung SM-G9730 · 512×1080', 44, 210);
      })()`);
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_PHONE_LIVE, Buffer.from(shot.data, 'base64'));
    }

    const waitWs = async (predicate) => {
      const deadline = Date.now() + 4000;
      while (Date.now() < deadline) {
        const found = wsMessages.findLast(predicate);
        if (found) return found;
        await new Promise((resolve) => setTimeout(resolve, 40));
      }
      return null;
    };

    // Canvas touch down/up, right-click back, wheel scroll, focused digit does not switch view
    await browser.evaluate(`(() => {
      const c = document.querySelector('#phoneCanvas');
      const r = c.getBoundingClientRect();
      const cx = r.left + r.width / 2;
      const cy = r.top + r.height / 2;
      c.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerId: 1, clientX: cx, clientY: cy }));
      c.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, button: 0, pointerId: 1, clientX: cx, clientY: cy }));
      c.dispatchEvent(new WheelEvent('wheel', { bubbles: true, cancelable: true, clientX: cx, clientY: cy, deltaY: 150 }));
      c.focus();
      c.dispatchEvent(new KeyboardEvent('keydown', { key: '1', bubbles: true, cancelable: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelector('#viewPhone').hidden"), false, 'digit 1 on focused canvas must not switch tab');
    const touchDown = await waitWs((m) => m.type === 'touch' && m.action === 'down');
    const scrollMsg = await waitWs((m) => m.type === 'scroll');
    const textKey = await waitWs((m) => m.type === 'text' && m.text === '1');
    assert.ok(touchDown);
    assert.equal(touchDown.width, 512);
    assert.equal(touchDown.height, 1080);
    assert.ok(scrollMsg && scrollMsg.dy < 0);
    assert.ok(textKey);

    // Ctrl + Wheel pinch zoom emits dual-finger touch events (pointer_id 100 and 101)
    await browser.evaluate(`(() => {
      const c = document.querySelector('#phoneCanvas');
      const r = c.getBoundingClientRect();
      c.dispatchEvent(new WheelEvent('wheel', { bubbles: true, cancelable: true, ctrlKey: true, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, deltaY: -120 }));
    })()`);
    const pinchF1Up = await waitWs((m) => m.type === 'touch' && m.action === 'up' && m.pointer_id === 100);
    const pinchF2Up = await waitWs((m) => m.type === 'touch' && m.action === 'up' && m.pointer_id === 101);
    assert.ok(pinchF1Up && pinchF2Up, 'Ctrl+Wheel pinch must emit dual-finger touch sequences');

    // Screen-off button toggles display_power and updates badge
    await browser.evaluate("document.querySelector('#btnPhoneScreenOff').click()");
    const pwrOff = await waitWs((m) => m.type === 'display_power' && m.on === false);
    assert.ok(pwrOff);
    await browser.waitFor("document.querySelector('#phoneCtrlBadge').textContent === '息屏中'");

    // IME composition acceptance test: 1st Enter during IME composing MUST NOT send; 2nd Enter after compositionend MUST send
    const beforeClipCount = wsMessages.filter((m) => m.type === 'clipboard').length;
    await browser.evaluate(`(() => {
      const ta = document.querySelector('#phoneTextInput');
      ta.focus();
      ta.value = '你好世界';
      ta.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true }));
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }));
    })()`);
    await new Promise((resolve) => setTimeout(resolve, 120));
    assert.equal(wsMessages.filter((m) => m.type === 'clipboard').length, beforeClipCount, 'Enter during IME composition must not send');
    assert.equal(await browser.evaluate("document.querySelector('#phoneTextInput').value"), '你好世界');

    await browser.evaluate(`(() => {
      const ta = document.querySelector('#phoneTextInput');
      ta.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true }));
      ta.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: false, bubbles: true, cancelable: true }));
    })()`);
    const clipMsg = await waitWs((m) => m.type === 'clipboard' && m.text === '你好世界' && m.paste === true);
    assert.ok(clipMsg, '2nd Enter after IME compositionend must send clipboard paste');
    assert.equal(await browser.evaluate("document.querySelector('#phoneTextInput').value"), '');

    // Switching away pauses video while keeping green live dot; switching back resumes
    await browser.evaluate("document.querySelector('#navApps').click()");
    const pauseMsg = await waitWs((m) => m.type === 'pause' && m.paused === true);
    assert.ok(pauseMsg);
    assert.equal(await browser.evaluate("document.querySelector('#navPhoneLive').hidden"), false);
    await browser.evaluate("document.querySelector('#navPhone').click()");
    const resumeMsg = await waitWs((m) => m.type === 'pause' && m.paused === false);
    assert.ok(resumeMsg);

    // Disconnect stops session and hides green live dot
    await browser.evaluate("document.querySelector('#btnPhoneToggle').click()");
    await browser.waitFor("document.querySelector('#phoneEmpty').hidden === false");
    assert.equal(await browser.evaluate("document.querySelector('#navPhoneLive').hidden"), true);
    assert.ok(requests.some((r) => r.path === '/api/phone/stop'));

    // Phone App Picker: lists user apps, filters system apps, pins to Apps shelf, and opens virtual display popout
    await browser.evaluate("document.querySelector('#btnPhoneOpenApps').click()");
    await browser.waitFor("document.querySelector('#phoneAppModal').hidden === false && document.querySelectorAll('#phoneAppList .phone-picker-row').length === 2");
    assert.equal(await browser.evaluate("document.querySelectorAll('#phoneAppList .phone-picker-row').length"), 2);
    await browser.evaluate("document.querySelector('#phoneAppFilterChips [data-pfilter=\"all\"]').click()");
    assert.equal(await browser.evaluate("document.querySelectorAll('#phoneAppList .phone-picker-row').length"), 3);
    await browser.evaluate("document.querySelector('#phoneAppFilterChips [data-pfilter=\"user\"]').click()");

    // Pin FlClash to Apps shelf and open virtual display window
    await browser.evaluate("document.querySelector('#phoneAppList button[data-mpin=\"com.follow.clash\"]').click()");
    await browser.waitFor("document.querySelector('#phoneAppList button[data-mpin=\"com.follow.clash\"]')?.textContent?.trim() === '已固定'");
    await browser.evaluate("document.querySelector('#phoneAppList button[data-mopen=\"com.follow.clash\"]').click()");
    await browser.waitFor("document.querySelectorAll('#phoneSessionsList .phone-session-pill').length === 1");
    assert.ok(requests.some((r) => r.path === '/api/phone/app/open' && r.body?.package === 'com.follow.clash' && r.body?.popout === true));
    await browser.evaluate("document.querySelector('#btnPhoneAppModalClose').click()");
    assert.equal(await browser.evaluate("document.querySelector('#phoneAppModal').hidden"), true);

    // Verify pinned FlClash appears on Apps shelf with running badge and unpins cleanly
    await browser.evaluate("document.querySelector('#navApps').click()");
    await browser.waitFor("document.querySelector('#pinnedPhoneAppsWrap').hidden === false");
    assert.equal(await browser.evaluate("document.querySelectorAll('#pinnedPhoneAppsGrid .phone-app-card').length"), 1);
    assert.match(await browser.evaluate("document.querySelector('#pinnedPhoneAppsGrid .phone-app-card').textContent"), /FlClash[\s\S]*运行中/);
    await browser.evaluate("document.querySelector('#pinnedPhoneAppsGrid button[data-punpin=\"com.follow.clash\"]').click()");
    await browser.waitFor("document.querySelector('#pinnedPhoneAppsWrap').hidden === true");

    // Verify standalone popout window (?phone_window=app_com_follow_clash) renders cleanly with compact bar & IME drawer
    const popBrowser = await startBrowser(findBrowser());
    try {
      await popBrowser.send('Emulation.setDeviceMetricsOverride', { width: 420, height: 780, deviceScaleFactor: 1, mobile: false });
      await popBrowser.send('Page.navigate', { url: `${url}/?phone_window=app_com_follow_clash` });
      await popBrowser.waitFor("document.readyState === 'complete'");
      await popBrowser.waitFor("document.querySelector('#phoneLiveWrap').hidden === false && PHONE_WS && PHONE_WS.readyState === 1");
      const popInfo = await popBrowser.evaluate(`(() => ({
        isPopout: document.body.classList.contains('phone-popout-mode'),
        title: document.title,
        barTitle: document.querySelector('#phonePopoutTitle').textContent.trim(),
        barDim: document.querySelector('#phonePopoutDim').textContent.trim(),
        presetVal: document.querySelector('#popPresetSelect').value,
        sidebarHidden: getComputedStyle(document.querySelector('.sidebar')).display === 'none',
        railHidden: getComputedStyle(document.querySelector('.phone-rail')).display === 'none',
        stageW: Math.round(document.querySelector('#mainStage').getBoundingClientRect().width),
        barW: Math.round(document.querySelector('#phonePopoutBar').getBoundingClientRect().width),
        canvasW: Math.round(document.querySelector('#phoneCanvas').getBoundingClientRect().width),
        overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
      }))()`);
      assert.equal(popInfo.isPopout, true);
      assert.equal(popInfo.title, 'FlClash · DroidBridge 手机应用');
      assert.equal(popInfo.barTitle, 'FlClash');
      assert.equal(popInfo.barDim, '480×856');
      assert.equal(popInfo.presetVal, 'phone');
      assert.equal(popInfo.sidebarHidden, true);
      assert.equal(popInfo.railHidden, true);
      assert.ok(popInfo.stageW >= 418, `expected full stage width >= 418, got ${popInfo.stageW}`);
      assert.ok(popInfo.barW >= 418, `expected full bar width >= 418, got ${popInfo.barW}`);
      assert.ok(popInfo.canvasW >= 380, `expected portrait canvas >= 380px wide, got ${popInfo.canvasW}`);
      assert.equal(popInfo.overflowX, false);

      if (process.env.DROIDBRIDGE_UI_SHOT_POPOUT) {
        await popBrowser.evaluate(`(() => {
          const c = document.querySelector('#phoneCanvas');
          const ctx = c.getContext('2d');
          const g = ctx.createLinearGradient(0, 0, c.width, c.height);
          g.addColorStop(0, '#0f172a'); g.addColorStop(1, '#1d4ed8');
          ctx.fillStyle = g; ctx.fillRect(0, 0, c.width, c.height);
          ctx.fillStyle = '#fff'; ctx.font = 'bold 34px sans-serif';
          ctx.fillText('FlClash', 36, 96);
          ctx.font = '20px sans-serif'; ctx.fillStyle = 'rgba(255,255,255,.85)';
          ctx.fillText('1080p 清晰竖屏 · 480×856', 36, 138);
        })()`);
        const shot = await popBrowser.send('Page.captureScreenshot', { format: 'png' });
        await writeFile(process.env.DROIDBRIDGE_UI_SHOT_POPOUT, Buffer.from(shot.data, 'base64'));
      }

      // Direct PC IME typing via #phoneImeProxy: clicking canvas focuses proxy, English symbols + Enter preserve strict FIFO order, Chinese composition pastes directly, Ctrl+A sends meta ctrl
      const wsStartIdx = wsMessages.length;
      const focusedId = await popBrowser.evaluate(`(() => {
        const c = document.querySelector('#phoneCanvas');
        const r = c.getBoundingClientRect();
        c.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, pointerId: 1, clientX: r.left + 80, clientY: r.top + 120 }));
        c.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true, button: 0, clientX: r.left + 80, clientY: r.top + 120 }));
        return document.activeElement && document.activeElement.id;
      })()`);
      assert.equal(focusedId, 'phoneImeProxy');

      await popBrowser.evaluate(`(() => {
        const p = document.querySelector('#phoneImeProxy');
        p.value = 'hello, world.?/';
        p.dispatchEvent(new InputEvent('input', { bubbles: true, data: 'hello, world.?/', isComposing: false }));
        p.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
      })()`);
      const enClip = await waitWs((m) => m.type === 'clipboard' && m.text === 'hello, world.?/' && m.paste === true);
      const enEnter = await waitWs((m) => m.type === 'key' && m.keycode === 66);
      assert.ok(enClip && enEnter, 'direct English + symbols followed by Enter must send clipboard paste then Enter');
      const clipIdx = wsMessages.indexOf(enClip, wsStartIdx);
      const enterIdx = wsMessages.indexOf(enEnter, wsStartIdx);
      assert.ok(clipIdx < enterIdx, `paste (${clipIdx}) must arrive strictly before Enter (${enterIdx})`);

      await popBrowser.evaluate(`(() => {
        const p = document.querySelector('#phoneImeProxy');
        p.dispatchEvent(new CompositionEvent('compositionstart', { bubbles: true }));
        p.value = '你好，世界！';
        p.dispatchEvent(new CompositionEvent('compositionend', { bubbles: true, data: '你好，世界！' }));
        p.dispatchEvent(new KeyboardEvent('keydown', { key: 'a', ctrlKey: true, bubbles: true, cancelable: true }));
      })()`);
      const cnDirect = await waitWs((m) => m.type === 'clipboard' && m.text === '你好，世界！' && m.paste === true);
      const ctrlA = await waitWs((m) => m.type === 'key' && m.keycode === 29 && m.meta === 0x3000);
      assert.ok(cnDirect, 'direct Chinese IME composition on canvas must paste directly');
      assert.ok(ctrlA, 'Ctrl+A on proxy must forward Android KEYCODE_A with META_CTRL');

      // Ctrl+C & Ctrl+V work even when focus is on document.body (e.g. after Alt+Tab from another PC app).
      // With the "Ctrl+V sends PC clipboard" switch off (the default), Ctrl+V pastes the phone's own clipboard.
      const keyCount = (pred) => wsMessages.filter(pred).length;
      const fireCtrlCV = () => popBrowser.evaluate(`(() => {
        document.activeElement && document.activeElement.blur && document.activeElement.blur();
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'c', ctrlKey: true, bubbles: true, cancelable: true }));
        const dt = new DataTransfer();
        dt.setData('text/plain', '来自电脑CtrlV的文本');
        document.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dt }));
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'v', ctrlKey: true, bubbles: true, cancelable: true }));
      })()`);
      const setPastePc = (on) => popBrowser.evaluate(`(() => {
        const box = document.querySelector('#phoneClipPastePc');
        box.checked = ${on ? 'true' : 'false'};
        box.dispatchEvent(new Event('change'));
      })()`);

      await setPastePc(false);
      const nativePasteBefore = keyCount((m) => m.type === 'key' && m.keycode === 279);
      const clipBeforeOff = keyCount((m) => m.type === 'clipboard');
      await fireCtrlCV();
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal(keyCount((m) => m.type === 'clipboard'), clipBeforeOff, 'switch off: a paste event must not forward the PC clipboard');
      assert.equal(keyCount((m) => m.type === 'key' && m.keycode === 279), nativePasteBefore + 1, 'switch off: Ctrl+V must paste the phone clipboard');

      // Turning the switch on restores forwarding the PC clipboard with paste=true
      await setPastePc(true);
      await fireCtrlCV();
      const ctrlC = await waitWs((m) => m.type === 'get_clipboard' && m.copy_key === 1);
      const ctrlV = await waitWs((m) => m.type === 'clipboard' && m.text === '来自电脑CtrlV的文本' && m.paste === true);
      assert.ok(ctrlC, 'Ctrl+C anywhere in phone view must emit native scrcpy get_clipboard(copy_key=1)');
      assert.ok(ctrlV, 'Ctrl+V with the switch on must forward clipboard text with paste=true');
      assert.equal(await popBrowser.evaluate("localStorage.getItem('droidbridge.phoneClipPastePc')"), '1');
      // Leave the switch at its default for later assertions
      await setPastePc(false);

      // Right-click on canvas opens quick context menu instead of unexpectedly navigating Back
      const backBefore = wsMessages.filter((m) => m.type === 'action' && m.name === 'back_or_screen_on').length;
      const menuRect = await popBrowser.evaluate(`(() => {
        const c = document.querySelector('#phoneCanvas');
        const r = c.getBoundingClientRect();
        c.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 2, pointerId: 2, clientX: r.right - 20, clientY: r.bottom - 20 }));
        c.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2, clientX: r.right - 20, clientY: r.bottom - 20 }));
        const m = document.querySelector('#phoneContextMenu');
        const mr = m.getBoundingClientRect();
        return { hidden: m.hidden, left: Math.round(mr.left), right: Math.round(mr.right), bottom: Math.round(mr.bottom), vw: window.innerWidth, vh: window.innerHeight };
      })()`);
      assert.equal(menuRect.hidden, false);
      assert.ok(menuRect.right <= menuRect.vw && menuRect.bottom <= menuRect.vh, `context menu must stay inside viewport: ${JSON.stringify(menuRect)}`);
      await new Promise((resolve) => setTimeout(resolve, 60));
      assert.equal(wsMessages.filter((m) => m.type === 'action' && m.name === 'back_or_screen_on').length, backBefore, 'right-click must NOT send back_or_screen_on');
      if (process.env.DROIDBRIDGE_UI_SHOT_CTX_MENU) {
        const shot = await popBrowser.send('Page.captureScreenshot', { format: 'png' });
        await writeFile(process.env.DROIDBRIDGE_UI_SHOT_CTX_MENU, Buffer.from(shot.data, 'base64'));
      }
      // Clicking "返回上一页" in context menu sends back_or_screen_on and closes menu
      await popBrowser.evaluate("document.querySelector('#phoneContextMenu button[data-pctx=\"back\"]').click()");
      const ctxBack = await waitWs((m) => m.type === 'action' && m.name === 'back_or_screen_on');
      assert.ok(ctxBack);
      assert.equal(await popBrowser.evaluate("document.querySelector('#phoneContextMenu').hidden"), true);

      // Regression: resizing popout window wider than 760px / 960px / 1080px MUST fill full width (never collapse to 220px sidebar column!)
      await popBrowser.send('Emulation.setDeviceMetricsOverride', { width: 1200, height: 780, deviceScaleFactor: 1, mobile: false });
      await new Promise((resolve) => setTimeout(resolve, 150));
      // Switch preset inline to tablet (960x600) and verify full-width landscape scaling + backend resize + ime_policy=local
      await popBrowser.evaluate(`(() => {
        const sel = document.querySelector('#popPresetSelect');
        sel.value = 'tablet';
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await popBrowser.waitFor("document.querySelector('#phonePopoutDim').textContent.trim() === '960×600'");
      await new Promise((resolve) => setTimeout(resolve, 120));
      const wideInfo = await popBrowser.evaluate(`(() => {
        const stage = document.querySelector('#mainStage').getBoundingClientRect();
        const pane = document.querySelector('#viewPhone').getBoundingClientRect();
        const bar = document.querySelector('#phonePopoutBar').getBoundingClientRect();
        const vp = document.querySelector('#phoneViewport').getBoundingClientRect();
        const c = document.querySelector('#phoneCanvas').getBoundingClientRect();
        return {
          bodyDisplay: getComputedStyle(document.body).display,
          stageW: Math.round(stage.width),
          paneW: Math.round(pane.width),
          barW: Math.round(bar.width),
          vpW: Math.round(vp.width),
          canvasW: Math.round(c.width),
          canvasH: Math.round(c.height),
          overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
        };
      })()`);
      assert.equal(wideInfo.bodyDisplay, 'flex');
      assert.ok(wideInfo.stageW >= 1198, `expected wide stageW >= 1198, got ${wideInfo.stageW}`);
      assert.ok(wideInfo.paneW >= 1198, `expected wide paneW >= 1198 (not capped at 1080), got ${wideInfo.paneW}`);
      assert.ok(wideInfo.barW >= 1198, `expected wide barW >= 1198, got ${wideInfo.barW}`);
      assert.ok(wideInfo.vpW >= 1198, `expected wide vpW >= 1198, got ${wideInfo.vpW}`);
      assert.ok(wideInfo.canvasW >= 1100, `expected wide tablet canvasW >= 1100, got ${wideInfo.canvasW}`);
      assert.ok(wideInfo.canvasH >= 680, `expected wide tablet canvasH >= 680, got ${wideInfo.canvasH}`);
      assert.equal(wideInfo.overflowX, false);
      const tabletOpenReq = requests.findLast((r) => r.path === '/api/phone/app/open');
      assert.equal(tabletOpenReq?.body?.ime_policy, 'local');
      const presetResizeReq = requests.findLast((r) => r.path === '/api/phone/window/resize');
      assert.equal(presetResizeReq?.body?.width, 990);
      assert.equal(presetResizeReq?.body?.height, 691);

      // Clicking "1:1" matches current window physical pixels (1200x780 -> ~1184x728 8-aligned)
      await popBrowser.evaluate("document.querySelector('#btnPopMatch').click()");
      await popBrowser.waitFor("document.querySelector('#popPresetSelect').value === 'custom'");
      const matchReq = requests.findLast((r) => r.path === '/api/phone/app/open');
      assert.match(String(matchReq?.body?.custom_display || ''), /^\d{3,4}x\d{3,4}\/\d{3}$/);
      assert.equal(matchReq?.body?.ime_policy, 'local');
      await new Promise((resolve) => setTimeout(resolve, 100));

      if (process.env.DROIDBRIDGE_UI_SHOT_POPOUT_WIDE) {
        await popBrowser.evaluate(`(() => {
          const c = document.querySelector('#phoneCanvas');
          const ctx = c.getContext('2d');
          ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, c.width, c.height);
          ctx.fillStyle = '#f8fafc'; ctx.fillRect(0, 0, 340, c.height);
          ctx.strokeStyle = '#e2e8f0'; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(340, 0); ctx.lineTo(340, c.height); ctx.stroke();
          ctx.fillStyle = '#0f172a'; ctx.font = 'bold 38px sans-serif';
          ctx.fillText('FlClash · 1:1 窗口像素匹配', 390, 190);
          ctx.fillStyle = '#475569'; ctx.font = '24px sans-serif';
          ctx.fillText(c.width + '×' + c.height + ' · 跟随电脑输入法直打中/英', 390, 245);
        })()`);
        const shot = await popBrowser.send('Page.captureScreenshot', { format: 'png' });
        await writeFile(process.env.DROIDBRIDGE_UI_SHOT_POPOUT_WIDE, Buffer.from(shot.data, 'base64'));
      }

      // Clicking "贴合" sends a fresh window resize request
      const resizeBefore = requests.filter((r) => r.path === '/api/phone/window/resize').length;
      await popBrowser.evaluate("document.querySelector('#btnPopFit').click()");
      const deadlineFit = Date.now() + 3000;
      while (Date.now() < deadlineFit && requests.filter((r) => r.path === '/api/phone/window/resize').length <= resizeBefore) {
        await new Promise((resolve) => setTimeout(resolve, 40));
      }
      const fitReq = requests.findLast((r) => r.path === '/api/phone/window/resize');
      assert.ok(fitReq && fitReq.body.width >= 320 && fitReq.body.height >= 320);

      // Popout IME drawer sends Chinese paste via WS
      await popBrowser.evaluate(`(() => {
        document.querySelector('#btnPopIme').click();
        const ta = document.querySelector('#popImeInput');
        ta.value = '独立窗口中文';
        document.querySelector('#btnPopImeSend').click();
      })()`);
      const popClip = await waitWs((m) => m.type === 'clipboard' && m.text === '独立窗口中文' && m.paste === true);
      assert.ok(popClip);
      assert.deepEqual(popBrowser.runtimeErrors, []);
      const beforeUnload = requests.length;
      await popBrowser.send('Page.navigate', { url: 'about:blank' });
      const deadlineUnload = Date.now() + 2500;
      let stopped;
      while (Date.now() < deadlineUnload && !stopped) {
        stopped = requests.slice(beforeUnload).find((r) => r.path === '/api/phone/stop' && r.session === 'app_com_follow_clash');
        if (!stopped) await new Promise((resolve) => setTimeout(resolve, 25));
      }
      assert.ok(stopped?.hasHeaderToken);
      assert.equal(stopped.hasUrlToken, false);
    } finally {
      await popBrowser.close();
    }
    // Close virtual session cleanly
    await browser.evaluate("stopPhoneVirtualSession('app_com_follow_clash')");
  });

  await t.test('multi-device ADB selector in settings view passes serial and refreshes proxy chain immediately', async () => {
    await browser.evaluate("document.querySelector('#navSettings').click()");
    await browser.waitFor("document.querySelector('#viewSettings').hidden === false");
    await browser.evaluate("loadAdbState()");
    if (process.env.DROIDBRIDGE_UI_SHOT_SETTINGS) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_SETTINGS, Buffer.from(shot.data, 'base64'));
    }
    const beforeStateCount = requests.filter((r) => r.path === '/api/state').length;
    await browser.evaluate(`(() => {
      ADB_STATE = {
        adb_found: true,
        adb_path: 'C:\\\\fake\\\\adb.exe',
        devices: [
          { serial: 'DEV-1', model: 'Phone A', state: 'device' },
          { serial: 'DEV-2', model: 'Phone B', state: 'device' },
        ],
        forwards: [],
        upstream_port: 5038,
        selected_serial: 'DEV-1',
        error: '',
      };
      SELECTED_ADB_SERIAL = '';
      renderAdb();
      const sel = document.querySelector('#adbDeviceSelect');
      sel.value = 'DEV-2';
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    assert.equal(await browser.evaluate("document.querySelector('#adbDevicePickerRow').hidden"), false);
    await browser.evaluate("document.querySelector('#btnAdbForward').click()");
    const deadline = Date.now() + 5000;
    let fwdReq;
    while (Date.now() < deadline) {
      fwdReq = requests.findLast((r) => r.path === '/api/adb/forward');
      if (fwdReq && requests.filter((r) => r.path === '/api/state').length > beforeStateCount) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.deepEqual(fwdReq?.body, { serial: 'DEV-2' });
    assert.ok(requests.filter((r) => r.path === '/api/state').length > beforeStateCount);
  });

  await t.test('shows Firefox profile tools and tray residency controls when applicable', async () => {
    await browser.evaluate("document.querySelector('#navApps').click()");
    await browser.waitFor("document.querySelector('#viewApps').hidden === false");
    const ffVisible = await browser.evaluate(`(() => {
      openEditor({
        ...STATE.apps[0],
        id: 'ff-test',
        name: 'FireFox',
        effective_kind: 'firefox',
        firefox_profile_dir: 'S:\\\\Mydevelop\\\\DroidBridge\\\\profiles\\\\ff-test',
      });
      const shown = !document.querySelector('#ffProfileTools').hidden;
      const fields = [...document.querySelectorAll('#editor input, #editor select')].map((el) => el.id);
      closeEditor();
      return { shown, fields };
    })()`);
    assert.equal(ffVisible.shown, true);
    assert.deepEqual(ffVisible.fields, ['fName', 'fExe', 'fArgs', 'fParent', 'fKind', 'fAllowProxyChildren', 'fNote']);

    const trayFooter = await browser.evaluate(`(() => {
      STATE.tray_active = true;
      render();
      const result = {
        quitHidden: document.querySelector('#btnQuitService').hidden,
        settingsQuitHidden: document.querySelector('#btnSettingsQuit').hidden,
        footText: document.querySelector('#footText').textContent,
      };
      STATE.tray_active = false;
      render();
      return result;
    })()`);
    assert.equal(trayFooter.quitHidden, false);
    assert.equal(trayFooter.settingsQuitHidden, false);
    assert.match(trayFooter.footText, /托盘常驻/);
  });

  await t.test('delete asks in-app and undo restores the app', async () => {
    await browser.evaluate("document.querySelector('#navApps').click()");
    const appId = await browser.evaluate(`(() => {
      const button = document.querySelector('#appGrid .card [data-act="del"]');
      const id = button.closest('.card').dataset.id;
      STATE.apps.find(app => app.id === id).allow_proxy_children = true;
      button.click();
      return id;
    })()`);
    await browser.waitFor("document.querySelector('#confirm').hidden === false");
    state.apps.find((app) => app.id === appId).allow_proxy_children = false;
    assert.equal(await browser.evaluate("document.querySelector('#confirmTitle').textContent"), '移除应用');
    await browser.evaluate("document.querySelector('#confirmOk').click()");
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 1");
    await browser.waitFor("!!document.querySelector('#toast button')");
    assert.equal(await browser.evaluate("document.querySelector('#toast button').textContent"), '撤销');
    await browser.evaluate("document.querySelector('#toast button').click()");
    await browser.waitFor("document.querySelectorAll('#appGrid .card').length === 2");
    assert.equal(requests.findLast((r) => r.path === '/api/app/add').body.allow_proxy_children, false);
  });

  await t.test('editor saves per-application child proxy permission and escape closes it', async () => {
    await browser.evaluate("document.querySelector('#btnAdd').click()");
    await browser.waitFor("document.querySelector('#editor').hidden === false");
    const editor = await browser.evaluate(`(() => ({
      hasAppBypass: !!document.querySelector('#fBypass'),
      fields: [...document.querySelectorAll('#editor input, #editor select')].map((el) => el.id),
    }))()`);
    assert.equal(editor.hasAppBypass, false);
    assert.deepEqual(editor.fields, ['fName', 'fExe', 'fArgs', 'fParent', 'fKind', 'fAllowProxyChildren', 'fNote']);
    assert.equal(await browser.evaluate("document.querySelector('#fAllowProxyChildren').checked"), false);
    await browser.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))");
    assert.equal(await browser.evaluate("document.querySelector('#editor').hidden"), true);

    const openExisting = "document.querySelector('#appGrid .card [data-act=\"edit\"]').click()";
    await browser.evaluate(openExisting);
    await browser.waitFor("document.querySelector('#editor').hidden === false");
    await browser.evaluate("document.querySelector('#fAllowProxyChildren').click(); document.querySelector('#btnSave').click()");
    await browser.waitFor("document.querySelector('#editor').hidden === true");
    assert.equal(requests.findLast((r) => r.path === '/api/app/update').body.allow_proxy_children, true);
    await browser.evaluate(openExisting);
    assert.equal(await browser.evaluate("document.querySelector('#fAllowProxyChildren').checked"), true);
    await browser.evaluate("document.querySelector('#btnCancel').click()");
  });

  await t.test('mobile layout has no horizontal overflow across views', async () => {
    await browser.evaluate("document.querySelector('#navApps').click()");
    await browser.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await new Promise((resolve) => setTimeout(resolve, 300));
    const layout = await browser.evaluate(`(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      chainVisible: !!document.querySelector('#chainPanel').offsetHeight,
      addVisible: !!document.querySelector('#btnAdd').offsetHeight,
      mobileToggleVisible: !!document.querySelector('#mobileProxyEnabled').offsetHeight,
      summaryVisible: !!document.querySelector('#mobileChainSummary').offsetHeight,
      summaryText: document.querySelector('#mobileChainText').textContent,
      summaryMeta: document.querySelector('#mobileChainMeta').textContent,
      railBelow: document.querySelector('#statusRail').getBoundingClientRect().top > document.querySelector('#appGrid').getBoundingClientRect().bottom - 1,
      singleColCards: (() => { const c = [...document.querySelectorAll('#appGrid .card')]; return c.length < 2 || Math.abs(c[0].getBoundingClientRect().top - c[1].getBoundingClientRect().top) > 1; })(),
    }))()`);
    assert.equal(layout.innerWidth, 390);
    assert.equal(layout.railBelow, true);
    assert.equal(layout.singleColCards, true);
    assert.ok(layout.scrollWidth <= layout.innerWidth + 1, `horizontal overflow: ${layout.scrollWidth} > ${layout.innerWidth}`);
    assert.equal(layout.chainVisible, true);
    assert.equal(layout.addVisible, true);
    assert.equal(layout.mobileToggleVisible, true);
    assert.equal(layout.summaryVisible, true);
    assert.equal(layout.summaryText, '链路畅通');
    assert.match(layout.summaryMeta, /网关 12ms · 上游 8ms/);
    if (process.env.DROIDBRIDGE_UI_SHOT_MOBILE) {
      const shot = await browser.send('Page.captureScreenshot', { format: 'png' });
      await writeFile(process.env.DROIDBRIDGE_UI_SHOT_MOBILE, Buffer.from(shot.data, 'base64'));
    }

    for (const navId of ['#navTraffic', '#navPhone', '#navSettings']) {
      await browser.evaluate(`document.querySelector(${JSON.stringify(navId)}).click()`);
      await new Promise((resolve) => setTimeout(resolve, 80));
      const overflow = await browser.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1');
      assert.equal(overflow, true, `mobile horizontal overflow on ${navId}`);
    }
    await browser.evaluate("document.querySelector('#navTraffic').click(); document.querySelector('#tabRules').click();");
    await new Promise((resolve) => setTimeout(resolve, 80));
    assert.equal(await browser.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), true, 'mobile horizontal overflow on #tabRules');
  });

  assert.deepEqual(browser.runtimeErrors, []);
});
