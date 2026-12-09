'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const net = require('net');
const crypto = require('crypto');
const https = require('https');

// 版本号只在这里定义一处：面板显示、上游版本比对、CI 打标签都读它。
const APP_VERSION = '1.4.7';

const DATA_DIR = process.env.DATA_DIR || '/data';
const BASE_PORT = parseInt(process.env.PORT || '8899', 10);
const MAX_TRIES = 60;
// 容器里端口是映射死的（8899:8899），程序要是自己往后自增到 8900，
// 外面映射的 8899 就指向空气了。所以 Docker 场景下用 STRICT_PORT=1 关掉自增：
// 端口被占就直接报错退出，让人一眼看到，而不是悄悄换到没人知道的端口上。
const STRICT_PORT = process.env.STRICT_PORT === '1';

fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_FILE = path.join(DATA_DIR, 'data.json');
const PORT_FILE = path.join(DATA_DIR, 'port.txt');
const PUB = path.join(__dirname, 'public');

const DEFAULTS = {
  settings: {
    // 新装默认就带密码：8899 通常是对外映射的，开着空密码等于把后台挂到公网上。
    // 想改成自己的，进「设置 → 访问密码」改；确实不要密码就显式给 PASSWORD=（空值）。
    password: process.env.PASSWORD === undefined ? 'admin123' : process.env.PASSWORD,
    // 不硬编码内网地址：由环境变量下发，或在管理页「设置」里填，
    // 也可以直接用「推送到电视」自动发现的设备。
    deviceIp: process.env.DEVICE_IP || '',
    devicePort: parseInt(process.env.DEVICE_PORT || '9978', 10),
    autoCheckHours: parseInt(process.env.AUTO_CHECK_HOURS || '1', 10),
    lastCheck: null
  },
  subs: [],
  // 见过一次的设备就记下来：播放器不开也能显示上次认出的名字和版本，
  // 不用每次都从零扫一遍才知道哪台是哪台。
  devices: {}
};

let db;
function load() {
  try {
    const d = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const s = Object.assign({}, DEFAULTS.settings, d.settings || {});
    // 环境变量一旦显式给出（哪怕是空值）就以它为准，否则用库里存的
    if (process.env.PASSWORD !== undefined) s.password = process.env.PASSWORD;
    db = {
      settings: s,
      subs: Array.isArray(d.subs) ? d.subs : [],
      devices: d.devices && typeof d.devices === 'object' && !Array.isArray(d.devices) ? d.devices : {}
    };
  } catch (e) {
    db = JSON.parse(JSON.stringify(DEFAULTS));
  }
}
load();

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
    } catch (e) {
      console.error('[save] 写入失败:', e.message);
    }
  }, 120);
}

function lanIp() {
  const ifs = os.networkInterfaces();
  const cands = [];
  for (const name of Object.keys(ifs)) {
    for (const i of ifs[name] || []) {
      if (i.family !== 'IPv4' && i.family !== 4) continue;
      if (i.internal) continue;
      if (/^172\.(1[7-9]|2\d|3[01])\./.test(i.address)) continue;
      if (i.address.startsWith('169.254.')) continue;
      cands.push(i.address);
    }
  }
  return cands[0] || '127.0.0.1';
}

const MY_IP = (process.env.HOST_IP || '').trim() || lanIp();
let currentPort = BASE_PORT;

function tokenOf(pwd) {
  return crypto.createHash('sha256').update('mo13-boxsubhub::' + pwd).digest('hex').slice(0, 32);
}

// 登录失败计数：只放内存，重启就清。key 是来源 IP
const loginFails = new Map();

function authed(req) {
  const pwd = db.settings.password;
  if (!pwd) return true;
  const ck = req.headers.cookie || '';
  const m = ck.match(/(?:^|;\s*)my_token=([^;]+)/);
  return !!(m && m[1] === tokenOf(pwd));
}

function json(res, obj, code) {
  const body = JSON.stringify(obj);
  res.writeHead(code || 200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 2 * 1024 * 1024) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      raw += c;
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve({ _raw: raw });
      }
    });
    req.on('error', reject);
  });
}

function hiddenConfig(buf) {
  let cut = -1;
  if (buf[0] === 0xff && buf[1] === 0xd8) {
    const i = buf.lastIndexOf(Buffer.from([0xff, 0xd9]));
    if (i >= 0) cut = i + 2;
  } else if (buf[0] === 0x89 && buf[1] === 0x50) {
    const i = buf.lastIndexOf(Buffer.from('IEND'));
    if (i >= 0) cut = i + 8;
  } else if (buf.slice(0, 3).toString('latin1') === 'GIF') {
    const i = buf.lastIndexOf(0x3b);
    if (i >= 0) cut = i + 1;
  }
  if (cut < 0 || buf.length - cut < 100) return null;

  const tail = buf.slice(cut).toString('utf8');
  for (let skip = 0; skip <= 20; skip++) {
    const b64 = tail.slice(skip).replace(/[^A-Za-z0-9+/=]/g, '');
    if (b64.length < 80) break;
    let dec;
    try {
      dec = Buffer.from(b64, 'base64').toString('utf8');
    } catch {
      continue;
    }
    if (/^\s*\{/.test(dec) && /"(sites|spider|lives|urls)"\s*:/.test(dec)) return dec;
  }
  return null;
}

async function probe(url) {
  const started = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: {
        'User-Agent': 'okhttp/3.12.13',
        Accept: '*/*'
      }
    });
    const buf = Buffer.from(await res.arrayBuffer());
    clearTimeout(timer);
    const latency = Date.now() - started;

    if (res.status < 200 || res.status >= 400) {
      return { alive: false, latency, status: res.status, note: 'HTTP ' + res.status };
    }
    if (buf.length < 30) {
      return { alive: false, latency, status: res.status, note: '内容过短' };
    }

    const b0 = buf[0];
    const b1 = buf[1];
    const head3 = buf.slice(0, 3).toString('latin1');
    const isImage = (b0 === 0xff && b1 === 0xd8) || (b0 === 0x89 && b1 === 0x50) || head3 === 'GIF';

    if (isImage) {
      const hid = hiddenConfig(buf);
      if (hid) {
        const n = (hid.match(/"key"\s*:/g) || []).length;
        return { alive: true, latency, status: res.status, note: '图片隐写配置' + (n ? '（' + n + ' 个站点）' : '') };
      }
      return { alive: false, latency, status: res.status, note: '返回的是图片，且未内嵌配置' };
    }

    const head = buf.slice(0, 800).toString('utf8').trim();
    const low = head.toLowerCase();
    if (low.startsWith('<!doctype') || low.startsWith('<html') || low.startsWith('<?xml') || /<html[\s>]|<body[\s>]|<head[\s>]/.test(low)) {
      return { alive: false, latency, status: res.status, note: '返回的是网页，不是订阅内容' };
    }

    return { alive: true, latency, status: res.status, note: '' };
  } catch (e) {
    clearTimeout(timer);
    return { alive: false, latency: null, status: 0, error: e.name === 'AbortError' ? '超时' : e.message };
  }
}

let checking = false;
async function checkAll() {
  if (checking) return { busy: true };
  checking = true;
  try {
    const list = db.subs.slice();
    const results = await Promise.all(
      list.map(async (s) => Object.assign({ id: s.id }, await probe(s.url)))
    );
    const now = Date.now();
    for (const r of results) {
      const s = db.subs.find((x) => x.id === r.id);
      if (!s) continue;
      s.alive = r.alive;
      s.latency = r.latency;
      s.status = r.status;
      s.note = r.note || r.error || '';
      s.checkedAt = now;
    }
    db.settings.lastCheck = now;
    save();
    return { results, at: now };
  } finally {
    checking = false;
  }
}

// 清单只看「是否启用」，不看瞬时检测结果：
// 否则一个源偶发 504 就会从电视上的清单里凭空消失，家人正在看就断了。
// 名字后面挂上延迟（626ms / 失效），这样在电视的多仓列表里一眼就能挑快的那个。
// 名字本身就是给人看的，不用怕长一点；但控制在 ~10 字以内免得被播放器截断。
function pingTag(s) {
  if (s.alive === true && s.latency != null) return s.latency + 'ms';
  if (s.alive === false) return '失效';
  return '';
}

function multiArr() {
  return db.subs.filter((s) => s.enabled).map((s) => ({ name: s.name, url: s.url }));
}

// 只给 /mdc.json 用：名字后面挂延迟，电视里挑源时一眼看得到。
// 别拿这个去做打包，不然「没并进去：示例源A（779ms）」这种话会混进提示里。
function multiArrTagged() {
  return db.subs.filter((s) => s.enabled).map((s) => {
    const tag = pingTag(s);
    return { name: tag ? s.name + ' (' + tag + ')' : s.name, url: s.url };
  });
}

function multiUrl() {
  return 'http://' + MY_IP + ':' + currentPort + '/mdc.json';
}

function looseParse(text) {
  const tries = [
    text,
    text.split('\n').map((l) => (l.trim().startsWith('//') ? '' : l)).join('\n')
  ];
  tries.push(tries[1].replace(/,\s*([}\]])/g, '$1'));
  for (const t of tries) {
    try {
      const o = JSON.parse(t);
      if (o && typeof o === 'object') return o;
    } catch {}
  }
  return null;
}

function decodeAny(buf) {
  const hid = hiddenConfig(buf);
  if (hid) {
    const p = looseParse(hid);
    if (p) return p;
  }
  const text = buf.toString('utf8').trim();
  const direct = looseParse(text);
  if (direct) return direct;

  const b64 = text.replace(/[^A-Za-z0-9+/=]/g, '');
  if (b64.length > 100) {
    try {
      const p = looseParse(Buffer.from(b64, 'base64').toString('utf8'));
      if (p) return p;
    } catch {}
  }
  if (text.length > 200 && /^[0-9a-fA-F\s]+$/.test(text.slice(0, 400))) {
    try {
      const p = looseParse(Buffer.from(text.replace(/\s/g, ''), 'hex').toString('utf8'));
      if (p) return p;
    } catch {}
  }
  return null;
}

async function fetchConfigEx(url, retry) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  let status = 0;
  let size = 0;
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: { 'User-Agent': 'okhttp/3.12.13', Accept: '*/*' }
    });
    status = res.status;
    const buf = Buffer.from(await res.arrayBuffer());
    clearTimeout(timer);
    size = buf.length;
    // 对方站点偶发 5xx，重试一次（很多面板一过性抽风）
    if (status >= 500 && retry !== false) {
      await new Promise((r) => setTimeout(r, 1200));
      return fetchConfigEx(url, false);
    }
    if (status >= 400) return { cfg: null, note: '对方返回 HTTP ' + status };
    const cfg = decodeAny(buf);
    if (cfg) return { cfg, note: '' };
    if (size > 200 && /^[0-9a-fA-F\s]{200,}$/.test(buf.toString('latin1', 0, 400))) {
      return { cfg: null, note: '加密配置，管家读不了' };
    }
    return { cfg: null, note: '内容不是标准配置' };
  } catch (e) {
    clearTimeout(timer);
    return { cfg: null, note: e.name === 'AbortError' ? '请求超时' : '连不上：' + e.message };
  }
}

async function fetchConfig(url) {
  const r = await fetchConfigEx(url);
  return r.cfg;
}

let mergedCache = { data: null, at: 0, building: null, error: '' };

function buildMerged(force) {
  const now = Date.now();
  if (!force && mergedCache.data && now - mergedCache.at < 10 * 60 * 1000) {
    return Promise.resolve(mergedCache.data);
  }
  if (mergedCache.building) return mergedCache.building;

  mergedCache.building = (async () => {
    const list = multiArr();
    console.log('[merged] 开始打包：' + list.map((x) => x.name).join(' / '));
    const out = { spider: '', wallpaper: '', sites: [], lives: [], parses: [], flags: [] };
    const usedKeys = new Set();
    const sigSeen = new Set();
    const okNames = [];
    const failed = [];
    const failNote = {};
    const detail = [];

    for (const s of list) {
      const got = await fetchConfigEx(s.url);
      const cfg = got.cfg;
      if (!cfg) {
        failed.push(s.name);
        failNote[s.name] = got.note || '取不到配置';
        detail.push({ name: s.name, sites: 0, jar: '', note: got.note || '取不到配置' });
        continue;
      }
      const jar = String(cfg.spider || '').trim();
      okNames.push(s.name);
      if (!out.spider && jar) out.spider = jar;
      if (!out.wallpaper && cfg.wallpaper) out.wallpaper = cfg.wallpaper;
      for (const f of cfg.flags || []) if (!out.flags.includes(f)) out.flags.push(f);

      let n = 0;
      for (const site of cfg.sites || []) {
        // 多个源可能是同一份配置的镜像（示例源A / A1 / A2 就是），
        // 同名同接口同 ext 的站点只留一份，否则电视上会出现三遍同名站点。
        const sig = [site.type, site.api, site.name, site.ext ? String(site.ext) : ''].join('|');
        if (sigSeen.has(sig)) continue;
        sigSeen.add(sig);
        let k = site.key || site.name || ('s' + out.sites.length);
        if (usedKeys.has(k)) k = k + '@' + s.name;
        usedKeys.add(k);
        const item = Object.assign({}, site, { key: k, group: site.group || s.name });
        // 站点级 jar：csp_ 开头的站点靠 Java 类，必须挂上它自己那个内核，
        // 否则多源合并后会去主内核里找类名，找不到就"数据源加载失败"。
        const api = String(item.api || '');
        if (api.startsWith('csp_') && jar && jar !== out.spider) item.jar = jar;
        else if (api.startsWith('csp_')) delete item.jar;
        out.sites.push(item);
        n++;
      }
      for (const l of cfg.lives || []) {
        out.lives.push(Object.assign({}, l, { group: l.group && l.group !== '默认' ? l.group : s.name }));
      }
      for (const p of cfg.parses || []) {
        if (!out.parses.some((x) => x.name === p.name && x.url === p.url)) out.parses.push(p);
      }
      detail.push({ name: s.name, sites: n, jar: jar ? jar.split('/').pop().slice(0, 40) : '', note: '' });
    }

    const data = {
      json: out,
      names: okNames,
      failed,
      failNote,
      detail,
      sites: out.sites.length,
      lives: out.lives.length,
      builtAt: Date.now()
    };
    mergedCache.data = data;
    mergedCache.at = Date.now();
    mergedCache.building = null;
    mergedCache.error = '';
    console.log(
      '[merged] 打包完成：' + okNames.length + ' 个源，' + out.sites.length + ' 个站点' +
        (failed.length ? '，跳过 ' + failed.join('/') : '')
    );
    return data;
  })().catch((e) => {
    mergedCache.building = null;
    mergedCache.error = e.message;
    throw e;
  });

  return mergedCache.building;
}

let devCache = { list: [], at: 0, scanning: false };
// 认出来的「它是哪一种 TVBox 换皮版」，按 ip:port 缓存，10 分钟内不重复问
const clanCache = {};

function scanRange() {
  const p = MY_IP.split('.').map(Number);
  const base = Math.floor(p[2] / 8) * 8;
  const ips = [];
  for (let t = base; t < base + 8; t++) {
    for (let h = 1; h < 255; h++) ips.push(p[0] + '.' + p[1] + '.' + t + '.' + h);
  }
  return ips;
}

// 播放器的 Web 服务端口不是固定的，会自己往后找空闲口。范围不是猜的，是翻源码翻出来的：
//
//   FongMi 新版（FongMi/TV master，server/Server.java）
//     for (int i = 9978; i < 9999; i++) if (start(i)) return true;
//   FongMi 旧版（do-while 那一代，server/Server.java）
//     this.port = 9978; ... do { ... ++port; } while (port < 9999);
//   TVBox OSC 俊版 / takagen99（server/RemoteServer.java）
//     public static int serverPort = 9978;   ← 写死，但隔壁还有一层转发壳会占住别的口
//
// 两代 FongMi 的上限一致：i < 9999 / port < 9999 → 真正能取到的是 9978 ~ 9998。
// 实测这台投影就漂过：起先在 9980，后来挪到 9978，而 9981 也一直开着（9979/9980/9982
// 回 502，只剩一层转发壳）。所以整段都得试，不能只试 9978。
//
// 另外 TVBox 俊版（gt50/Box，base/App.java）里还有一个 AndServer 跑在 12345：
//     server = AndServer.webServer(instance).port(12345)...build();
// 那个不注册任何控制器，实测 /action 直接 404（Server: AndServer/2.1.12），纯粹是个空壳，
// 推送用不上，所以不放进默认扫描；真要试就自己写 PROBE_PORTS=12345。
//
// 同一台机器上每个端口都要试一遍，不能命中一个就停 —— 一台电视可能同时开着两个播放器。
const PORT_FIRST = 9978;
const PORT_LAST = 9998; // 源码里 9999 是开区间上界，取不到
const DEFAULT_PORTS = [];
for (let p = PORT_FIRST; p <= PORT_LAST; p++) DEFAULT_PORTS.push(p);

// 支持 "9978-9985"、"9978,9980,9981" 两种写法
function parsePorts(str) {
  const out = [];
  String(str || '')
    .split(/[,，\s]+/)
    .forEach((piece) => {
      const t = piece.trim();
      if (!t) return;
      const mm = t.match(/^(\d+)\s*-\s*(\d+)$/);
      if (mm) {
        const a = parseInt(mm[1], 10);
        const b = parseInt(mm[2], 10);
        if (a > 0 && b >= a && b < 65536) {
          // 别让一个手滑的 "1-65535" 把扫描拖死
          for (let p = a; p <= Math.min(b, a + 32); p++) out.push(p);
        }
        return;
      }
      const p = parseInt(t, 10);
      if (p > 0 && p < 65536) out.push(p);
    });
  return out;
}

function candidatePorts() {
  const set = new Set();
  const custom = parseInt(db.settings.devicePort, 10);
  if (custom > 0 && custom < 65536) set.add(custom);
  for (const p of parsePorts(process.env.PROBE_PORTS)) set.add(p);
  for (const p of DEFAULT_PORTS) set.add(p);
  return [...set].sort((a, b) => a - b);
}

// 先用 TCP 判断端口是否开放：不存在的 IP 直接超时返回，开销比发 HTTP 小得多，
// 也避免「端口根本没开」和「HTTP 慢」混在一起判断。
//
// 端口从 8 个涨到 21 个之后，如果还是「一台机器上串行试完 21 个口」，
// 整段 /21 网段（2032 台）要扫二十多秒。所以改成一台机器上 21 个口并发试，
// 再用一个信号量把「同时飞着的 socket」压在 512 个以内 ——
// 否则 300 个 worker × 21 个口 = 6300 个并发连接，直接 EMFILE 把进程搞死。
const MAX_SOCKS = 512;
let socksBusy = 0;
const socksWait = [];

function sockAcquire() {
  if (socksBusy < MAX_SOCKS) {
    socksBusy++;
    return Promise.resolve();
  }
  return new Promise((r) => socksWait.push(r));
}

function sockRelease() {
  const next = socksWait.shift();
  if (next) next();
  else socksBusy--;
}

async function tcpOpen(host, port, ms) {
  await sockAcquire();
  try {
    return await new Promise((resolve) => {
      const sock = new net.Socket();
      let done = false;
      const fin = (v) => {
        if (done) return;
        done = true;
        sock.destroy();
        resolve(v);
      };
      sock.setTimeout(ms, () => fin(false));
      sock.once('connect', () => fin(true));
      sock.once('error', () => fin(false));
      sock.connect(port, host);
    });
  } finally {
    sockRelease();
  }
}

// 一台机器上可能同时装着两个播放器（这台投影就是 9978 的 FongMi + 9981 的另一个），
// 所以不能「命中一个就停」，几个候选端口都得试一遍。
// 并发试口，但只对真正连上的口发 HTTP —— 没开的口一个字节都不发。
async function probeHost(ip, ports) {
  const rs = await Promise.all(
    ports.map(async (port) => {
      if (!(await tcpOpen(ip, port, 150))) return null;
      return probeDevice(ip, port);
    })
  );
  return rs.filter(Boolean);
}

function httpGet(url, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  return fetch(url, { signal: ctrl.signal, redirect: 'follow' })
    .then(async (res) => {
      const buf = Buffer.from(await res.arrayBuffer());
      clearTimeout(timer);
      return { status: res.status, buf };
    })
    .catch(() => {
      clearTimeout(timer);
      return null;
    });
}

// 从页面引用的资源反推它属于哪一套 Web UI 底座。
// 换皮版本最爱改的就是 <title>（改成"小李影视"之类），但底下那套样式和脚本结构
// 不会跟着变，所以拿资源结构判底座比看标题可靠，可以用来交叉验证「它到底是哪一家」。
//   9978 FongMi 5.9.3：css/ui.css + js/i18n.js + js/remote.js + js/device.js + js/ocr.js，拆成十几个模块
//   9979 TVBox / 9980 NewBox：style.css + ui.css + jquery.js + script.js 四件套，实测 style.css/ui.css/jquery.js
//   三者的字节完全相同，只有 script.js 不同 —— 同一套底座的两个换皮版
function familyOf(html) {
  const has = (s) => html.indexOf(s) >= 0;
  if (has('js/remote.js') || has('js/device.js') || has('js/i18n.js')) {
    return { kind: 'fongmi', family: 'FongMi' };
  }
  if (has('style.css') && has('ui.css') && has('script.js')) {
    return { kind: 'tvbox', family: 'TVBox' };
  }
  return { kind: 'unknown', family: '' };
}

// 取标题顺带判底座。标题为空或认不出来时，用底座名称兜底，
// 至少不会只显示一个端口号。
async function pageInfo(base) {
  const r = await httpGet(base + '/', 1200);
  if (!r || r.status !== 200) return null;
  const html = r.buf.toString('utf8');
  const m = html.match(/<title[^>]*>([^<]{1,40})<\/title>/i);
  const title = m ? m[1].trim() : '';
  const f = familyOf(html);
  if (!title && !f.family) return null;
  // 标题乱七八糟（空、只有一个点、纯符号）时，宁可显示底座的名字
  const usable = title && /[A-Za-z\u4e00-\u9fa5]{2,}/.test(title);
  return { title: usable ? title : f.family, family: f.family, k: f.kind };
}

function mkDev(ip, port, kind, app, version, device, android, clan, family) {
  return {
    ip,
    port,
    kind,
    app,
    version: version || '',
    device: device || '',
    android: android || '',
    clan: clan || '',
    family: family || '',
    label: app + (version ? ' ' + version : '')
  };
}

// 认一台播放器。两种播放器的特征完全不同，只能分开认：
//   FongMi —— /log/info 直接回 JSON，版本、机型、安卓版本都有，最省事；
//   TVBox OSC（俊版等）—— 所有路径都回同一份单页，/log/info 拿不到东西，
//     网页里也没有任何版本元素，只能从 <title> 认到「TVBox」这一层。
//
// 只读这两个固定的 GET，不碰它自己的文件管理接口：
// TVBox 有个 /file/ 能列出整块存储的文件名，虽然是自己家的电视，
// 但这种接口没必要用 —— 局域网地址 clan://ip:port 本身就是这台机器的
// IP 加端口，自己拼得出来，犯不上为了一个字符串去看人家的文件列表。
async function probeDevice(ip, port) {
  const base = 'http://' + ip + ':' + port;

  const a = await httpGet(base + '/log/info', 1500);
  if (a && a.status === 200) {
    let j = null;
    try {
      j = JSON.parse(a.buf.toString('utf8'));
    } catch (e) {}
    if (j && typeof j === 'object' && (j.version || j.variant || j.device)) {
      let app = 'FongMi';
      if (j.variant === 'leanback') app = 'FongMi 电视版';
      else if (j.variant && j.variant !== 'mobile') app = 'FongMi ' + j.variant;
      return mkDev(ip, port, 'fongmi', app, j.version, j.device, j.android, '', 'FongMi');
    }
  }

  const info = await pageInfo(base);
  if (!info) return null;
  // 这两个端口上万一开着别的什么网页，别把它当成播放器
  if (info.k === 'unknown' && !/tvbox|fongmi|影视|box/i.test(info.title)) return null;
  // 底座判定优先于标题：换皮版会改标题，改不了底座
  const kind = info.k === 'unknown' ? (/fongmi/i.test(info.title) ? 'fongmi' : 'tvbox') : info.k;
  return mkDev(
    ip, port, kind, info.title, '', '', '',
    kind === 'tvbox' ? 'clan://' + ip + ':' + port : '',
    info.family
  );
}

function devKey(ip, port) {
  return ip + ':' + port;
}

// 把认出来的结果并进库：用户自己写的备注要留住，别被扫描覆盖。
function remember(r) {
  const k = devKey(r.ip, r.port);
  const old = db.devices[k] || {};
  const next = {
    ip: r.ip,
    port: r.port,
    kind: r.kind,
    app: r.app,
    version: r.version,
    device: r.device,
    android: r.android,
    clan: r.clan,
    family: r.family || old.family || '',
    note: old.note || '',
    firstSeen: old.firstSeen || Date.now(),
    lastSeen: Date.now()
  };
  const changed =
    !old.firstSeen ||
    ['kind', 'app', 'version', 'device', 'android', 'clan', 'family'].some((f) => old[f] !== next[f]);
  db.devices[k] = next;
  if (changed) save();
  return Object.assign({}, next, { label: r.label });
}

async function discover(force) {
  if (!force && Date.now() - devCache.at < 120000) return devCache.list;
  if (devCache.scanning) {
    while (devCache.scanning) await new Promise((r) => setTimeout(r, 200));
    return devCache.list;
  }
  devCache.scanning = true;
  const found = [];
  const hit = new Set();
  const ports = candidatePorts();
  try {
    // 先探记过的那几台：一次 HTTP 就回来，用户打开面板立刻能看到名字，
    // 不用干等整个网段扫完。
    for (const d of Object.values(db.devices)) {
      if (!(await tcpOpen(d.ip, d.port, 150))) continue;
      const r = await probeDevice(d.ip, d.port);
      if (r) {
        found.push(remember(r));
        hit.add(devKey(r.ip, r.port));
      }
    }

    const ips = scanRange();
    let idx = 0;
    const CONC = 300;
    const workers = [];
    for (let w = 0; w < CONC; w++) {
      workers.push(
        (async () => {
          while (idx < ips.length) {
            const ip = ips[idx++];
            const todo = ports.filter((p) => !hit.has(devKey(ip, p)));
            if (!todo.length) continue;
            const r = await probeHost(ip, todo);
            if (r && r.length) for (const one of r) found.push(remember(one));
          }
        })()
      );
    }
    await Promise.all(workers);
  } finally {
    devCache.scanning = false;
  }
  found.sort((a, b) => (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : a.port - b.port));
  devCache = { list: found, at: Date.now(), scanning: false, ports };
  return found;
}

// 远程推送。动手前先看对方网页是怎么发的（这是唯一的准绳，别靠猜）：
//   FongMi    —— doAction('push', { url })
//   NewBox/TVBox —— 网页「配置订阅」是 doAction('sub_add', { url, type, name })，
//                   而 doAction('push', { url }) 是另一个功能（详情页把片子推给别的设备）。
// 2026-12-09 在投影（NewBox 2.1.9 / com.newbox.tv）上实测：
//   do=push&url=<多仓地址>  → 回纯文本 "ok"，订阅列表和当前配置「一个字节都没变」；
//   do=sub_add&url=&type=0 → 回 {"ok":false,"msg":"订阅失败：无法连接本地服务…"} 或 502；
//   把 App 杀掉重开，9980 只剩一层转发壳（upstream connect failed），服务没起来。
// 所以：clan 系只认 sub_add，而且只能给它「单仓」地址 —— 多仓地址它当单仓解析，
// 会生成一条以 IP 命名的空订阅，点进去就是「嗅探错误」（这就是所谓「乱套」）。
// 对方的 ok 一律不能当成功用，必须解析回复内容。

async function postAction(target, kv, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms || 12000);
  try {
    const res = await fetch('http://' + target + '/action', {
      method: 'POST',
      signal: ctrl.signal,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(kv).toString()
    });
    const txt = (await res.text()).trim();
    clearTimeout(timer);
    return { status: res.status, text: txt };
  } catch (e) {
    clearTimeout(timer);
    return {
      status: 0,
      text: '',
      err: e.name === 'AbortError' ? '设备没响应（电视上的播放器开着吗？）' : e.message
    };
  }
}

// 把对方的回话翻成「到底成没成」。ok 这个词不算数 —— 实测 NewBox 对空转也回 ok。
function verdict(r) {
  if (r.err) return { ok: false, msg: r.err };
  const t = r.text || '';
  if (r.status >= 500) {
    return { ok: false, msg: '设备端回 ' + r.status + '：' + (t.slice(0, 90) || '服务没起来') };
  }
  try {
    const j = JSON.parse(t);
    if (j && j.ok === false) return { ok: false, msg: j.msg || '设备端拒绝了这次推送' };
    if (j && j.ok === true) return { ok: true, msg: j.msg || '' };
  } catch {
    /* 老接口回纯文本 */
  }
  if (/^(推送失败|error:|upstream connect failed)/i.test(t)) {
    return { ok: false, msg: t.slice(0, 110) };
  }
  if (/^ok$/i.test(t)) return { ok: true, msg: '' };
  return { ok: r.status === 200, msg: t.slice(0, 110) };
}

// 「TVBox 系」是一顶大帽子，底下各个换皮版认的动作名完全不一样，推错了就是空转
// —— 而且对方照样回 "ok"，最容易让人以为成了。所以靠它自己网页的 script.js 认亲，
// 比看标题、看包名都可靠（标题会被改，包名会被伪装成 com.huawei.himovceie）：
//   NewBox 2.x —— sub_add / sub_delete / sub_select / sub_rename
//   影视仓 6.x —— pushStore / livePush / pushAliToken，dex 里根本没有 sub_add
async function clanKind(target) {
  const key = 'k:' + target;
  const c = clanCache[key];
  if (c && Date.now() - c.at < 600000) return c.kind;
  let kind = 'newbox'; // 拿不到 script.js 就按老行为走，别把原来能用的弄坏
  const r = await httpGet('http://' + target + '/script.js', 2500);
  if (r && r.status === 200) {
    const js = r.buf.toString('utf8');
    if (js.indexOf('sub_add') >= 0) kind = 'newbox';
    else if (/pushStore|livePush|pushAliToken/.test(js)) kind = 'ysc';
  }
  clanCache[key] = { kind, at: Date.now() };
  return kind;
}

// family 走 mkDev/remember 里的底座名：'FongMi' 或 'TVBox'。
async function pushTo(target, url, name, family) {
  const clan = /tvbox|clan|newbox/i.test(family || '');
  let steps;
  let variant = '';
  if (clan) {
    const kind = await clanKind(target);
    if (kind === 'ysc') {
      // 影视仓系：把 6.2.10 的 /action 分发器从 dex 里反出来核对过，它只认六个 do ——
      //   push        → 推「播放地址」，配置地址会被当成影片丢进详情页去播
      //   api         → 空壳，回 ok 但不落地（两个 case 之间连一次方法调用都没有）
      //   pushStore   → 回 ok，但「线路」列表不增不减，重启后配置也没变
      //   livePush / pushAliToken / search / castYSC → 跟推配置无关
      // 2026-12-09 在当贝 X3 + 6.2.10 上三路实测（同址复推、换全新地址推、强制重启复核）全是空转，
      // 所以这里不再假装成功，直接把地址给出去，让人在电视上点「配置」填一次。
      return {
        ok: false,
        manual: true,
        target,
        name,
        text: url,
        variant: '影视仓系（只能手工配置）',
        error: '影视仓这版没法远程下发，它的远程接口只认「推播放地址」。请在电视上点「配置」，把 ' + url + ' 填进去点确定，就会弹「选择线路」',
        steps: []
      };
    }
    steps = [{ do: 'sub_add', url, type: '0', name: name || '' }];
    variant = 'NewBox 系（sub_add 加订阅）';
  } else {
    steps = [{ do: 'push', url }];
    variant = 'FongMi（push）';
  }
  const tried = [];
  let last = { ok: false, msg: '' };
  for (const kv of steps) {
    const r = await postAction(target, kv);
    last = verdict(r);
    tried.push({ do: kv.do, status: r.status, reply: (r.text || '').slice(0, 200), ok: last.ok, msg: last.msg });
    if (last.ok) break;
  }
  const out = { ok: last.ok, msg: last.msg, target, name, text: url, variant, steps: tried };
  if (!last.ok) {
    out.error = last.msg;
    // 给用户一条能走通的路，别只丢一坨错误码
    if (clan && /无法连接|upstream|服务/i.test(last.msg || '')) {
      out.error += '｜电视上的 NewBox 远程服务没起来，先在电视里「订阅 → 新增订阅」用遥控器手动存一次，或重启 App 再试';
    }
  }
  return out;
}


function guessName(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return String(url).slice(0, 30);
  }
}

function parseImport(text) {
  const out = [];
  const raw = String(text || '').trim();
  if (!raw) return out;
  try {
    const j = JSON.parse(raw);
    let arr = [];
    if (Array.isArray(j)) arr = j;
    else if (Array.isArray(j.urls)) arr = j.urls;
    else if (Array.isArray(j.subs)) arr = j.subs;
    for (const it of arr) {
      const url = it.url || it.api || it.Url || it.address;
      if (!url) continue;
      out.push({ name: String(it.name || it.title || guessName(url)).slice(0, 40), url: String(url).trim() });
    }
    if (out.length) return out;
  } catch {}
  for (const line of raw.split(/\r?\n/)) {
    const l = line.trim();
    if (/^https?:\/\//i.test(l)) out.push({ name: guessName(l), url: l });
  }
  return out;
}

function newId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

function state() {
  const m = mergedCache.data;
  return {
    settings: {
      deviceIp: db.settings.deviceIp,
      devicePort: db.settings.devicePort,
      autoCheckHours: db.settings.autoCheckHours,
      lastCheck: db.settings.lastCheck,
      hasPassword: !!db.settings.password
    },
    subs: db.subs,
    multiUrl: multiUrl(),
    mergedUrl: 'http://' + MY_IP + ':' + currentPort + '/m.json',
    multiCount: multiArr().length,
    merged: m
      ? {
          sites: m.sites,
          lives: m.lives,
          names: m.names,
          failed: m.failed,
          failNote: m.failNote || {},
          detail: m.detail || [],
          builtAt: m.builtAt
        }
      : null,
    checking,
    port: currentPort,
    serverIp: MY_IP,
    // 记下来的设备：播放器关着也要能显示上次认出的名字和版本
    devices: Object.values(db.devices || {}).sort((a, b) => (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : a.port - b.port)),
    probePorts: candidatePorts(),
    // 面板上展示用的「源码范围」，别拿 probePorts 的首尾去拼 ——
    // 用户自定义了 devicePort 之后，首尾会跨到 8899 之类的完全无关的数上去。
    probeSpan: [PORT_FIRST, PORT_LAST],
    version: APP_VERSION
  };
}

// ---- 上游版本检查 ----
// 只用一次只读 GET 去 GitHub 读仓库里 server.js 的版本号，不上传任何东西，
// 也不带 cookie、不带订阅清单。拿不到就当没查到，不影响其他功能。
// 不想让它联网就设 CHECK_UPDATE=0。
const UPDATE_SRC = 'https://raw.githubusercontent.com/mo13cn/mo13-boxsubhub/main/server.js';
const UPDATE_ON = process.env.CHECK_UPDATE !== '0';
const UPDATE_TTL = 6 * 60 * 60 * 1000;
const REPO_URL = 'https://github.com/mo13cn/mo13-boxsubhub';
let updateState = { at: 0, latest: '', err: '' };
let updateBusy = null;

function cmpVer(a, b) {
  const pa = String(a).split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}

function fetchUpstream() {
  if (updateBusy) return updateBusy;
  updateBusy = new Promise((resolve) => {
    let settled = false;
    const done = (latest, err) => {
      if (settled) return;
      settled = true;
      updateState = { at: Date.now(), latest: latest || '', err: err || '' };
      updateBusy = null;
      resolve(updateState);
    };
    const req = https.get(UPDATE_SRC, { timeout: 8000, headers: { 'User-Agent': 'mo13-boxsubhub' } }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        return done('', 'HTTP ' + res.statusCode);
      }
      let buf = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { if (buf.length < 300000) buf += d; });
      res.on('end', () => {
        // 两种写法都认：新的 APP_VERSION = 'x.y.z'，旧的 version: 'x.y.z'。
        // GitHub raw 有 5 分钟 CDN 缓存，刚推上去的那几分钟可能还发着旧格式，
        // 只认新格式会让「检查更新」在刚发版时误报读不到版本号。
        const mm = buf.match(/APP_VERSION\s*=\s*'(\d+\.\d+\.\d+)'/) ||
                   buf.match(/version:\s*'(\d+\.\d+\.\d+)'/);
        if (!mm) return done('', '上游文件里没读出版本号');
        done(mm[1]);
      });
    });
    req.on('timeout', () => { req.destroy(); done('', '连接超时'); });
    req.on('error', (e) => done('', e.code || e.message));
  });
  return updateBusy;
}

async function updateInfo(force) {
  const shape = () => ({
    enabled: UPDATE_ON,
    current: APP_VERSION,
    latest: updateState.latest,
    // 比当前版本新才算「有更新」，同级或更旧都不提示
    newer: updateState.latest ? cmpVer(updateState.latest, APP_VERSION) > 0 : false,
    url: REPO_URL,
    error: updateState.err,
    checkedAt: updateState.at
  });
  if (!UPDATE_ON) return shape();
  if (!force && updateState.at && Date.now() - updateState.at < UPDATE_TTL) return shape();
  await fetchUpstream();
  return shape();
}

async function handler(req, res) {
  const u = new URL(req.url, 'http://localhost');
  const p = u.pathname;
  const m = req.method;

  if (m === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
    return res.end();
  }

  // 多仓清单：mdc.json 是正式地址，multi.json 留作兼容别名（已经填进播放器的不用改）
  if (p === '/mdc.json' || p === '/multi.json') {
    const body = JSON.stringify({ urls: multiArrTagged() }, null, 2);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache'
    });
    return res.end(body);
  }

  if (p === '/m.json') {
    try {
      const d = await buildMerged(false);
      const body = JSON.stringify(d.json);
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache'
      });
      return res.end(body);
    } catch (e) {
      return json(res, { error: '打包失败：' + e.message }, 500);
    }
  }

  if (p === '/health') return json(res, { ok: true, port: currentPort });

  if (p === '/api/login' && m === 'POST') {
    const b = await readBody(req);
    if (!db.settings.password) return json(res, { ok: true });
    // 8899 一般是对外映射的，默认密码又是所有人都知道的那种。
    // 同一来源连续猜错 5 次就锁 30 秒，别让人挂着字典慢慢磨。
    const ip = req.socket.remoteAddress || '-';
    const f = loginFails.get(ip) || { n: 0, until: 0 };
    if (f.until > Date.now()) {
      return json(res, { ok: false, error: '错太多次了，' + Math.ceil((f.until - Date.now()) / 1000) + ' 秒后再试' }, 429);
    }
    if (String(b.password || '') !== db.settings.password) {
      f.n += 1;
      if (f.n >= 5) { f.n = 0; f.until = Date.now() + 30000; }
      loginFails.set(ip, f);
      return json(res, { ok: false, error: '密码不对' }, 401);
    }
    loginFails.delete(ip);
    res.setHeader('Set-Cookie', 'my_token=' + tokenOf(db.settings.password) + '; Path=/; Max-Age=2592000; SameSite=Lax');
    return json(res, { ok: true });
  }

  if (p.startsWith('/api/')) {
    if (!authed(req)) return json(res, { error: 'unauthorized' }, 401);

    if (p === '/api/state' && m === 'GET') return json(res, state());
    // 上游有没有新版本。默认走缓存（6 小时），?force=1 强制现查一次，
    // 给页脚那个「检查更新」用。
    if (p === '/api/update' && m === 'GET') return json(res, await updateInfo(u.searchParams.get('force') === '1'));

    if (p === '/api/subs' && m === 'POST') {
      const b = await readBody(req);
      const url = String(b.url || '').trim();
      if (!/^https?:\/\//i.test(url)) return json(res, { error: '地址必须以 http:// 或 https:// 开头' }, 400);
      if (db.subs.some((s) => s.url === url)) return json(res, { error: '这个地址已经在列表里了' }, 400);
      const item = {
        id: newId(),
        name: String(b.name || guessName(url)).slice(0, 40),
        url,
        enabled: b.enabled !== false,
        alive: null,
        latency: null,
        status: 0,
        checkedAt: null
      };
      db.subs.push(item);
      save();
      return json(res, { ok: true, item });
    }

    // 单个源重测：只测这一个，几秒就回来。看到「失效」点一下就知道是真死还是刚才抽风。
    const mc = p.match(/^\/api\/subs\/([\w]+)\/check$/);
    if (mc && (m === 'POST' || m === 'GET')) {
      const item = db.subs.find((s) => s.id === mc[1]);
      if (!item) return json(res, { error: '没找到这个源' }, 404);
      const r = await probe(item.url);
      item.alive = r.alive;
      item.latency = r.latency;
      item.status = r.status;
      item.note = r.note || r.error || '';
      item.checkedAt = Date.now();
      save();
      return json(res, { ok: true, item });
    }

    const mm = p.match(/^\/api\/subs\/([\w]+)$/);
    if (mm) {
      const item = db.subs.find((s) => s.id === mm[1]);
      if (!item) return json(res, { error: '没找到这个源' }, 404);
      if (m === 'PATCH' || m === 'PUT') {
        const b = await readBody(req);
        if (typeof b.name === 'string') item.name = b.name.trim().slice(0, 40) || item.name;
        if (typeof b.url === 'string') {
          const u = b.url.trim();
          if (!/^https?:\/\//i.test(u)) return json(res, { error: '地址要以 http:// 或 https:// 开头' }, 400);
          // 改地址时别撞上已有的源，不然两份一模一样的清单在电视里会打架
          const dup = db.subs.find((s) => s.id !== item.id && s.url === u);
          if (dup) return json(res, { error: '这个地址已经在「' + dup.name + '」里了' }, 400);
          if (u !== item.url) {
            item.url = u;
            item.alive = null;
            item.latency = null;
            item.status = 0;
            item.checkedAt = null;
          }
        }
        if (typeof b.enabled === 'boolean') item.enabled = b.enabled;
        save();
        return json(res, { ok: true, item });
      }
      if (m === 'DELETE') {
        db.subs = db.subs.filter((s) => s.id !== mm[1]);
        save();
        return json(res, { ok: true });
      }
    }

    if (p === '/api/check' && m === 'POST') {
      const r = await checkAll();
      if (r.busy) return json(res, { error: '正在检测中，稍等一下' }, 429);
      return json(res, Object.assign({ ok: true }, r, { state: state() }));
    }

    if (p === '/api/push' && m === 'POST') {
      const b = await readBody(req);
      let mode = b.mode || 'multi';
      const target =
        String(b.device || '').trim() ||
        (db.settings.deviceIp ? db.settings.deviceIp + ':' + db.settings.devicePort : '');
      if (!target) {
        return json(res, { error: '还没指定设备：请在列表里选一台，或到设置里填投影 IP' }, 400);
      }
      const dev = db.devices[target] || {};
      const clan = /tvbox|clan|newbox/i.test(dev.family || '');
      let switched = '';
      // clan 系里也要分两种：
      //   NewBox 只有「一条订阅 = 一个配置地址」这一种加法，给它多仓地址会当单仓解析，
      //           生成一条以 IP 命名的空订阅，点进去就是「嗅探错误」→ 只能推打包；
      //   影视仓的远程接口推不动配置（2026-12-09 实测，详见 pushTo 里的注释），
      //           推什么都得人去电视上填，所以也不该假装多仓推成功。
      // 变种靠 clanKind() 读它自己的 script.js 认，认不出来时按 NewBox 走（保守）。
      if (clan && mode === 'multi') {
        const kind = await clanKind(target);
        if (kind !== 'ysc') {
          mode = 'merged';
          switched = '这台是 NewBox 系，多仓地址它当单仓解析会变成空订阅，已自动改为推「打包」，站点一个不少';
        }
      }
      let text = '';
      let name = '';

      if (b.subId) {
        const s = db.subs.find((x) => x.id === b.subId);
        if (!s) return json(res, { error: '没找到这个源' }, 404);
        text = s.url;
        name = s.name;
      } else if (mode === 'merged') {
        const d = await buildMerged(false);
        if (!d.sites) return json(res, { error: '打包结果里没有站点' }, 500);
        text = 'http://' + MY_IP + ':' + currentPort + '/m.json';
        name = '打包全家桶';
      } else if (mode === 'multi') {
        text = 'http://' + MY_IP + ':' + currentPort + '/mdc.json';
        name = '多仓合集';
      } else {
        const s = db.subs.find((x) => x.enabled && x.alive !== false) || db.subs.find((x) => x.enabled);
        if (!s) return json(res, { error: '没有可推送的源' }, 400);
        text = s.url;
        name = s.name;
      }

      const r = await pushTo(target, text, name, dev.family || '');
      if (switched) r.switched = switched;
      return json(res, r);
    }

    // 设备的备注名：TVBox 那种读不到版本号的，用户自己写个「客厅 俊版」最省心。
    if (p === '/api/device' && m === 'POST') {
      const b = await readBody(req);
      const k = String(b.key || '').trim();
      if (!k || !db.devices[k]) return json(res, { error: '没这台设备，先扫一次' }, 404);
      if (b.forget) {
        delete db.devices[k];
        save();
        return json(res, { ok: true });
      }
      db.devices[k].note = String(b.note || '').trim().slice(0, 20);
      save();
      return json(res, { ok: true, device: db.devices[k] });
    }

    if (p === '/api/discover' && (m === 'GET' || m === 'POST')) {
      const force = u.searchParams.get('force') === '1';
      let list = [];
      let err = '';
      try {
        list = await discover(force);
      } catch (e) {
        err = e.message;
      }
      return json(res, {
        ok: !err,
        devices: list,
        error: err,
        ports: devCache.ports || candidatePorts(),
        scannedAt: devCache.at
      });
    }

    if (p === '/api/merged' && m === 'GET') {
      try {
        const d = await buildMerged(u.searchParams.get('force') === '1');
        return json(res, {
          ok: true,
          names: d.names,
          failed: d.failed,
          failNote: d.failNote || {},
          detail: d.detail || [],
          sites: d.sites,
          lives: d.lives,
          builtAt: d.builtAt
        });
      } catch (e) {
        return json(res, { ok: false, error: e.message }, 500);
      }
    }

    if (p === '/api/import' && m === 'POST') {
      const b = await readBody(req);
      const items = parseImport(b.text);
      if (!items.length) return json(res, { error: '没解析出任何地址' }, 400);
      let added = 0;
      for (const it of items) {
        if (db.subs.some((s) => s.url === it.url)) continue;
        db.subs.push({
          id: newId(),
          name: it.name,
          url: it.url,
          enabled: true,
          alive: null,
          latency: null,
          status: 0,
          checkedAt: null
        });
        added++;
      }
      save();
      return json(res, { ok: true, added, total: items.length, state: state() });
    }

    if (p === '/api/settings' && (m === 'POST' || m === 'PATCH')) {
      const b = await readBody(req);
      if (typeof b.deviceIp === 'string' && b.deviceIp.trim()) db.settings.deviceIp = b.deviceIp.trim();
      if (b.devicePort) db.settings.devicePort = parseInt(b.devicePort, 10) || 9978;
      if (b.autoCheckHours !== undefined) {
        const h = parseInt(b.autoCheckHours, 10);
        db.settings.autoCheckHours = h > 0 ? Math.min(h, 24) : 0;
        scheduleAuto();
      }
      if (typeof b.password === 'string') db.settings.password = b.password.trim();
      save();
      return json(res, { ok: true, state: state() });
    }

    if (p === '/api/export' && m === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="mo13-boxsubhub-backup.json"'
      });
      return res.end(JSON.stringify(db, null, 2));
    }

    return json(res, { error: '接口不存在' }, 404);
  }

  if (p === '/' || p === '/index.html') {
    try {
      const html = fs.readFileSync(path.join(PUB, 'index.html'));
      // 必须 no-store：改了前端还让浏览器吃旧缓存，用户会以为「点了没反应」。
      // （no-cache 只是「每次去问」，没有 ETag/Last-Modified 时照样可能直接复用。）
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
        Pragma: 'no-cache',
        Expires: '0'
      });
      return res.end(html);
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('缺少 public/index.html');
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('404');
}

let autoTimer = null;
function scheduleAuto() {
  if (autoTimer) clearInterval(autoTimer);
  autoTimer = null;
  const h = db.settings.autoCheckHours;
  if (!h || h <= 0) return;
  autoTimer = setInterval(() => {
    console.log('[auto] 开始定时巡检');
    checkAll()
      .then((r) => {
        if (r && r.results) {
          const bad = r.results.filter((x) => !x.alive).length;
          console.log('[auto] 巡检完成，失效 ' + bad + ' 个');
        }
      })
      .catch((e) => console.error('[auto] 失败', e.message));
  }, h * 3600 * 1000);
}

function banner() {
  console.log('');
  console.log('  TV 订阅清单管家  mo13-boxsubhub  已启动');
  console.log('  ------------------------------------');
  console.log('  实际端口 : ' + currentPort);
  console.log('  手机访问 : http://' + MY_IP + ':' + currentPort);
  console.log('  多仓地址 : http://' + MY_IP + ':' + currentPort + '/mdc.json');
  console.log('  数据目录 : ' + DATA_DIR);
  console.log('  ------------------------------------');
  console.log('');
}

function start(port, tries) {
  const server = http.createServer((req, res) => {
    handler(req, res).catch((e) => {
      console.error('[handler]', e);
      try {
        json(res, { error: e.message }, 500);
      } catch {}
    });
  });

  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') {
      if (STRICT_PORT) {
        console.error('');
        console.error('  启动失败：端口 ' + port + ' 被占用。');
        console.error('  当前是固定端口模式（STRICT_PORT=1），端口和 docker-compose 里的');
        console.error('  映射必须一致，所以不会自动换端口。请二选一：');
        console.error('    1) 把占用 ' + port + ' 的程序停掉');
        console.error('    2) 改 docker-compose.yml 里的 PORT，然后重新部署');
        console.error('');
        process.exit(1);
      }
      if (tries < MAX_TRIES) {
        console.log('端口 ' + port + ' 被占用，改用 ' + (port + 1));
        start(port + 1, tries + 1);
        return;
      }
    }
    console.error('启动失败:', e.message);
    process.exit(1);
  });

  server.listen(port, '0.0.0.0', () => {
    currentPort = server.address().port;
    try {
      fs.writeFileSync(PORT_FILE, String(currentPort));
    } catch {}
    banner();
    scheduleAuto();
    setTimeout(() => {
      if (db.subs.length) {
        console.log('[boot] 启动后先巡检一次');
        checkAll()
          .then(() => buildMerged(true).catch((e) => console.error('[merged] 预热失败', e.message)))
          .catch(() => {});
      }
    }, 8000);
  });
}

start(BASE_PORT, 0);
