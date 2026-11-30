'use strict';

const $ = (id) => document.getElementById(id);
const prefix = '/v1/algorithm/';
const cipherFields = ['key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash'];
const state = { busy: false, selectedFile: null, downloadUrl: '', logLines: [], caSnapshot: null, caEvents: [] };

function show(id, text, kind = 'muted') {
  const node = $(id);
  node.textContent = text;
  node.className = `result ${kind}`;
}

function log(text) {
  state.logLines.unshift(`[${new Date().toLocaleTimeString()}] ${text}`);
  state.logLines = state.logLines.slice(0, 100);
  $('log').textContent = state.logLines.join('\n');
}

function serviceUrl() {
  const url = new URL($('baseUrl').value.trim());
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error('请输入不含账号、查询参数或片段的 HTTP / HTTPS 服务地址。');
  }
  return url.href.replace(/\/+$/, '');
}

async function request(action, body, options = {}) {
  const start = performance.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 60000);
  const init = { method: options.method || 'POST', signal: controller.signal, cache: 'no-store' };
  if (options.raw !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = options.raw;
  } else if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(body);
  }
  try {
    const response = await fetch(serviceUrl() + prefix + action, init);
    const text = await response.text();
    let payload;
    try { payload = JSON.parse(text); } catch (_) { payload = null; }
    const message = (payload && payload.error && payload.error.message) ||
      (payload && typeof payload.detail === 'string' && payload.detail) ||
      (payload === null ? '服务返回非 JSON 响应，请检查代理和服务日志。' : '请求失败');
    if (!options.quiet) log(`${init.method} ${prefix}${action} → ${response.status} · ${Math.round(performance.now() - start)} ms${response.ok ? '' : ` · ${message}`}`);
    if (options.expected !== undefined && response.status !== options.expected) {
      throw new Error(`预期 HTTP ${options.expected}，实际 ${response.status}：${message}`);
    }
    if (!response.ok && options.expected === undefined) {
      const error = new Error(`HTTP ${response.status}：${message}`);
      error.status = response.status;
      throw error;
    }
    if (response.ok && payload === null) throw new Error(message);
    return payload;
  } catch (error) {
    if (error.name === 'AbortError') {
      log(`${action} → 请求超时`);
      throw new Error('请求超过 60 秒。请检查服务；加密请求可能已完成，重试可能产生新密文。');
    }
    if (error instanceof TypeError) {
      log(`${action} → 网络连接失败`);
      throw new Error('连接失败：检查服务地址、服务是否启动、HTTPS 混合内容及 DACF_CORS_ORIGINS 跨域配置。');
    }
    throw error;
  } finally { clearTimeout(timeout); }
}

async function run(resultId, progress, operation) {
  if (state.busy) return;
  state.busy = true;
  const buttons = Array.from(document.querySelectorAll('button'));
  buttons.forEach((button) => { button.disabled = true; });
  show(resultId, progress);
  try { await operation(); }
  catch (error) { show(resultId, error.message, 'error'); }
  finally {
    state.busy = false;
    buttons.forEach((button) => { button.disabled = false; });
    updateFlow();
  }
}

function objectFromEditor(id, wrapper) {
  if (!$(id).value.trim()) throw new Error(`请粘贴或导入完整 ${wrapper} 对象。`);
  let value;
  try { value = JSON.parse($(id).value); }
  catch (_) { throw new Error(`${wrapper} 不是有效的 JSON，请生成或导入完整对象。`); }
  if (value && typeof value === 'object' && value[wrapper]) value = value[wrapper];
  if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error(`${wrapper} 必须是 JSON 对象。`);
  return value;
}

function validateUserKey(value) {
  if (!['gid', 'attr_names', 'sks', 'access_pass'].every((field) => Object.prototype.hasOwnProperty.call(value, field))) {
    throw new Error('user_key 缺少 gid、attr_names、sks 或 access_pass。');
  }
  return value;
}

function projectCipher(value) {
  if (!value || !cipherFields.every((field) => Object.prototype.hasOwnProperty.call(value, field))) {
    throw new Error(`hybrid_ct 需包含 ${cipherFields.join('、')}。`);
  }
  const result = {};
  cipherFields.forEach((field) => { result[field] = value[field]; });
  return result;
}

function updateLabels() {
  try { $('decryptGid').textContent = objectFromEditor('userKeyJson', 'user_key').gid || '缺少 gid'; }
  catch (_) { $('decryptGid').textContent = '尚无有效密钥'; }
  try { $('dataAddress').textContent = objectFromEditor('hybridCtJson', 'hybrid_ct').data_ct_addr || '缺少地址'; }
  catch (_) { $('dataAddress').textContent = '尚无有效密文'; }
}

function clearDownload() {
  if (state.downloadUrl) URL.revokeObjectURL(state.downloadUrl);
  state.downloadUrl = '';
}

function invalidateDecryption() {
  clearDownload();
  show('decryptResult', '密钥、密文或服务地址已变更，请重新解密。');
  updateLabels();
}

function storeObject(id, value) {
  $(id).value = JSON.stringify(value, null, 2);
  invalidateDecryption();
}

async function connect() {
  $('serviceBadge').textContent = '正在连接';
  $('serviceBadge').classList.remove('ok');
  try {
    const instance = await request('instance');
    $('serviceBadge').textContent = `已连接 · ${instance.curve}`;
    $('serviceBadge').classList.add('ok');
    await refreshElection();
  } catch (error) {
    $('serviceBadge').textContent = '连接失败';
    throw error;
  }
}

function required(id, label) {
  const value = $(id).value.trim();
  if (!value) throw new Error(`请填写${label}。`);
  return value;
}

async function issueKey(action, label) {
  return run('keyResult', `${label}中…`, async () => {
    const attributes = $('attributes').value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!attributes.length) throw new Error('请填写至少一个完整属性，例如 ROLE:STUDENT@UT。');
    const rawTime = required('keyTime', '密钥时间戳');
    const time = /^-?\d+$/.test(rawTime) && Number.isSafeInteger(Number(rawTime)) ? Number(rawTime) : rawTime;
    const result = await request(action, { gid: required('gid', '用户 ID'), attributes, time });
    $('generatedKeyJson').value = JSON.stringify(result.user_key, null, 2);
    show('keyResult', `${label}成功\n用户：${result.user_key.gid}\n属性：${attributes.join('、')}\n请复制或导出本次密钥，再自行粘贴或导入混合解密区。`, 'success');
  });
}

function selectFile(file) {
  state.selectedFile = file || null;
  $('fileName').textContent = file ? `${file.name} · ${file.size.toLocaleString()} 字节` : '未选择文件';
  $('clearFileBtn').hidden = !file;
  $('dropZone').classList.toggle('has-file', Boolean(file));
}

function readFile(file, dataUrl = false) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error('文件读取失败。'));
    if (dataUrl) reader.readAsDataURL(file); else reader.readAsText(file, 'UTF-8');
  });
}

function base64Blob(data) {
  const bytes = atob(data);
  const result = new Uint8Array(bytes.length);
  for (let index = 0; index < bytes.length; index += 1) result[index] = bytes.charCodeAt(index);
  return new Blob([result], { type: 'application/octet-stream' });
}

function showDecrypted(result) {
  clearDownload();
  show('decryptResult', `解密成功 · ${result.type}`, 'success');
  const node = $('decryptResult');
  if (result.type === 'text') {
    const content = document.createElement('div');
    content.className = 'decrypted-text';
    content.textContent = result.plaintext;
    node.appendChild(content);
  } else if (result.type === 'file' || result.type === 'bytes') {
    state.downloadUrl = URL.createObjectURL(base64Blob(result.data_base64));
    const link = document.createElement('a');
    link.href = state.downloadUrl;
    link.download = result.filename || 'recovered.bin';
    link.textContent = `下载恢复文件：${link.download}`;
    link.className = 'download-link';
    node.appendChild(link);
  } else { throw new Error('服务返回未知的明文类型。'); }
}

function exportObject(editor, wrapper, filename) {
  try {
    if (!$(editor).value.trim()) throw new Error(wrapper === 'user_key' ? '请先签发、更新或重签发密钥。' : '请先执行混合加密。');
    let value = objectFromEditor(editor, wrapper);
    if (wrapper === 'hybrid_ct') value = projectCipher(value);
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { show(wrapper === 'user_key' ? 'keyResult' : 'encryptResult', error.message, 'error'); }
}

function wireImport(fileId, editor, wrapper, resultId) {
  $(fileId).addEventListener('change', () => {
    const file = $(fileId).files[0];
    if (!file) return;
    run(resultId, '正在导入 JSON…', async () => {
      if (file.size > 2 * 1024 * 1024) throw new Error('对象 JSON 文件不能超过 2 MiB。');
      let parsed;
      try { parsed = JSON.parse(await readFile(file)); }
      catch (_) { throw new Error('导入失败：文件不是有效 JSON。'); }
      let value = parsed && parsed[wrapper] ? parsed[wrapper] : parsed;
      if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error('文件内容必须为完整 JSON 对象。');
      if (wrapper === 'hybrid_ct') value = projectCipher(value);
      if (wrapper === 'user_key') validateUserKey(value);
      storeObject(editor, value);
      show(resultId, `${wrapper} 已导入，解密时将提交此对象。`, 'success');
    }).finally(() => { $(fileId).value = ''; });
  });
}

function assert(condition, message) { if (!condition) throw new Error(message); }

function updateFlow() {
  const election = state.caSnapshot;
  const ready = election && election.CA;
  const instantiated = election && election.instance_initialized;
  const gpReady = election && election.gp_initialized;
  const complete = gpReady && election.authorities.every((name) => election.initialized_authorities.includes(name));
  $('connectBtn').disabled = state.busy || !ready;
  $('globalSetupBtn').disabled = state.busy || !ready || !instantiated;
  $('setupBtn').disabled = state.busy || !gpReady || !(
    election.nodes[$('authority').value] && election.nodes[$('authority').value].online);
  $('setupAllBtn').disabled = state.busy || !gpReady || !election.authorities.some(
    (name) => !election.initialized_authorities.includes(name) && election.nodes[name].online);
  ['keygenBtn', 'keyUpdateBtn', 'keyRevokeBtn', 'encryptBtn', 'decryptBtn', 'verifyBtn', 'caVerifyBtn'].forEach((id) => {
    $(id).disabled = state.busy || !complete;
  });
  $('aaSetupProgress').textContent = election ? `${election.initialized_authorities.length} / ${election.authorities.length}` : '0 / 0';
}

function updateAuthorityOptions(snapshot) {
  const selected = $('authority').value;
  const options = $('authority');
  options.replaceChildren();
  snapshot.authorities.forEach((name) => {
    const option = document.createElement('option');
    option.value = name;
    option.textContent = `${name}${snapshot.initialized_authorities.includes(name) ? ' · 已初始化' : ''}`;
    options.appendChild(option);
  });
  options.value = snapshot.authorities.includes(selected) ? selected :
    (snapshot.authorities.find((name) => !snapshot.initialized_authorities.includes(name)) || snapshot.authorities[0]);
  updateFlow();
}

function caNumber(id, label) {
  const value = Number($(id).value);
  if (!$(id).value.trim() || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label}必须是非负整数。`);
  }
  return value;
}

function caInitBody() {
  const authorities = $('caAuthorities').value.split(/[,，\r\n]+/).map((item) => item.trim()).filter(Boolean);
  if (authorities.length < 2 || authorities.length > 64 || new Set(authorities).size !== authorities.length ||
      authorities.some((name) => !/^[A-Za-z0-9_.-]{1,128}$/.test(name))) {
    throw new Error('请填写 2–64 个不重复的 AA 名称，仅使用字母、数字、下划线、连字符或点号。');
  }
  const election_timeout_min_ms = caNumber('caMinTimeout', '最短选举超时');
  const election_timeout_max_ms = caNumber('caMaxTimeout', '最长选举超时');
  const heartbeat_interval_ms = caNumber('caHeartbeat', '心跳间隔');
  if (!(heartbeat_interval_ms >= 1 && heartbeat_interval_ms < election_timeout_min_ms &&
      election_timeout_min_ms < election_timeout_max_ms && election_timeout_min_ms >= 100 &&
      election_timeout_max_ms <= 500)) {
    throw new Error('参数须满足 1 ≤ 心跳间隔 < 最短超时 < 最长超时 ≤ 500，最短超时至少 100ms。');
  }
  return { action: 'init', authorities,
    election_timeout_min_ms, election_timeout_max_ms, heartbeat_interval_ms };
}

function caEventText(event) {
  switch (event.type) {
    case 'candidate': return `${event.authority} 发起 Term ${event.term} 选举`;
    case 'vote': return `${event.voter} 投票给 ${event.candidate} · Term ${event.term}`;
    case 'elected': return `${event.authority} 当选 CA · Term ${event.term} · ${event.votes.join('、')}`;
    case 'heartbeat': return `${event.authority} 发送心跳 · Term ${event.term}`;
    case 'step_down': return `${event.authority} 退回 AA · Term ${event.term}`;
    case 'offline': return `${event.authority} 故障`;
    case 'online': return `${event.authority} 恢复`;
    default: return event.type;
  }
}

function renderElection(snapshot, action = 'status') {
  state.caSnapshot = snapshot;
  updateAuthorityOptions(snapshot);
  $('caLeader').textContent = snapshot.CA || '待选举';
  $('caTerm').textContent = String(snapshot.term);
  $('caTime').textContent = `${snapshot.time} ms`;
  $('caQuorum').textContent = `${snapshot.quorum} / ${snapshot.authorities.length}`;
  $('caAvailability').textContent = snapshot.quorum_available ? '多数节点在线' : '多数节点不可用';
  $('caAvailability').className = snapshot.quorum_available ? 'available' : 'unavailable';
  const nodes = $('caNodes');
  nodes.replaceChildren();
  snapshot.authorities.forEach((name) => {
    const node = snapshot.nodes[name];
    const row = document.createElement('div');
    row.className = `ca-node ${node.role === 'CA' && node.online ? 'leader' : ''} ${node.online ? '' : 'offline'}`;
    const identity = document.createElement('div');
    identity.className = 'ca-node-identity';
    const dot = document.createElement('span');
    dot.className = `ca-node-dot ${node.online ? node.role.toLowerCase() : 'offline'}`;
    dot.setAttribute('aria-hidden', 'true');
    const nameNode = document.createElement('strong');
    nameNode.textContent = name;
    const role = document.createElement('span');
    role.className = 'ca-role';
    role.textContent = node.online ? node.role : '离线';
    identity.append(dot, nameNode, role);
    const detail = document.createElement('span');
    detail.className = 'ca-node-detail';
    detail.textContent = `Term ${node.term} · 投票 ${node.voted_for || '—'} · ${node.role === 'CA' ? '下次心跳' : '选举截止'} ${node.role === 'CA' ? node.heartbeat_due : node.election_deadline} ms`;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = node.online ? 'danger' : 'secondary';
    button.textContent = node.online ? '模拟故障' : '恢复';
    button.setAttribute('aria-label', `${node.online ? '模拟故障' : '恢复'} ${name}`);
    button.addEventListener('click', () => run('caResult', `正在更新 ${name}…`, async () => {
      const result = await request('genca', { action: 'set-online', authority: name, online: !node.online });
      renderElection(result, 'set-online');
      show('caResult', `${name} 已${node.online ? '设为故障' : '恢复'}。${result.CA ? `当前 CA：${result.CA}` : '当前无可用 CA。'}`, 'success');
    }));
    row.append(identity, detail, button);
    nodes.appendChild(row);
  });
  state.caEvents = (snapshot.recent_events || snapshot.events || []).slice().reverse();
  const eventList = $('caEvents');
  eventList.replaceChildren();
  if (!state.caEvents.length) {
    const empty = document.createElement('li'); empty.className = 'muted'; empty.textContent = '尚无事件'; eventList.appendChild(empty);
  }
  state.caEvents.forEach((event) => {
    const item = document.createElement('li');
    const time = document.createElement('time');
    time.textContent = `${event.time} ms`;
    const description = document.createElement('span');
    description.textContent = event.type === 'truncated' ? '本次事件超过显示上限' : caEventText(event);
    item.append(time, description);
    eventList.appendChild(item);
  });
}

function clearElectionView() {
  state.caSnapshot = null;
  state.caEvents = [];
  $('caLeader').textContent = '—';
  $('caTerm').textContent = '—';
  $('caTime').textContent = '—';
  $('caQuorum').textContent = '—';
  $('caAvailability').textContent = '尚未初始化';
  $('caAvailability').className = '';
  $('caNodes').textContent = '初始化后显示节点状态。';
  $('caEvents').textContent = '尚无事件';
  $('authority').replaceChildren(new Option('先完成选举', ''));
  updateFlow();
}

async function refreshElection(silent = false) {
  try {
    const result = await request('genca', { action: 'status' }, { quiet: silent });
    renderElection(result);
    if (!silent) show('caResult', `状态已读取。${result.CA ? `当前 CA：${result.CA}` : '当前无可用 CA。'}`, 'success');
    return result;
  } catch (error) {
    if (error.status !== 409) throw error;
    clearElectionView();
    if (!silent) show('caResult', '选举尚未初始化。填写 AA 名单后点击“初始化选举”。');
    return null;
  }
}

setInterval(() => {
  if (state.caSnapshot && !state.busy && document.visibilityState === 'visible') {
    refreshElection(true).catch((error) => show('caResult', error.message, 'error'));
  }
}, 500);

async function verifyElection() {
  const rows = $('caVerifyRows');
  rows.replaceChildren();
  $('caVerifyTable').hidden = false;
  $('caVerifySummary').hidden = false;
  let passed = 0;
  async function check(label, operation) {
    const row = document.createElement('tr');
    const name = document.createElement('td'); name.textContent = label;
    const outcome = document.createElement('td'); outcome.textContent = '运行中…';
    row.append(name, outcome); rows.appendChild(row);
    try {
      const value = await operation();
      outcome.textContent = '通过'; outcome.className = 'pass'; passed += 1;
      show('caVerifySummary', `${passed} 项通过，继续验证…`);
      return value;
    } catch (error) {
      outcome.textContent = `失败：${error.message}`; outcome.className = 'fail';
      show('caVerifySummary', `${passed} 项通过；${label}失败：${error.message}`, 'error');
      throw error;
    }
  }
  let snapshot = await refreshElection();
  await check('CA 已由多数 AA 选出', async () => {
    assert(snapshot && snapshot.CA && snapshot.authorities.length >= 3 &&
      Object.values(snapshot.nodes).filter((node) => node.online).length > snapshot.quorum,
      '需要已选出的 CA；现任 CA 故障后，剩余在线 AA 仍须达到多数。');
  });
  await check('CA 已实例化系统', async () => assert(snapshot.instance_initialized, '请先执行实例化 · 02'));
  const gp = await check('CA 已执行全局初始化', async () => {
    assert(snapshot.gp_initialized, '请先执行全局初始化 · 03');
    return (await request('global-setup')).gp;
  });
  await check('各 AA 已分别初始化机构密钥', async () => {
    assert(snapshot.authorities.every((name) => snapshot.initialized_authorities.includes(name)),
      '请先依次初始化全部 AA');
  });
  const authority = snapshot.authorities[0];
  const attribute = `ROLE:READER@${authority}`;
  const plaintext = `Genca 换届验证 ${Date.now()}`;
  const crypto = await check('密钥生成、加密和解密', async () => {
    const key = (await request('keygen', { gid: 'GENCA_READER', attributes: [attribute], time: Math.floor(Date.now() / 1000) })).user_key;
    const ct = projectCipher((await request('hybrid-encrypt', { DO_id: 'GENCA_OWNER', policy_str: attribute, plaintext })).hybrid_ct);
    assert((await request('hybrid-decrypt', { user_key: key, hybrid_ct: ct })).plaintext === plaintext, '换届前解密不一致');
    return { key, ct };
  });
  const oldLeader = snapshot.CA;
  const oldTerm = snapshot.term;
  let failedOver = false;
  try {
    await check('模拟现任 CA 故障', async () => {
      snapshot = await request('genca', { action: 'set-online', authority: oldLeader, online: false });
      renderElection(snapshot, 'set-online');
      failedOver = true;
      assert(snapshot.CA === null, '故障后仍返回旧 CA');
    });
    await check('剩余 AA 在更高任期重选', async () => {
      const deadline = performance.now() + 3000;
      while (performance.now() < deadline && !snapshot.CA) {
        await new Promise((resolve) => setTimeout(resolve, 25));
        snapshot = await request('genca', { action: 'status' }, { quiet: true });
        renderElection(snapshot, 'advance');
      }
      assert(snapshot.CA && snapshot.CA !== oldLeader && snapshot.term > oldTerm, '未选出更高任期的新 CA');
    });
    await check('全局参数与旧密文跨换届可用', async () => {
      assert(JSON.stringify((await request('global-setup')).gp) === JSON.stringify(gp), '换届后 gp 发生变化');
      assert((await request('hybrid-decrypt', { user_key: crypto.key, hybrid_ct: crypto.ct })).plaintext === plaintext,
        '旧密文换届后无法解密');
    });
  } finally {
    if (failedOver) {
      snapshot = await request('genca', { action: 'set-online', authority: oldLeader, online: true });
      renderElection(snapshot, 'set-online');
    }
  }
  await check('旧 CA 恢复后服从新 CA', async () => {
    assert(snapshot.nodes[oldLeader].role === 'AA' && snapshot.CA && snapshot.CA !== oldLeader,
      '旧 CA 恢复后的角色或当前 CA 不正确');
  });
  show('caVerifySummary', `全部通过：${passed} 项。原 CA ${oldLeader} 故障后完成重选；旧密文仍可解密。`, 'success');
  show('caResult', `换届验证完成。当前 CA：${snapshot.CA} · Term ${snapshot.term}`, 'success');
}

async function verifyService() {
  const rows = $('verifyRows');
  rows.textContent = '';
  let passed = 0;
  let total = 0;
  const authority = state.caSnapshot.authorities[0];
  const student = `ROLE:STUDENT@${authority}`;
  const degree = `DEGREE:PHD@${authority}`;
  const teacher = `ROLE:TEACHER@${authority}`;
  const time = Math.floor(Date.now() / 1000);
  const keyRequest = { gid: 'DEMO_READER', attributes: [student, degree], time };
  const message = '部署验证：不同用户也能解密 🌏';
  let readerKey;
  let ciphertext;
  async function check(label, expected, operation) {
    const row = document.createElement('tr');
    const cells = [label, expected, '运行中…'].map((text) => {
      const cell = document.createElement('td'); cell.textContent = text; row.appendChild(cell); return cell;
    });
    rows.appendChild(row);
    total += 1;
    try {
      await operation();
      passed += 1;
      cells[2].textContent = '通过';
      cells[2].className = 'pass';
    } catch (error) {
      cells[2].textContent = `失败：${error.message}`;
      cells[2].className = 'fail';
    }
    show('verifySummary', `正在验证：${passed} / ${total} 项通过`);
  }
  const encrypt = (extra) => request('hybrid-encrypt', Object.assign({ DO_id: 'DEMO_OWNER', policy_str: `(${student} and ${degree})`, plaintext: message }, extra), { expected: 201 });
  const decrypt = (key, ct, expected = 200) => request('hybrid-decrypt', { user_key: key, hybrid_ct: ct }, { expected });
  await check('接口二：零字节请求体', '200', async () => {
    const instance = await request('instance', undefined, { expected: 200 });
    assert(instance.serialization === 'dacf-json-v1', '序列化版本不匹配');
  });
  await check('接口三：零字节请求体', '200 · gp', async () => {
    assert((await request('global-setup', undefined, { expected: 200 })).gp.g1, '缺少全局参数');
  });
  await check('接口二拒绝 {}', '422', () => request('instance', {}, { expected: 422 }));
  await check('接口三拒绝空白请求体', '422', () => request('global-setup', undefined, { raw: ' ', expected: 422 }));
  await check('接口一：Genca 已登记所用 AA', '200', async () => {
    const status = await request('genca', { action: 'status' }, { expected: 200 });
    assert(status.initialized_authorities.includes(authority), '测试 AA 尚未初始化');
  });
  await check('接口四不覆盖已有机构密钥', '409', () => request('auth-setup', { name: authority }, { expected: 409 }));
  await check('接口五签发其他用户密钥', '201', async () => {
    readerKey = (await request('keygen', keyRequest, { expected: 201 })).user_key;
    assert(readerKey.gid === 'DEMO_READER', '密钥 gid 不匹配');
  });
  await check('接口五拒绝缺失业务参数', '422', () => request('keygen', {}, { expected: 422 }));
  await check('接口六：AND 策略文本加密', '201 · 四项密文', async () => { ciphertext = projectCipher((await encrypt({})).hybrid_ct); });
  await check('接口七：拥有者与解密用户不同', '200 · 原文一致', async () => {
    assert(readerKey, '前置密钥签发未成功'); assert(ciphertext, '前置加密未成功');
    const restored = await decrypt(readerKey, ciphertext);
    assert(restored.type === 'text' && restored.plaintext === message, '恢复的文本与原文不同');
  });
  await check('OR 策略：仅满足第二个分支', '201 / 200 · 原文一致', async () => {
    const key = (await request('keygen', { gid: 'DEMO_TEACHER', attributes: [teacher], time }, { expected: 201 })).user_key;
    const ct = projectCipher((await encrypt({ policy_str: `(${student} or ${teacher})` })).hybrid_ct);
    assert((await decrypt(key, ct)).plaintext === message, 'OR 分支解密文本不同');
  });
  await check('不满足 AND 策略的密钥', '403', async () => {
    assert(ciphertext, '前置加密未成功');
    const key = (await request('keygen', { gid: 'DEMO_DENIED', attributes: [student], time }, { expected: 201 })).user_key;
    await decrypt(key, ciphertext, 403);
  });
  await check('密文哈希被篡改', '409', async () => {
    assert(readerKey && ciphertext, '前置密钥或加密未成功');
    await decrypt(readerKey, Object.assign({}, ciphertext, { data_ct_hash: ciphertext.data_ct_hash === '0'.repeat(64) ? '1'.repeat(64) : '0'.repeat(64) }), 409);
  });
  await check('SM4 密文地址不存在', '404', async () => {
    assert(readerKey && ciphertext, '前置密钥或加密未成功');
    await decrypt(readerKey, Object.assign({}, ciphertext, { data_ct_addr: 'db://sm4_ciphertexts/2147483647' }), 404);
  });
  await check('接口七拒绝仅提交两个编号', '422', () => request('hybrid-decrypt', { user_key_id: 'old', ciphertext_id: 'old' }, { expected: 422 }));
  await check('接口八：更新后的密钥可解密', '200 · updated / 原文一致', async () => {
    assert(ciphertext, '前置加密未成功');
    const result = await request('key-update', Object.assign({}, keyRequest, { time: time + 1 }), { expected: 200 });
    assert(result.updated === true && (await decrypt(result.user_key, ciphertext)).plaintext === message, '更新结果错误');
  });
  await check('接口九：撤销后减少属性并重签发', '200 · 新密钥解密为 403', async () => {
    assert(ciphertext, '前置加密未成功');
    const result = await request('key-revoke', { gid: keyRequest.gid, attributes: [student], time: time + 2 }, { expected: 200 });
    assert(result.updated === true, '缺少 updated=true');
    await decrypt(result.user_key, ciphertext, 403);
  });
  await check('已导出的旧密钥仍可解密', '200 · 原文一致', async () => {
    assert(readerKey && ciphertext, '前置密钥或加密未成功');
    assert((await decrypt(readerKey, ciphertext)).plaintext === message, '旧密钥行为与文档不符');
  });
  await check('二进制文件加解密恢复', '201 / 200 · 字节 / 文件名一致', async () => {
    assert(readerKey, '前置密钥签发未成功');
    const body = { DO_id: 'DEMO_OWNER', policy_str: student, data_base64: 'AP+AQUJD', filename: 'demo.bin' };
    const ct = projectCipher((await request('hybrid-encrypt', body, { expected: 201 })).hybrid_ct);
    const result = await decrypt(readerKey, ct);
    assert(result.type === 'file' && result.filename === 'demo.bin' && result.data_base64 === body.data_base64, '文件恢复不一致');
  });
  await check('错误 HTTP 方法', '405', () => request('instance', undefined, { method: 'GET', expected: 405 }));
  await check('不存在的接口路径', '404', () => request('does-not-exist', undefined, { expected: 404 }));
  await check('错误请求后服务继续正常解密', '200 · 原文一致', async () => {
    assert(readerKey && ciphertext, '前置密钥或加密未成功');
    assert((await decrypt(readerKey, ciphertext)).plaintext === message, '错误后服务未正常恢复');
  });
  show('verifySummary', `${passed === total ? '全部通过' : '存在失败'}：${passed} / ${total} 项\n测试机构：${authority}\n服务端保存 SM4 数据密文；用户密钥与 hybrid_ct 未持久化，手动输入未替换。`, passed === total ? 'success' : 'error');
}

$('connectBtn').addEventListener('click', () => run('setupResult', '正在实例化系统…', async () => {
  await connect(); show('setupResult', '系统已实例化。下一步由当前 CA 执行全局初始化。', 'success');
}));
$('globalSetupBtn').addEventListener('click', () => run('setupResult', '当前 CA 正在执行全局初始化…', async () => {
  const ca = state.caSnapshot && state.caSnapshot.CA;
  if (!ca) throw new Error('请先选出可用 CA。');
  await request('global-setup');
  await refreshElection();
  show('setupResult', `CA ${ca} 已完成全局参数初始化。现在可由各 AA 分别初始化机构密钥。`, 'success');
}));
$('setupBtn').addEventListener('click', () => run('setupResult', '正在初始化属性权威…', async () => {
  const name = required('authority', '机构名称');
  try {
    await request('auth-setup', { name });
    await refreshElection();
    show('setupResult', `属性权威 ${name} 初始化成功。其属性后缀为 @${name}。`, 'success');
  } catch (error) {
    if (error.status !== 409) throw error;
    await refreshElection();
    show('setupResult', `属性权威 ${name} 已存在（HTTP 409）。`, 'success');
  }
}));
$('setupAllBtn').addEventListener('click', () => run('setupResult', '正在依次初始化 AA…', async () => {
  for (const name of state.caSnapshot.authorities) {
    if (state.caSnapshot.initialized_authorities.includes(name)) continue;
    if (!state.caSnapshot.nodes[name].online) throw new Error(`${name} 离线，请先恢复该 AA。`);
    await request('auth-setup', { name });
    await refreshElection();
  }
  show('setupResult', '所有 AA 已分别完成机构初始化。下一步签发用户密钥。', 'success');
}));
$('authority').addEventListener('change', updateFlow);
$('caInitBtn').addEventListener('click', () => run('caResult', '正在初始化选举…', async () => {
  try {
    const result = await request('genca', caInitBody());
    renderElection(result, 'init');
    show('caResult', `选举已初始化，${result.authorities.length} 个 AA 已就绪。服务将按真实时间自动选举。`, 'success');
  } catch (error) {
    if (error.status !== 409) throw error;
    await refreshElection();
    show('caResult', '选举已在此服务初始化，已读取现有状态。名单和超时不能重复设置。', 'success');
  }
}));
$('caStatusBtn').addEventListener('click', () => run('caResult', '正在读取选举状态…', refreshElection));
$('caVerifyBtn').addEventListener('click', () => run('caResult', '正在验证换届与旧密文解密…', verifyElection));
$('keygenBtn').addEventListener('click', () => issueKey('keygen', '密钥签发'));
$('keyUpdateBtn').addEventListener('click', () => issueKey('key-update', '密钥更新'));
$('keyRevokeBtn').addEventListener('click', () => issueKey('key-revoke', '撤销并重签发'));
$('encryptBtn').addEventListener('click', () => run('encryptResult', '正在加密并保存 SM4 密文…', async () => {
  const body = { DO_id: required('ownerId', '数据拥有者'), policy_str: required('policy', '访问策略') };
  if (state.selectedFile) {
    body.data_base64 = String(await readFile(state.selectedFile, true)).split(',', 2)[1];
    body.filename = state.selectedFile.name;
  } else { body.plaintext = $('plaintext').value; }
  const result = await request('hybrid-encrypt', body);
  const ct = projectCipher(result.hybrid_ct);
  $('generatedCtJson').value = JSON.stringify(ct, null, 2);
  show('encryptResult', `加密成功\nSM4 地址：${ct.data_ct_addr}\n数据哈希：${ct.data_ct_hash}\n请复制或导出本次密文，再自行粘贴或导入混合解密区。`, 'success');
}));
$('decryptBtn').addEventListener('click', () => run('decryptResult', '正在解密…', async () => {
  clearDownload();
  const key = validateUserKey(objectFromEditor('userKeyJson', 'user_key'));
  const ct = projectCipher(objectFromEditor('hybridCtJson', 'hybrid_ct'));
  updateLabels();
  showDecrypted(await request('hybrid-decrypt', { user_key: key, hybrid_ct: ct }));
}));
$('verifyBtn').addEventListener('click', () => run('verifySummary', '正在运行真实 HTTP 验证…', verifyService));
['userKeyJson', 'hybridCtJson'].forEach((id) => $(id).addEventListener('input', () => {
  show(id === 'userKeyJson' ? 'keyInputStatus' : 'ctInputStatus', '输入已修改，解密时将校验并提交此对象。');
  invalidateDecryption();
}));
$('baseUrl').addEventListener('input', () => {
  $('serviceBadge').textContent = '地址已变更'; $('serviceBadge').classList.remove('ok'); invalidateDecryption();
  clearElectionView();
  show('caResult', '服务地址已变更，请刷新选举状态。');
});
$('andPolicyBtn').addEventListener('click', () => { $('policy').value = `(ROLE:STUDENT@${$('authority').value.trim()} and DEGREE:PHD@${$('authority').value.trim()})`; });
$('orPolicyBtn').addEventListener('click', () => { $('policy').value = `(ROLE:STUDENT@${$('authority').value.trim()} or ROLE:TEACHER@${$('authority').value.trim()})`; });
$('importKeyBtn').addEventListener('click', () => $('keyFile').click());
$('importCtBtn').addEventListener('click', () => $('ctFile').click());
$('exportKeyBtn').addEventListener('click', () => exportObject('generatedKeyJson', 'user_key', 'dacf-user-key.json'));
$('exportCtBtn').addEventListener('click', () => exportObject('generatedCtJson', 'hybrid_ct', 'dacf-hybrid-ct.json'));
wireImport('keyFile', 'userKeyJson', 'user_key', 'keyInputStatus');
wireImport('ctFile', 'hybridCtJson', 'hybrid_ct', 'ctInputStatus');
$('fileInput').addEventListener('change', () => selectFile($('fileInput').files[0]));
$('dropZone').addEventListener('click', () => { if (!state.busy) $('fileInput').click(); });
$('dropZone').addEventListener('keydown', (event) => {
  if (!state.busy && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); $('fileInput').click(); }
});
['dragenter', 'dragover', 'dragleave', 'drop'].forEach((type) => $('dropZone').addEventListener(type, (event) => {
  event.preventDefault();
  $('dropZone').classList.toggle('dragover', type === 'dragenter' || type === 'dragover');
  if (type === 'drop' && !state.busy) selectFile(event.dataTransfer.files[0]);
}));
$('clearFileBtn').addEventListener('click', () => { $('fileInput').value = ''; selectFile(null); });
$('clearLogBtn').addEventListener('click', () => { state.logLines = []; $('log').textContent = '等待操作…'; });
function clearSession() {
  ['userKeyJson', 'hybridCtJson', 'generatedKeyJson', 'generatedCtJson', 'keyFile', 'ctFile', 'fileInput'].forEach((id) => { $(id).value = ''; });
  selectFile(null);
  clearDownload();
  updateLabels();
  show('keyResult', '签发后可查看、复制或导出完整 user_key，再自行填入混合解密区。');
  show('encryptResult', '加密后可查看、复制或导出 hybrid_ct，再自行填入混合解密区。');
  show('keyInputStatus', '等待粘贴或导入用户密钥。');
  show('ctInputStatus', '等待粘贴或导入混合密文。');
  show('decryptResult', '请提供完整用户密钥和混合密文后解密。');
  state.logLines = [];
  $('log').textContent = '等待操作…';
}
$('clearSessionBtn').addEventListener('click', clearSession);
window.addEventListener('pagehide', clearSession);
window.addEventListener('pageshow', clearSession);
clearSession();
$('baseUrl').value = location.protocol === 'file:' ? 'http://127.0.0.1:8000' : location.origin;
$('keyTime').value = String(Math.floor(Date.now() / 1000));
updateFlow();
refreshElection().catch((error) => show('caResult', error.message, 'error'));
