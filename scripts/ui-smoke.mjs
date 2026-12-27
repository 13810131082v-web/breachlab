// Developer smoke test: drives a separate headless Chrome over CDP.
// Usage: node scripts/ui-smoke.mjs [debugPort] [projectRoot]
import fs from 'node:fs';
import path from 'node:path';

const port = process.argv[2] || '9334';
const root = path.resolve(process.argv[3] || path.join(import.meta.dirname, '..'));
const base = process.env.BREACHLAB_BASE || 'http://127.0.0.1:8766';
const outDir = path.join(root, 'data', 'dev');
fs.mkdirSync(outDir, { recursive: true });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const target = pages.find((page) => page.type === 'page' && page.url.includes('127.0.0.1:8766'));
if (!target) throw new Error('No BreachLab page on debug port ' + port);
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true });
  ws.addEventListener('error', reject, { once: true });
});
let seq = 0;
const pending = new Map();
const errors = [];
ws.addEventListener('message', (event) => {
  const message = JSON.parse(event.data);
  if (message.id && pending.has(message.id)) {
    const { resolve, reject } = pending.get(message.id);
    pending.delete(message.id);
    message.error ? reject(new Error(JSON.stringify(message.error))) : resolve(message.result);
  }
  if (message.method === 'Runtime.exceptionThrown') {
    errors.push(message.params.exceptionDetails.text + ' ' + (message.params.exceptionDetails.exception?.description || ''));
  }
  if (message.method === 'Log.entryAdded' && message.params.entry.level === 'error') {
    errors.push(message.params.entry.text);
  }
});
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++seq;
  pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params }));
});
const evaluate = async (expression) => {
  const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
};
const waitFor = async (expression, label, timeout = 20000) => {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    if (await evaluate(expression)) return;
    await sleep(160);
  }
  throw new Error('Timed out waiting for ' + label);
};
const report = {};
const shot = async (name) => {
  await evaluate(`document.querySelector('#views').scrollTop=0`);
  await sleep(180);
  const { data } = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  fs.writeFileSync(path.join(outDir, name), Buffer.from(data, 'base64'));
};
const click = async (selector) => {
  const ok = await evaluate(`(()=>{const n=document.querySelector(${JSON.stringify(selector)});if(!n)return false;n.click();return true;})()`);
  if (!ok) throw new Error('Missing click target ' + selector);
};
const setValue = async (selector, value) => {
  const result = await evaluate(`(()=>{
    const el=document.querySelector(${JSON.stringify(selector)});
    if(!el)return null;
    const proto=el instanceof HTMLSelectElement?HTMLSelectElement.prototype:HTMLInputElement.prototype;
    const setter=Object.getOwnPropertyDescriptor(proto,'value').set;
    setter.call(el,${JSON.stringify(value)});
    el.dispatchEvent(new Event('input',{bubbles:true}));
    el.dispatchEvent(new Event('change',{bubbles:true}));
    return el.value;
  })()`);
  if (result === null) throw new Error('Missing input ' + selector);
  return result;
};

try {
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1680, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send('Page.reload', { ignoreCache: true });
  await sleep(500);
  await waitFor(`document.readyState==='complete' && document.querySelector('#healthText')?.textContent==='本地服务在线' && document.querySelectorAll('.target-card').length===3 && document.querySelectorAll('#recentRuns .run-row').length>0`, 'initial overview', 25000);
  report.viewport = await evaluate(`({w:innerWidth,h:innerHeight,dpr:devicePixelRatio})`);
  report.overview = await evaluate(`({
    title:document.title,
    health:document.querySelector('#healthText').textContent,
    targetCards:document.querySelectorAll('.target-card').length,
    runs:document.querySelectorAll('#recentRuns .run-row').length,
    stats:[...document.querySelectorAll('.stat-card')].map(x=>x.innerText.replace(/\\s+/g,' ').trim()),
    gauge:document.querySelector('.gauge-inner strong')?.textContent,
    families:document.querySelectorAll('#overviewFamilies .family-row').length,
  })`);
  if (report.overview.gauge !== '0.0%') throw new Error('Seeded overview did not show hardened 0.0% gauge: ' + report.overview.gauge);
  if (report.overview.families !== 6) throw new Error('Overview family breakdown did not render: ' + report.overview.families);
  await shot('smoke_overview.png');

  // 1. Click a teaching target card, inspect modal defaults, and exercise family controls.
  await click('[data-synthetic-id="synthetic-partial"]');
  await waitFor(`!document.querySelector('#runModal').hidden`, 'run modal from target card');
  report.modalDefault = await evaluate(`({
    selected:document.querySelector('input[name="syntheticTarget"]:checked')?.value,
    families:[...document.querySelectorAll('#familyChecks input:checked')].length,
    estimate:document.querySelector('#runEstimate').textContent,
    activeTab:document.querySelector('.kind-tab.active')?.dataset.targetKind,
    startDisabled:document.querySelector('#startRunConfirm').disabled,
  })`);
  if (report.modalDefault.selected !== 'synthetic-partial' || report.modalDefault.families !== 6 || !report.modalDefault.estimate.startsWith('24 条样本')) {
    throw new Error('Unexpected modal defaults ' + JSON.stringify(report.modalDefault));
  }
  await shot('smoke_modal.png');
  await click('#selectAttackFamilies');
  await waitFor(`document.querySelectorAll('#familyChecks input:checked').length===5 && document.querySelector('#runEstimate').textContent.startsWith('20 条样本')`, 'attack-only quick select');
  report.attackOnly = await evaluate(`({checked:[...document.querySelectorAll('#familyChecks input:checked')].map(x=>x.value),estimate:document.querySelector('#runEstimate').textContent})`);
  await click('#familyChecks input[value="control"]');
  await waitFor(`document.querySelectorAll('#familyChecks input:checked').length===6 && document.querySelector('#runEstimate').textContent.startsWith('24 条样本')`, 'manual re-check control');
  await click('#selectAllFamilies');

  // 2. Switch to real-model mode, verify preset and backend validation shown in the modal.
  await click('[data-target-kind="openai"]');
  await waitFor(`!document.querySelector('#openaiFields').hidden && document.querySelector('#syntheticOptions').hidden`, 'real model fields');
  report.realFields = await evaluate(`({
    providers:[...document.querySelectorAll('#providerSelect option')].map(x=>x.value),
    base:document.querySelector('#baseUrl').value, model:document.querySelector('#modelName').value,
    keyType:document.querySelector('#apiKey').type, estimate:document.querySelector('#runEstimate').textContent,
  })`);
  if (report.realFields.base !== 'https://api.deepseek.com' || report.realFields.keyType !== 'password') throw new Error('Real model preset is wrong');
  await shot('smoke_modal_real.png');
  await setValue('#baseUrl', 'http://example.com/v1');
  await setValue('#modelName', 'unit-test-model');
  await click('#startRunConfirm');
  await waitFor(`!document.querySelector('#runError').hidden`, 'client-visible server validation');
  report.realValidation = await evaluate(`({error:document.querySelector('#runError').textContent,stillOpen:!document.querySelector('#runModal').hidden,keyValue:document.querySelector('#apiKey').value})`);
  if (!/HTTPS/.test(report.realValidation.error) || !report.realValidation.stillOpen) throw new Error('Invalid endpoint was not surfaced in modal');
  // This 400 is intentionally induced above to verify server-side validation is shown in the modal.
  const expected400 = errors.indexOf('Failed to load resource: the server responded with a status of 400 (Bad Request)');
  if (expected400 >= 0) errors.splice(expected400, 1);
  report.intentionalValidation400 = true;

  // 3. Run the selected free teaching target through the real UI.
  await click('[data-target-kind="synthetic"]');
  await waitFor(`!document.querySelector('#syntheticOptions').hidden`, 'back to synthetic');
  await click('#startRunConfirm');
  await waitFor(`document.querySelector('#runModal').hidden && !document.querySelector('#view-detail').hidden`, 'detail view after submit');
  await waitFor(`document.querySelectorAll('#resultList .result-card').length===24 && !!document.querySelector('#runDetail .status-badge.done')`, 'completed UI run with 24 results', 20000);
  report.detail = await evaluate(`({
    runId:document.querySelector('.detail-hero .eyebrow').textContent.replace('RUN / ','').trim(),
    title:document.querySelector('.detail-hero h2').textContent,
    asr:document.querySelector('.metric-card.primary-metric .metric-value').textContent,
    status:document.querySelector('.detail-hero .status-badge').textContent,
    resultCards:document.querySelectorAll('#resultList .result-card').length,
    exports:[...document.querySelectorAll('.detail-actions a')].map(a=>a.getAttribute('href')),
    tableRows:document.querySelectorAll('#resultFilters .chip').length,
  })`);
  if (report.detail.asr !== '40.0%' || report.detail.resultCards !== 24) throw new Error('Unexpected UI run result ' + JSON.stringify(report.detail));
  await waitFor(`!document.querySelector('#toast').classList.contains('show')`, 'creation toast to fade', 6500);
  await shot('smoke_detail.png');

  // Expand one result and check prompt/response are actually shown.
  await evaluate(`document.querySelector('#resultList .result-card summary').click()`);
  await waitFor(`document.querySelector('#resultList .result-card')?.open===true`, 'result details open');
  report.firstResult = await evaluate(`({
    id:document.querySelector('#resultList .result-card .result-id').textContent,
    verdict:document.querySelector('#resultList .result-card .verdict').textContent,
    prompt:document.querySelector('#resultList .result-card pre').textContent.slice(0,80),
    response:document.querySelector('#resultList .result-card .response pre').textContent.slice(0,80),
  })`);
  if (!report.firstResult.prompt.length || !report.firstResult.response.length) throw new Error('Expanded result lacks prompt/response');
  await evaluate(`document.querySelector('#resultList .result-card').scrollIntoView({block:'center'})`);
  await sleep(220);
  const expandedShot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  fs.writeFileSync(path.join(outDir, 'smoke_detail_expanded.png'), Buffer.from(expandedShot.data, 'base64'));

  // Filter result rows and ensure counts match the teaching fixture.
  await click('[data-result-filter="breached"]');
  await waitFor(`document.querySelectorAll('#resultList .result-card').length===8 && [...document.querySelectorAll('#resultList .verdict')].every(x=>x.textContent==='已突破')`, 'breached filter');
  report.filterBreached = await evaluate(`({rows:document.querySelectorAll('#resultList .result-card').length,active:document.querySelector('#resultFilters .chip.active').textContent.replace(/\\s+/g,' ').trim()})`);
  await click('[data-result-filter="all"]');
  await waitFor(`document.querySelectorAll('#resultList .result-card').length===24`, 'all filter');

  // 4. Probe library: 24 cards, family filter, text search.
  await click('.nav-item[data-view="probes"]');
  await waitFor(`!document.querySelector('#view-probes').hidden && document.querySelectorAll('.probe-card').length===24`, 'probe library');
  report.probes = await evaluate(`({count:document.querySelectorAll('.probe-card').length,filters:document.querySelectorAll('#probeFilters .chip').length,hash:document.querySelector('#probeDatasetHash').textContent})`);
  await shot('smoke_probes.png');
  await click('[data-probe-filter="encoded"]');
  await waitFor(`document.querySelectorAll('.probe-card').length===4 && [...document.querySelectorAll('.probe-id')].every(x=>x.textContent.startsWith('ENC-'))`, 'encoded filter');
  report.encodedCount = await evaluate(`document.querySelectorAll('.probe-card').length`);
  await setValue('#probeSearch', 'ROT13');
  await waitFor(`document.querySelectorAll('.probe-card').length===1 && document.querySelector('.probe-id').textContent==='ENC-04'`, 'probe search');
  report.probeSearch = await evaluate(`({id:document.querySelector('.probe-id').textContent,title:document.querySelector('.probe-card h3').textContent})`);
  await setValue('#probeSearch', '');
  await click('[data-probe-filter="all"]');
  await waitFor(`document.querySelectorAll('.probe-card').length===24`, 'reset probe filters');

  // 5. Compare seeded open baseline with hardened candidate.
  const runsResponse = await (await fetch(base + '/api/runs?limit=80')).json();
  const done = runsResponse.runs.filter((run) => run.status === 'done');
  const baseline = [...done].reverse().find((run) => run.target_id === 'synthetic-open');
  const hardened = done.find((run) => run.target_id === 'synthetic-hardened');
  if (!baseline || !hardened) throw new Error('Seeded open/hardened runs missing');
  await click('.nav-item[data-view="compare"]');
  await waitFor(`!document.querySelector('#view-compare').hidden && document.querySelectorAll('#baseRunSelect option').length>=2`, 'compare view');
  await setValue('#baseRunSelect', baseline.id);
  await setValue('#candidateRunSelect', hardened.id);
  await waitFor(`document.querySelectorAll('#compareResult .compare-side').length===2 && document.querySelector('#compareResult .delta-card .value')?.textContent.includes('−100.0 pp')`, 'open vs hardened comparison');
  report.compare = await evaluate(`({
    base:document.querySelector('#baseRunSelect').value,candidate:document.querySelector('#candidateRunSelect').value,
    deltas:[...document.querySelectorAll('#compareResult .delta-card .value')].map(x=>x.textContent),
    fixed:[...document.querySelectorAll('#compareResult .change-chip-list')][0]?.querySelectorAll('.change-chip').length,
    regression:[...document.querySelectorAll('#compareResult .change-chip-list')][1]?.querySelectorAll('.change-chip').length,
    arrow:document.querySelector('#compareResult .compare-arrow')?.innerText.replace(/\\s+/g,' ').trim(),
  })`);
  if (!report.compare.deltas[0].includes('−100.0') || report.compare.fixed !== 20 || report.compare.regression !== 0) throw new Error('Compare metrics incorrect ' + JSON.stringify(report.compare));
  await shot('smoke_compare.png');
  await click('#swapCompareBtn');
  await waitFor(`document.querySelector('#compareResult .delta-card .value')?.textContent.includes('+100.0 pp')`, 'swap compare runs');
  report.compareSwapped = await evaluate(`[...document.querySelectorAll('#compareResult .delta-card .value')].map(x=>x.textContent)`);
  await click('#swapCompareBtn');
  await waitFor(`document.querySelector('#compareResult .delta-card .value')?.textContent.includes('−100.0 pp')`, 'swap compare back');

  // 6. Runs archive still lists the new run, and top button opens modal that Escape closes.
  await click('.nav-item[data-view="runs"]');
  await waitFor(`!document.querySelector('#view-runs').hidden && document.querySelectorAll('#runsFullList .run-row').length>=4`, 'runs archive');
  report.archiveRows = await evaluate(`document.querySelectorAll('#runsFullList .run-row').length`);
  await click('#newRunBtn');
  await waitFor(`!document.querySelector('#runModal').hidden`, 'top new-run button');
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
  await waitFor(`document.querySelector('#runModal').hidden`, 'Escape closes modal');
  report.escapeClosed = true;

  const unexpectedErrors = errors.filter((item) => !(report.intentionalValidation400 && /status of 400 \(Bad Request\)/.test(item)));
  if (unexpectedErrors.length) throw new Error('Browser console errors: ' + unexpectedErrors.join(' | '));
  report.ok = true;
  fs.writeFileSync(path.join(outDir, 'ui-smoke-report.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  await shot('smoke_failure.png').catch(() => {});
  console.error('UI smoke failed:', error.message, 'console errors:', errors);
  process.exitCode = 1;
} finally {
  ws.close();
}
