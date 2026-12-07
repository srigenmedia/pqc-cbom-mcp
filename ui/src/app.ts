import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from '@modelcontextprotocol/ext-apps';

const app = new App({ name: 'PQC CBOM Auditor', version: '1.0.0' }, {});
let payload: Record<string, unknown> = { mode: 'welcome' };
let statusText = 'Ready — probe a public HTTPS domain or scan a local repo directory.';

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

async function runTool(name: string, args: Record<string, unknown>): Promise<void> {
  statusText = `Running ${name}...`;
  render();
  try {
    const res = await app.callServerTool({ name, arguments: args });
    if (res?.structuredContent) {
      payload = res.structuredContent as Record<string, unknown>;
      statusText = res.isError ? 'Blocked / Error reported below.' : 'Scan completed.';
    }
  } catch (err) {
    statusText = `Error: ${String(err)}`;
  }
  render();
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;
  root.replaceChildren();
  const wrap = el('div', 'wrap');

  const hdr = el('div', 'card');
  const titleRow = el('div', 'row');
  titleRow.append(el('strong', '', 'PQC CBOM & TLS 1.3 X25519MLKEM768 Auditor'));
  const stBtn = el('button', 'btn', 'Run Offline Self-Test');
  stBtn.onclick = () => void runTool('run_pqc_selftest', {});
  titleRow.append(stBtn);
  hdr.append(titleRow);

  const controls = el('div', 'row');
  controls.style.marginTop = '10px';
  const input = el('input');
  input.placeholder = 'Public domain (e.g. cloudflare.com) or local path';
  input.value = String(payload.domain || payload.path || payload.defaultTarget || '');
  const probeBtn = el('button', 'btn', 'Probe TLS PQC');
  probeBtn.onclick = () => void runTool('scan_domain_pqc', { domain: input.value.trim() });
  const repoBtn = el('button', 'btn', 'Scan Repo CBOM');
  repoBtn.onclick = () => void runTool('scan_repo_cbom', { path: input.value.trim() });
  controls.append(input, probeBtn, repoBtn);
  hdr.append(controls);
  wrap.append(hdr);

  const outCard = el('div', 'card');
  outCard.append(el('div', '', statusText));

  if (payload.mode === 'repo' && payload.report) {
    const rep = payload.report as {
      readiness_score: number;
      summary: { files_scanned: number; p0: number; p1: number; p2: number; quantum_safe: number };
      cbom: unknown;
    };
    const kpis = el('div', 'kpis');
    for (const [lbl, val] of [
      ['Readiness', `${rep.readiness_score}/100`],
      ['Files Scanned', String(rep.summary.files_scanned)],
      ['HNDL P0', String(rep.summary.p0)],
      ['HNDL P1', String(rep.summary.p1)],
      ['HNDL P2', String(rep.summary.p2)],
      ['Quantum Safe', String(rep.summary.quantum_safe)],
    ]) {
      const k = el('div', 'kpi');
      k.append(el('div', 'lbl', lbl), el('div', 'val', val));
      kpis.append(k);
    }
    outCard.append(kpis);
  }

  const pre = el('pre', '', JSON.stringify(payload, null, 2));
  outCard.append(pre);
  wrap.append(outCard);
  root.append(wrap);
}

app.ontoolinput = () => {
  statusText = 'Executing PQC scan...';
  render();
};

app.ontoolresult = (res) => {
  if (res?.structuredContent) {
    payload = res.structuredContent as Record<string, unknown>;
    statusText = res.isError ? 'Scan returned error.' : 'Scan result received.';
  }
  render();
};

app.onhostcontextchanged = (ctx) => {
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

async function boot(): Promise<void> {
  render();
  await app.connect();
  const ctx = app.getHostContext();
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
}

void boot();
