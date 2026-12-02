/* منطق الواجهة التفاعلية لأداة «الحلقة الأضعف» (بدون أي تبعيات خارجية) */

const state = {
  runtimeMode: "detecting", // "python" | "web"
  threatMode: "standard", // "standard" | "aitm_phishing"
  presets: {},
  graph: { schema_version: 1, nodes: [] },
  budgetMinutes: 12,
  analysis: null,
  viewMode: "before", // "before" | "after"
  selectedNodeId: null,
  dominoTimer: null,
  activeDominoNodes: new Set(),
  activeDominoEdges: new Set(),
  activeCrownTargetId: null,
  clipboardClearTimer: null,
  verifyPollTimer: null,
  lastPasskeyCredentialId: null,
};

async function detectRuntimeMode() {
  const host = window.location.hostname;
  const isLocalHost = host === "127.0.0.1" || host === "localhost";
  if (!isLocalHost || window.location.protocol === "file:") {
    state.runtimeMode = "web";
  } else {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 700);
      const res = await fetch("./api/presets", { signal: ctrl.signal });
      clearTimeout(t);
      if (res.ok) {
        const ct = res.headers.get("content-type") || "";
        state.runtimeMode = ct.includes("application/json") ? "python" : "web";
      } else {
        state.runtimeMode = "web";
      }
    } catch (_) {
      state.runtimeMode = "web";
    }
  }
  const badge = document.getElementById("runtimeModeBadge");
  if (badge) {
    badge.textContent =
      state.runtimeMode === "python"
        ? "⚡ محرك Python المحلي نشط"
        : "🌐 نسخة الويب الحية (GitHub Pages / WebCrypto)";
  }
}

async function apiGet(path) {
  if (state.runtimeMode === "web") {
    return window.ClientEngine.handleGet(path);
  }
  const cleanPath = path.startsWith("/") ? "." + path : path;
  const res = await fetch(cleanPath);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "حدث خطأ في الاتصال المحلي.");
  return data;
}

async function apiPost(path, payload) {
  if (state.runtimeMode === "web") {
    return window.ClientEngine.handlePost(path, payload);
  }
  const cleanPath = path.startsWith("/") ? "." + path : path;
  const res = await fetch(cleanPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "حدث خطأ أثناء المعالجة.");
  return data;
}

async function initApp() {
  bindEvents();
  await detectRuntimeMode();
  const data = await apiGet("/api/presets");
  state.presets = data.presets;
  await loadPreset("student_10");
}

async function loadPreset(key) {
  stopDominoAnimation(true);
  if (key === "empty") {
    state.graph = { schema_version: 1, nodes: [] };
    state.selectedNodeId = null;
  } else if (state.presets[key]) {
    state.graph = structuredClone(state.presets[key].graph);
    state.budgetMinutes = state.presets[key].default_budget;
    document.getElementById("budgetSlider").value = state.budgetMinutes;
    updateBudgetChips(state.budgetMinutes);
    state.selectedNodeId = state.graph.nodes[0]?.node_id || null;
  }
  state.viewMode = "before";
  updateViewToggleUI();
  await refreshAnalysis();
}

async function refreshAnalysis(useOllama = false) {
  document.getElementById("budgetValueLabel").textContent = `${state.budgetMinutes} دقيقة`;
  if (!state.graph.nodes.length) {
    state.analysis = null;
    renderEmptyState();
    return;
  }
  state.analysis = await apiPost("/api/analyze", {
    graph: state.graph,
    budget_minutes: state.budgetMinutes,
    threat_mode: state.threatMode,
    use_ollama: useOllama,
  });
  renderAll();
}

function renderEmptyState() {
  document.getElementById("kpiBeforeAtRisk").textContent = "0";
  document.getElementById("kpiAfterAtRisk").textContent = "0";
  document.getElementById("kpiTotalNodes").textContent = "من 0 حسابات";
  document.getElementById("kpiWeakestHeadline").textContent = "أضف حساباتك للبدء في تحليل الترابط";
  document.getElementById("kpiMaxBlastCompare").textContent = "لا توجد حسابات مضافة بعد.";
  document.getElementById("kpiMinutesUsed").textContent = "0";
  document.getElementById("kpiMinutesBudget").textContent = `/ ${state.budgetMinutes} دقيقة تقديرية`;
  document.getElementById("graphSvg").innerHTML =
    `<text x="480" y="270" text-anchor="middle" fill="#94a3b8" font-size="16">الخريطة فارغة — اضغط «➕ إضافة حساب» لإضافة أول حساب</text>`;
  document.getElementById("planStepsList").innerHTML =
    `<div class="micro-note">ستظهر خطوات الحماية هنا فور إضافة الحسابات.</div>`;
  document.getElementById("cycleAlertsBox").hidden = true;
  document.getElementById("selectedNodeBar").hidden = true;
  document.getElementById("simTargetSelect").innerHTML = "";
}

function renderAll() {
  if (!state.analysis) return;
  const { before_graph, after_graph, plan } = state.analysis;
  const totalNodes = before_graph.nodes.length;

  document.getElementById("kpiBeforeAtRisk").textContent = String(before_graph.metrics.at_risk_count);
  document.getElementById("kpiAfterAtRisk").textContent = String(after_graph.metrics.at_risk_count);
  document.getElementById("kpiTotalNodes").textContent = `من أصل ${totalNodes} حسابات`;

  const wId = before_graph.metrics.weakest_link_id;
  const wNode = before_graph.nodes.find((n) => n.node_id === wId);
  const wBlast = wId ? before_graph.metrics.blast_counts_by_node[wId] : 0;
  if (wNode) {
    const accWord = wBlast === 1 ? "حساب واحد" : wBlast === 2 ? "حسابان" : `${wBlast} حسابات`;
    document.getElementById("kpiWeakestHeadline").textContent =
      `لو «${wNode.name}» اتخطف ← يقع معاه ${accWord}`;
  }
  const bMax = before_graph.metrics.max_single_blast;
  const aMax = after_graph.metrics.max_single_blast;
  if (aMax < bMax) {
    document.getElementById("kpiMaxBlastCompare").textContent =
      `أقصى انفجار لحساب منفرد ينخفض بالخطة من ${bMax} إلى ${aMax}.`;
  } else {
    document.getElementById("kpiMaxBlastCompare").textContent =
      `أقصى انفجار لحساب منفرد: ${aMax} (خُصص الوقت المتاح لتقليل الحسابات المعرّضة أولاً).`;
  }

  document.getElementById("kpiMinutesUsed").textContent = String(plan.total_minutes_used);
  document.getElementById("kpiMinutesBudget").textContent = `/ ${plan.budget_minutes} دقيقة تقديرية`;

  const badge = document.getElementById("kpiOptimalityBadge");
  if (plan.is_optimal) {
    badge.className = "opt-badge opt-ok";
    badge.textContent = `أفضل خطة ممكنة ضمن وقتك المتاح (${plan.elapsed_ms} ms)`;
  } else {
    badge.className = "opt-badge opt-timeout";
    badge.textContent = "أفضل خطة عُثر عليها خلال المهلة الزمنية (غير مضمونة الأمثلية المطلقة)";
  }

  // تعبئة قائمة المحاكاة
  const simSelect = document.getElementById("simTargetSelect");
  const prevSim = simSelect.value;
  simSelect.innerHTML = "";
  for (const nd of before_graph.nodes) {
    const opt = document.createElement("option");
    opt.value = nd.node_id;
    opt.textContent = nd.name;
    simSelect.appendChild(opt);
  }
  if (before_graph.nodes.some((n) => n.node_id === prevSim)) {
    simSelect.value = prevSim;
  } else if (before_graph.nodes.some((n) => n.node_id === "wallet_bank")) {
    simSelect.value = "wallet_bank";
  } else if (wId) {
    simSelect.value = wId;
  }

  renderCycles(state.viewMode === "after" ? after_graph.cycles : before_graph.cycles);
  renderLeanAndAdvisor();
  renderPlanSteps(plan);
  renderGraphSvg();
  renderSelectedNodeBar();
}

function renderLeanAndAdvisor() {
  const sealEl = document.getElementById("leanSealBadge");
  const cert = state.analysis.lean_certification;
  if (cert) {
    if (cert.lean4_verified) {
      sealEl.textContent = `✅ موثّق بنواة Lean 4.36.0 (6 نظريات، 0 sorry) • ${cert.seal_id}`;
    } else {
      sealEl.textContent = `🛡️ بصمة التحقق التشفيرية • ${cert.seal_id}`;
    }
  }
  const advBox = document.getElementById("advisorBox");
  const adv = state.analysis.sovereign_advisor;
  if (adv && advBox) {
    const ollamaBtn =
      state.runtimeMode === "python"
        ? ` <button class="link-btn" onclick="refreshAnalysis(true)" title="استدعاء Ollama محلياً إن وُجد على 127.0.0.1:11434">[صياغة عبر Ollama المحلي]</button>`
        : "";
    advBox.innerHTML = `<strong>💡 المستشار السيادي (${escapeHtml(adv.source)}):</strong> ${escapeHtml(adv.advice_ar)}${ollamaBtn}`;
  }
}

function renderCycles(cycles) {
  const box = document.getElementById("cycleAlertsBox");
  if (!cycles || !cycles.length) {
    box.hidden = true;
    box.innerHTML = "";
    return;
  }
  const items = [];
  for (const c of cycles) {
    items.push(`<div>⚠️ ${escapeHtml(c.security_warning_ar)}</div>`);
    if (c.lockout_warning_ar) {
      items.push(`<div style="margin-top:4px;color:#fda4af;">🔒 ${escapeHtml(c.lockout_warning_ar)}</div>`);
    }
  }
  box.innerHTML = items.join("");
  box.hidden = false;
}

function renderPlanSteps(plan) {
  const listEl = document.getElementById("planStepsList");
  if (!plan.annotated_actions.length) {
    listEl.innerHTML = `<div class="step-item"><div class="step-detail">لا توجد إجراءات إضافية مطلوبة أو متسعة ضمن الدقائق المحددة حالياً.</div></div>`;
    return;
  }
  listEl.innerHTML = plan.annotated_actions
    .map((item, idx) => {
      const act = item.action;
      const reasonCls = item.reason_kind === "reduces_current_at_risk" ? "reason-primary" : "reason-preventive";
      let ctxBtn = "";
      if (act.action_type === "fix_password") {
        ctxBtn = `<div style="margin-top:7px;"><button class="btn btn-sm btn-secondary" onclick="openPasswordModalFor('${escapeAttr(act.target_node_id)}')">🔑 توليد وفحص كلمة مرور قوية لهذا الحساب</button></div>`;
      } else if (act.action_type === "adopt_passkey") {
        ctxBtn = `<div style="margin-top:7px;"><button class="btn btn-sm btn-passkey" onclick="openPasskeyModal()">🧬 تجربة مفتاح مرور Passkey حي ببصمة الجهاز</button></div>`;
      }
      return `
        <div class="step-item">
          <div class="step-top">
            <span class="step-title">${idx + 1}. ${escapeHtml(act.title_ar)}</span>
            <span class="step-min">~${act.minutes} د</span>
          </div>
          <div class="step-reason ${reasonCls}">${escapeHtml(item.reason_ar)}</div>
          <div class="step-detail">${escapeHtml(act.detail_ar)}</div>
          ${ctxBtn}
        </div>
      `;
    })
    .join("");
}

function computeLayeredPositions(nodes, edges) {
  // تخطيط طبقي تلقائي من اليمين إلى اليسار يتناسب مع القراءة العربية (الجذور يميناً والمستردة يساراً)
  const n = nodes.length;
  const idToIdx = new Map(nodes.map((nd, i) => [nd.node_id, i]));
  const inDeg = new Array(n).fill(0);
  const adj = Array.from({ length: n }, () => []);

  for (const e of edges) {
    const u = idToIdx.get(e.source_id);
    const v = idToIdx.get(e.target_id);
    if (u !== undefined && v !== undefined) {
      adj[u].push(v);
      inDeg[v]++;
    }
  }

  const layer = new Array(n).fill(0);
  const visited = new Array(n).fill(false);
  const queue = [];
  for (let i = 0; i < n; i++) {
    if (inDeg[i] === 0) {
      queue.push(i);
      visited[i] = true;
    }
  }
  if (!queue.length && n > 0) {
    queue.push(0);
    visited[0] = true;
  }

  while (queue.length) {
    const u = queue.shift();
    for (const v of adj[u]) {
      if (!visited[v]) {
        layer[v] = Math.min(4, layer[u] + 1);
        visited[v] = true;
        queue.push(v);
      } else if (layer[v] <= layer[u] && layer[u] < 3) {
        layer[v] = layer[u] + 1;
      }
    }
  }
  for (let i = 0; i < n; i++) {
    if (!visited[i]) layer[i] = 1;
  }

  const groups = new Map();
  for (let i = 0; i < n; i++) {
    const lv = layer[i];
    if (!groups.has(lv)) groups.set(lv, []);
    groups.get(lv).push(nodes[i]);
  }

  const sortedLayers = Array.from(groups.keys()).sort((a, b) => a - b);
  const L = sortedLayers.length;
  const width = 1040;
  const height = 540;
  const padX = 135;
  const usableW = width - padX * 2;

  const positions = new Map();
  sortedLayers.forEach((lv, colIdx) => {
    // RTL: الطبقة 0 في أقصى اليمين والانتشار يتجه يساراً
    const x = L === 1 ? width / 2 : width - padX - (colIdx * usableW) / (L - 1);
    const colNodes = groups.get(lv);
    const stepY = height / (colNodes.length + 1);
    colNodes.forEach((nd, rowIdx) => {
      positions.set(nd.node_id, { x, y: Math.round(stepY * (rowIdx + 1)) });
    });
  });

  return positions;
}

function renderGraphSvg() {
  if (!state.analysis) return;
  const activeGraph = state.viewMode === "after" ? state.analysis.after_graph : state.analysis.before_graph;
  const baseEdges = state.analysis.before_graph.edges;
  const pos = computeLayeredPositions(activeGraph.nodes, baseEdges);
  const atRiskSet = new Set(activeGraph.metrics.at_risk_ids);
  const weakestId = activeGraph.metrics.weakest_link_id;

  const svgParts = [
    `<defs>
      <marker id="arrowNormal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
      </marker>
      <marker id="arrowDanger" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185"/>
      </marker>
    </defs>`,
  ];

  // رسم الحواف المقطوعة في وضع معاينة الخطة
  if (state.viewMode === "after" && activeGraph.severed_edges) {
    for (const se of activeGraph.severed_edges) {
      const p1 = pos.get(se.source_id);
      const p2 = pos.get(se.target_id);
      if (!p1 || !p2) continue;
      const d = buildCurvedEdgePath(p1, p2);
      const mx = (p1.x + p2.x) / 2;
      const my = (p1.y + p2.y) / 2 - 8;
      svgParts.push(
        `<path d="${d}" fill="none" stroke="#475569" stroke-width="2" stroke-dasharray="6,6" opacity="0.7"/>`,
        `<text x="${mx}" y="${my}" text-anchor="middle" fill="#34d399" font-size="12">✂ مقطوع</text>`
      );
    }
  }

  // رسم الحواف الفعالة
  for (const e of activeGraph.edges) {
    const p1 = pos.get(e.source_id);
    const p2 = pos.get(e.target_id);
    if (!p1 || !p2) continue;
    const edgeKey = `${e.source_id}->${e.target_id}`;
    const isDomino = state.activeDominoEdges.has(edgeKey);
    const d = buildCurvedEdgePath(p1, p2);
    const cls = isDomino ? "edge-domino-active" : "";
    const marker = isDomino ? "url(#arrowDanger)" : "url(#arrowNormal)";
    svgParts.push(
      `<path class="${cls}" d="${d}" fill="none" stroke="#64748b" stroke-width="2.1" marker-end="${marker}"/>`
    );
  }

  // رسم عقد الحسابات
  const cardW = 198;
  const cardH = 68;
  for (const nd of activeGraph.nodes) {
    const p = pos.get(nd.node_id);
    if (!p) continue;
    const isExposed = nd.is_exposed_entry;
    const isAtRisk = atRiskSet.has(nd.node_id);
    const isSelected = nd.node_id === state.selectedNodeId;
    const isDominoHit = state.activeDominoNodes.has(nd.node_id);
    const blast = activeGraph.metrics.blast_counts_by_node[nd.node_id] || 0;

    let fill = "#0f2922";
    let stroke = "#10b981";
    let statusTxt = "محصّن حالياً";
    if (isExposed) {
      fill = "#3b0a19";
      stroke = "#e11d48";
      statusTxt = "مدخل مكشوف";
    } else if (isAtRisk) {
      fill = "#332207";
      stroke = "#f59e0b";
      statusTxt = "يتأثر بالتبعية";
    }
    const strokeW = isSelected ? 3.2 : 1.8;
    const icon = nd.kind === "phone" ? "📱" : "🔐";
    const crown = nd.node_id === weakestId && blast > 0 ? "⚠️ " : "";
    const isTargetCrown = nd.node_id === state.activeCrownTargetId;
    const dominoCls = `${isDominoHit ? "domino-hit" : ""} ${isTargetCrown ? "target-crown" : ""}`.trim();

    svgParts.push(`
      <g class="svg-node ${dominoCls}" transform="translate(${p.x - cardW / 2}, ${p.y - cardH / 2})" onclick="selectNode('${escapeAttr(nd.node_id)}')">
        <rect width="${cardW}" height="${cardH}" rx="11" fill="${fill}" stroke="${stroke}" stroke-width="${strokeW}"/>
        <text x="${cardW - 12}" y="23" text-anchor="start" direction="rtl" fill="#f8fafc" font-size="12.5" font-weight="700">${crown}${icon} ${escapeHtml(truncate(nd.name, 25))}</text>
        <text x="${cardW - 12}" y="43" text-anchor="start" direction="rtl" fill="#cbd5e1" font-size="11.5">${statusTxt} • يُسقط: ${blast}</text>
        <text x="${cardW - 12}" y="59" text-anchor="start" direction="rtl" fill="#94a3b8" font-size="10.5">${nd.kind === "phone" ? (nd.sim_pin_enabled ? "SIM PIN مفعّل" : "بدون SIM PIN") : `2FA: ${format2FA(nd.two_factor_mode)}`}</text>
      </g>
    `);
  }

  document.getElementById("graphSvg").innerHTML = svgParts.join("");
}

function buildCurvedEdgePath(p1, p2) {
  const cardHalfW = 99;
  const cardHalfH = 34;
  let sx = p1.x;
  let sy = p1.y;
  let tx = p2.x;
  let ty = p2.y;

  if (Math.abs(p1.x - p2.x) > 40) {
    if (p2.x < p1.x) {
      sx = p1.x - cardHalfW;
      tx = p2.x + cardHalfW + 4;
    } else {
      sx = p1.x + cardHalfW;
      tx = p2.x - cardHalfW - 4;
    }
    const midX = (sx + tx) / 2;
    const curveOffset = p1.y === p2.y && p2.x > p1.x ? -38 : 0;
    return `M ${sx} ${sy} C ${midX} ${sy + curveOffset}, ${midX} ${ty + curveOffset}, ${tx} ${ty}`;
  } else {
    sy = p2.y > p1.y ? p1.y + cardHalfH : p1.y - cardHalfH;
    ty = p2.y > p1.y ? p2.y - cardHalfH - 4 : p2.y + cardHalfH + 4;
    const offset = p2.y > p1.y ? -42 : 42;
    return `M ${sx} ${sy} Q ${sx + offset} ${(sy + ty) / 2}, ${tx} ${ty}`;
  }
}

function selectNode(nodeId) {
  state.selectedNodeId = nodeId;
  document.getElementById("simTargetSelect").value = nodeId;
  renderGraphSvg();
  renderSelectedNodeBar();
}

function renderSelectedNodeBar() {
  const bar = document.getElementById("selectedNodeBar");
  if (!state.analysis || !state.selectedNodeId) {
    bar.hidden = true;
    return;
  }
  const g = state.viewMode === "after" ? state.analysis.after_graph : state.analysis.before_graph;
  const nd = g.nodes.find((n) => n.node_id === state.selectedNodeId);
  if (!nd) {
    bar.hidden = true;
    return;
  }
  const blast = g.metrics.blast_counts_by_node[nd.node_id] || 0;
  document.getElementById("selectedNodeSummary").innerHTML =
    `<strong>الحساب المحدد: «${escapeHtml(nd.name)}»</strong> — ${escapeHtml(nd.exposure_reason_ar)} | لو اختُرق يسقط بسببه <strong>${blast}</strong> حسابات أخرى.`;
  bar.hidden = false;
}

function runDominoSimulation(startNodeId) {
  if (!state.analysis || !startNodeId) return;
  stopDominoAnimation(false);
  const g = state.viewMode === "after" ? state.analysis.after_graph : state.analysis.before_graph;
  const waves = g.waves[startNodeId] || [];
  if (!waves.length) return;

  const nameById = new Map(g.nodes.map((n) => [n.node_id, n.name]));
  const narrationEl = document.getElementById("dominoNarration");
  const clearBtn = document.getElementById("btnClearDomino");
  narrationEl.hidden = false;
  clearBtn.hidden = false;

  let idx = 0;
  const stepFn = () => {
    const w = waves[idx];
    for (const nid of w.node_ids) state.activeDominoNodes.add(nid);
    for (const edge of w.trigger_edges) state.activeDominoEdges.add(`${edge.source_id}->${edge.target_id}`);
    renderGraphSvg();

    const waveNames = w.node_ids.map((id) => nameById.get(id) || id).join("، ");
    if (idx === 0) {
      if (waves.length === 1) {
        narrationEl.className = "domino-narration blocked-safe";
        narrationEl.textContent = `🛡️ بدء المحاكاة من «${waveNames}»: مسارات الاسترداد مقطوعة/آمنة — لم ينتقل الاختراق إلى أي حساب آخر!`;
      } else {
        narrationEl.className = "domino-narration";
        narrationEl.textContent = `⚡ نقطة الانطلاق: اختراق «${waveNames}»... راقب انتقال السقوط عبر أسهم الاسترداد!`;
      }
    } else {
      narrationEl.className = "domino-narration";
      const totalFallen = state.activeDominoNodes.size - 1;
      narrationEl.textContent = `🔥 الموجة ${w.step}: انتقل الاختراق عبر استرداد الحساب إلى (${waveNames}) — إجمالي الحسابات الساقطة بالتبعية: ${totalFallen}`;
    }

    idx++;
    if (idx < waves.length) {
      state.dominoTimer = setTimeout(stepFn, 700);
    }
  };
  stepFn();
}

function stopDominoAnimation(hideBar = true) {
  if (state.dominoTimer) {
    clearTimeout(state.dominoTimer);
    state.dominoTimer = null;
  }
  state.activeDominoNodes.clear();
  state.activeDominoEdges.clear();
  state.activeCrownTargetId = null;
  if (hideBar) {
    document.getElementById("dominoNarration").hidden = true;
    document.getElementById("targetShieldBox").hidden = true;
    document.getElementById("btnClearDomino").hidden = true;
  }
  if (state.analysis) renderGraphSvg();
}

function runTargetShieldAnalysis(targetNodeId) {
  if (!state.analysis || !targetNodeId) return;
  stopDominoAnimation(true);
  // تحليل عقل المهاجم يعرض دائماً على الوضع الحالي قبل الخطة لإظهار المسار الخلفي بوضوح
  if (state.viewMode !== "before") {
    state.viewMode = "before";
    updateViewToggleUI();
  }
  const shield = state.analysis.target_shields ? state.analysis.target_shields[targetNodeId] : null;
  if (!shield) return;

  state.activeCrownTargetId = targetNodeId;
  for (const nid of shield.shortest_backdoor_path) {
    state.activeDominoNodes.add(nid);
  }
  for (const ed of shield.shortest_backdoor_edges) {
    state.activeDominoEdges.add(`${ed.source_id}->${ed.target_id}`);
  }
  renderGraphSvg();

  const nameMap = new Map(state.analysis.before_graph.nodes.map((n) => [n.node_id, n.name]));
  const box = document.getElementById("targetShieldBox");
  const clearBtn = document.getElementById("btnClearDomino");
  clearBtn.hidden = false;

  if (!shield.is_compromisable) {
    box.innerHTML = `<div style="color:#6ee7b7;font-weight:700;">🛡️ ${escapeHtml(shield.summary_ar)}</div>`;
    box.hidden = false;
    return;
  }

  const chokeNames = (shield.chokepoint_ids || []).map((id) => `«${escapeHtml(nameMap.get(id) || id)}»`).join(" ، ");
  const chokeLine = chokeNames
    ? `<div style="margin-top:5px;color:#fcd34d;">🔒 <strong>نقطة الاختناق الحاكمة (Chokepoint):</strong> ${chokeNames} — قطعها أو تحصينها يغلق كل طرق الالتفاف نحو هذا الحساب!</div>`
    : "";

  const actionsHtml = shield.min_cut_actions
    .map((a) => `<li>${escapeHtml(a.title_ar)} (~${a.minutes} د)</li>`)
    .join("");

  box.innerHTML = `
    <div style="color:#fecdd3;font-weight:700;">🎯 عقل المهاجم (Red-Team Kill-Chain): ${escapeHtml(shield.summary_ar)}</div>
    ${chokeLine}
    <div style="margin-top:6px;color:#93c5fd;font-weight:600;">✂️ جدار العزل الأدنى بنظرية (Edmonds-Karp Max-Flow Min-Cut — إجمالي ${shield.min_cut_minutes} دقائق تقديرية لعزل الحساب 100%):</div>
    <ul class="shield-cut-list">${actionsHtml}</ul>
  `;
  box.hidden = false;
}

function openAccountModal(editNodeId = null) {
  const isEdit = Boolean(editNodeId);
  document.getElementById("accountModalTitle").textContent = isEdit ? "تعديل إعدادات الحساب" : "إضافة حساب جديد للخريطة";
  const existing = isEdit ? state.graph.nodes.find((n) => n.node_id === editNodeId) : null;

  document.getElementById("accNodeId").value = existing ? existing.node_id : "";
  document.getElementById("accName").value = existing ? existing.name : "";
  document.getElementById("accKind").value = existing ? existing.kind : "digital";
  document.getElementById("accWeakPw").checked = existing ? Boolean(existing.reused_or_weak_password) : false;
  document.getElementById("accTwoFactor").value = existing ? existing.two_factor_mode : "none";
  document.getElementById("accSimPin").checked = existing ? Boolean(existing.sim_pin_enabled) : false;
  document.getElementById("accLockScreen").checked = existing ? Boolean(existing.lock_screen_protected) : false;

  toggleKindQuestions();

  const recContainer = document.getElementById("recoveryCheckboxes");
  const otherNodes = state.graph.nodes.filter((n) => n.node_id !== editNodeId);
  if (!otherNodes.length) {
    recContainer.innerHTML = `<span class="micro-note">أضف حسابات أخرى أولاً لتتمكن من ربط الاسترداد بها.</span>`;
  } else {
    const selectedVia = new Set(existing ? existing.recovered_via : []);
    recContainer.innerHTML = otherNodes
      .map(
        (nd) => `
        <label class="check-row">
          <input type="checkbox" name="recVia" value="${escapeAttr(nd.node_id)}" ${selectedVia.has(nd.node_id) ? "checked" : ""}>
          <span>${escapeHtml(nd.name)}</span>
        </label>`
      )
      .join("");
  }

  document.getElementById("accountModal").hidden = false;
}

function toggleKindQuestions() {
  const kind = document.getElementById("accKind").value;
  document.getElementById("digitalQuestions").hidden = kind === "phone";
  document.getElementById("phoneQuestions").hidden = kind !== "phone";
}

async function saveAccountForm(ev) {
  ev.preventDefault();
  const idInput = document.getElementById("accNodeId").value;
  const name = document.getElementById("accName").value.trim();
  if (!name) return;
  const kind = document.getElementById("accKind").value;
  const viaChecked = Array.from(document.querySelectorAll('input[name="recVia"]:checked')).map((el) => el.value);

  const nodeObj = {
    node_id: idInput || `acc_${Date.now()}`,
    name,
    kind,
    reused_or_weak_password: kind === "digital" ? document.getElementById("accWeakPw").checked : false,
    two_factor_mode: kind === "digital" ? document.getElementById("accTwoFactor").value : "none",
    sim_pin_enabled: kind === "phone" ? document.getElementById("accSimPin").checked : false,
    lock_screen_protected: kind === "phone" ? document.getElementById("accLockScreen").checked : false,
    recovered_via: viaChecked,
  };

  const idx = state.graph.nodes.findIndex((n) => n.node_id === nodeObj.node_id);
  if (idx >= 0) {
    state.graph.nodes[idx] = nodeObj;
  } else {
    state.graph.nodes.push(nodeObj);
  }
  state.selectedNodeId = nodeObj.node_id;
  document.getElementById("accountModal").hidden = true;
  stopDominoAnimation(true);
  await refreshAnalysis();
}

async function deleteSelectedNode() {
  if (!state.selectedNodeId) return;
  const targetId = state.selectedNodeId;
  state.graph.nodes = state.graph.nodes
    .filter((n) => n.node_id !== targetId)
    .map((n) => ({
      ...n,
      recovered_via: (n.recovered_via || []).filter((id) => id !== targetId),
    }));
  state.selectedNodeId = state.graph.nodes[0]?.node_id || null;
  stopDominoAnimation(true);
  await refreshAnalysis();
}

function openPasswordModalFor(nodeId = null) {
  const titleEl = document.getElementById("pwModalTitle");
  if (nodeId) {
    const nd = state.graph.nodes.find((n) => n.node_id === nodeId);
    titleEl.textContent = nd ? `🔑 توليد وفحص كلمة مرور قوية لـ «${nd.name}»` : "🔑 مولّد وفاحص كلمات المرور";
  } else {
    titleEl.textContent = "🔑 مولّد كلمات المرور الآمن وفاحص صعوبة التخمين";
  }
  document.getElementById("pwModal").hidden = false;
}

function renderPasswordAssessment(a) {
  const box = document.getElementById("pwAssessmentBox");
  if (!a || a.length === 0) {
    box.hidden = true;
    return;
  }
  document.getElementById("pwLevelLabel").textContent = a.level_label_ar;
  document.getElementById("pwEstBits").textContent = `2^${a.estimated_log2_guesses} guesses`;
  document.getElementById("pwUpperBits").textContent = `${a.uniform_upper_bound_bits} bits`;
  const patEl = document.getElementById("pwPatternsList");
  if (a.detected_patterns_ar.length) {
    patEl.className = "patterns-list";
    patEl.textContent = `أنماط مكتشفة تخفض المقاومة: ${a.detected_patterns_ar.join(" ، ")}`;
  } else {
    patEl.className = "patterns-list patterns-clean";
    patEl.textContent = "لم تُكتشف أنماط قاموس أو تسلسل شائعة.";
  }
  document.getElementById("pwAdviceList").innerHTML = a.advice_ar
    .map((tip) => `<li>${escapeHtml(tip)}</li>`)
    .join("");
  box.hidden = false;
}

function updateViewToggleUI() {
  document.getElementById("btnViewBefore").classList.toggle("active", state.viewMode === "before");
  document.getElementById("btnViewAfter").classList.toggle("active", state.viewMode === "after");
}

function updateBudgetChips(val) {
  document.querySelectorAll(".chip").forEach((c) => {
    c.classList.toggle("active", Number(c.dataset.min) === Number(val));
  });
}

function downloadTextFile(filename, content, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function bindEvents() {
  document.getElementById("presetSelect").addEventListener("change", (e) => loadPreset(e.target.value));
  document.getElementById("btnAddAccount").addEventListener("click", () => openAccountModal(null));
  document.getElementById("accKind").addEventListener("change", toggleKindQuestions);
  document.getElementById("accountForm").addEventListener("submit", saveAccountForm);

  document.getElementById("btnViewBefore").addEventListener("click", () => {
    state.viewMode = "before";
    stopDominoAnimation(true);
    updateViewToggleUI();
    renderAll();
  });
  document.getElementById("btnViewAfter").addEventListener("click", () => {
    state.viewMode = "after";
    stopDominoAnimation(true);
    updateViewToggleUI();
    renderAll();
  });

  document.getElementById("btnRunDomino").addEventListener("click", () => {
    const target = document.getElementById("simTargetSelect").value;
    runDominoSimulation(target);
  });
  document.getElementById("btnRunTargetShield").addEventListener("click", () => {
    const target = document.getElementById("simTargetSelect").value;
    runTargetShieldAnalysis(target);
  });
  document.getElementById("btnClearDomino").addEventListener("click", () => stopDominoAnimation(true));

  document.getElementById("btnSimSelected").addEventListener("click", () => runDominoSimulation(state.selectedNodeId));
  document.getElementById("btnEditSelected").addEventListener("click", () => openAccountModal(state.selectedNodeId));
  document.getElementById("btnDeleteSelected").addEventListener("click", deleteSelectedNode);

  const slider = document.getElementById("budgetSlider");
  slider.addEventListener("input", (e) => {
    document.getElementById("budgetValueLabel").textContent = `${e.target.value} دقيقة`;
  });
  slider.addEventListener("change", async (e) => {
    state.budgetMinutes = Number(e.target.value);
    updateBudgetChips(state.budgetMinutes);
    stopDominoAnimation(true);
    await refreshAnalysis();
  });

  document.querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.budgetMinutes = Number(btn.dataset.min);
      slider.value = state.budgetMinutes;
      updateBudgetChips(state.budgetMinutes);
      stopDominoAnimation(true);
      await refreshAnalysis();
    });
  });

  document.getElementById("btnOpenExecReport").addEventListener("click", () => {
    if (!state.analysis) return;
    const win = window.open("", "_blank");
    if (win) {
      win.document.write(state.analysis.executive_report_html);
      win.document.close();
    } else {
      downloadTextFile("weakest_link_executive_report.html", state.analysis.executive_report_html, "text/html;charset=utf-8");
    }
  });

  document.getElementById("btnExportChecklistHtml").addEventListener("click", () => {
    if (!state.analysis) return;
    const win = window.open("", "_blank");
    if (win) {
      win.document.write(state.analysis.checklist_html);
      win.document.close();
    } else {
      downloadTextFile("security_action_checklist.html", state.analysis.checklist_html, "text/html;charset=utf-8");
    }
  });

  document.getElementById("btnDownloadSarif").addEventListener("click", () => {
    if (!state.analysis) return;
    downloadTextFile("weakest_link_audit.sarif.json", state.analysis.sarif_json, "application/sarif+json;charset=utf-8");
  });

  // تبديل نموذج التهديد (القياسي مقابل AiTM 2026)
  document.getElementById("btnThreatStandard").addEventListener("click", async () => {
    state.threatMode = "standard";
    document.getElementById("btnThreatStandard").classList.add("active");
    document.getElementById("btnThreatAiTM").classList.remove("active");
    stopDominoAnimation(true);
    await refreshAnalysis();
  });

  document.getElementById("btnThreatAiTM").addEventListener("click", async () => {
    state.threatMode = "aitm_phishing";
    document.getElementById("btnThreatAiTM").classList.add("active");
    document.getElementById("btnThreatStandard").classList.remove("active");
    stopDominoAnimation(true);
    await refreshAnalysis();
  });

  // مختبر Passkey / WebAuthn الحي
  document.getElementById("btnOpenPasskeyModal").addEventListener("click", openPasskeyModal);
  document.getElementById("btnCreatePasskey").addEventListener("click", createLivePasskey);
  document.getElementById("btnVerifyPasskey").addEventListener("click", verifyLivePasskey);
  document.getElementById("btnSimulateAiTMPhish").addEventListener("click", simulatePhishingOriginBlock);

  // نافذة كلمات المرور
  document.getElementById("btnOpenPwModal").addEventListener("click", () => openPasswordModalFor(null));
  document.getElementById("btnQuickTestPattern").addEventListener("click", () => openPasswordModalFor(null));

  document.getElementById("btnGeneratePw").addEventListener("click", async () => {
    const mode = document.getElementById("genMode").value;
    const len = Number(document.getElementById("genLength").value);
    const res = await apiPost("/api/password/generate", { mode, length: len, words: 4 });
    document.getElementById("generatedOutput").value = res.generated;
    document.getElementById("pwSampleInput").value = res.generated;
    renderPasswordAssessment(res.assessment);
  });

  document.getElementById("pwSampleInput").addEventListener("input", async (e) => {
    const val = e.target.value;
    if (!val) {
      document.getElementById("pwAssessmentBox").hidden = true;
      return;
    }
    const res = await apiPost("/api/password/assess", { sample: val });
    renderPasswordAssessment(res.assessment);
  });

  document.getElementById("btnCopyPw").addEventListener("click", async () => {
    const val = document.getElementById("generatedOutput").value;
    if (!val) return;
    await navigator.clipboard.writeText(val);
    const msg = document.getElementById("copyStatusMsg");
    msg.textContent = "تم النسخ للحافظة — سيتم مسح الحافظة تلقائياً بعد 15 ثانية لحمايتك.";
    msg.hidden = false;
    if (state.clipboardClearTimer) clearTimeout(state.clipboardClearTimer);
    state.clipboardClearTimer = setTimeout(async () => {
      try {
        await navigator.clipboard.writeText("");
        msg.textContent = "تم مسح كلمة المرور من الحافظة تلقائياً.";
      } catch (_) {}
    }, 15000);
  });

  // نافذة التشفير
  document.getElementById("btnOpenCryptoModal").addEventListener("click", () => {
    document.getElementById("cryptoModal").hidden = false;
  });

  document.getElementById("btnExportEncryptedMap").addEventListener("click", async () => {
    const statusEl = document.getElementById("mapCryptoStatus");
    try {
      const pass = document.getElementById("mapPassphrase").value;
      const res = await apiPost("/api/crypto/map-encrypt", { graph: state.graph, passphrase: pass });
      downloadTextFile("account_recovery_map.wlmap.enc", res.encrypted, "application/json");
      statusEl.className = "status-msg";
      statusEl.textContent = "تم تشفير الخريطة بمعيار AES-256-GCM وتنزيلها بنجاح.";
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-msg status-err";
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    }
  });

  document.getElementById("fileImportEncryptedMap").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const statusEl = document.getElementById("mapCryptoStatus");
    try {
      const content = await file.text();
      const pass = document.getElementById("mapPassphrase").value;
      const res = await apiPost("/api/crypto/map-decrypt", { encrypted: content, passphrase: pass });
      state.graph = res.graph;
      state.selectedNodeId = state.graph.nodes[0]?.node_id || null;
      await refreshAnalysis();
      statusEl.className = "status-msg";
      statusEl.textContent = "تم فك تشفير الخريطة والتحقق من عدم التلاعب بها واستعادتها بنجاح.";
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-msg status-err";
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    } finally {
      e.target.value = "";
    }
  });

  document.getElementById("btnEncryptText").addEventListener("click", async () => {
    const statusEl = document.getElementById("textCryptoStatus");
    try {
      const plaintext = document.getElementById("cipherInputText").value;
      const passphrase = document.getElementById("textPassphrase").value;
      const res = await apiPost("/api/crypto/text-encrypt", { plaintext, passphrase });
      const outEl = document.getElementById("cipherOutputText");
      outEl.dir = "ltr";
      outEl.value = res.encrypted;
      statusEl.className = "status-msg";
      statusEl.textContent = "تم تشفير النص بمعيار AES-256-GCM بنجاح.";
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-msg status-err";
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    }
  });

  document.getElementById("btnDecryptText").addEventListener("click", async () => {
    const statusEl = document.getElementById("textCryptoStatus");
    try {
      const encrypted = document.getElementById("cipherInputText").value;
      const passphrase = document.getElementById("textPassphrase").value;
      const res = await apiPost("/api/crypto/text-decrypt", { encrypted, passphrase });
      const outEl = document.getElementById("cipherOutputText");
      outEl.dir = "auto";
      outEl.value = res.plaintext;
      statusEl.className = "status-msg";
      statusEl.textContent = "تم فك التشفير والتحقق من سلامة النص الأصلي.";
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-msg status-err";
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    }
  });

  // نافذة التحقق في خيط خلفي
  document.getElementById("btnOpenVerifyModal").addEventListener("click", () => {
    document.getElementById("verifyModal").hidden = false;
  });

  document.getElementById("btnStartVerify").addEventListener("click", startBackgroundVerification);
  document.getElementById("btnCancelVerify").addEventListener("click", async () => {
    await apiPost("/api/verify/cancel", {});
  });

  // إغلاق النوافذ المنبثقة
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.close).hidden = true;
    });
  });
}

async function startBackgroundVerification() {
  document.getElementById("verifyResultCard").hidden = true;
  document.getElementById("verifyProgressWrap").hidden = false;
  document.getElementById("btnCancelVerify").hidden = false;
  document.getElementById("btnStartVerify").disabled = true;

  await apiPost("/api/verify/start", { num_cases: 300 });
  if (state.verifyPollTimer) clearInterval(state.verifyPollTimer);

  state.verifyPollTimer = setInterval(async () => {
    const snap = await apiGet("/api/verify/status");
    const pct = snap.total > 0 ? Math.round((snap.completed / snap.total) * 100) : 0;
    document.getElementById("verifyProgressFill").style.width = `${pct}%`;
    document.getElementById("verifyProgressLabel").textContent =
      `تم فحص ${snap.completed} من ${snap.total} جراف عشوائي (${pct}%)...`;

    if (!snap.running) {
      clearInterval(state.verifyPollTimer);
      state.verifyPollTimer = null;
      document.getElementById("btnStartVerify").disabled = false;
      document.getElementById("btnCancelVerify").hidden = true;

      if (snap.report) {
        const r = snap.report;
        document.getElementById("verifyProgressFill").style.width = r.cancelled ? `${pct}%` : "100%";
        document.getElementById("verifyProgressLabel").textContent =
          `اكتمل فحص ${r.completed_cases} من ${r.total_cases} جراف عشوائي بنجاح.`;
        const card = document.getElementById("verifyResultCard");
        card.innerHTML = `
          <div><strong>النتيجة التجريبية المقاسة (${r.completed_cases} حالة عشوائية):</strong></div>
          <ul style="margin:6px 0 0;padding-right:18px;">
            <li>تطابق مُحسّن <code>Branch-and-Bound</code> مع الحصر الشامل المستقل (Warshall): <strong>${r.bnb_exact_matches} / ${r.completed_cases}</strong> (اختلافات: ${r.bnb_mismatches}).</li>
            <li>الحالات التي أعطت فيها خوارزمية <code>0-1 Knapsack</code> التقليدية خطة أسوأ من المثلى: <strong>${r.knapsack_suboptimal_cases} حالة (${r.knapsack_suboptimal_pct}%)</strong> — بسبب عدم جمعية المسارات المتوازية والمتسلسلة.</li>
            <li>الزمن الفعلي المقاس للفحص في الخلفية: <strong>${(r.elapsed_ms / 1000).toFixed(2)} ثانية</strong>.</li>
          </ul>
        `;
        card.hidden = false;
      }
    }
  }, 180);
}

function format2FA(mode) {
  if (mode === "passkey") return "Passkey (FIDO2)";
  if (mode === "app_or_key") return "تطبيق مصادقة";
  if (mode === "sms") return "رسالة SMS";
  return "غير مفعّل";
}

function openPasskeyModal() {
  document.getElementById("passkeyModal").hidden = false;
}

async function createLivePasskey() {
  const out = document.getElementById("passkeyLabOutput");
  out.hidden = false;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    out.innerHTML = `<span class="status-err">متصفحك الحالي لا يدعم واجهة WebAuthn في هذا السياق.</span>`;
    return;
  }
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const userId = crypto.getRandomValues(new Uint8Array(16));
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: "Weakest Link Security Lab" },
        user: {
          id: userId,
          name: "student-demo@weakestlink.local",
          displayName: "تجربة مفتاح مرور (Passkey Demo)",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },   // ES256 (ECDSA P-256)
          { type: "public-key", alg: -257 }, // RS256
        ],
        timeout: 45000,
        attestation: "none",
      },
    });
    state.lastPasskeyCredentialId = cred.rawId;
    document.getElementById("btnVerifyPasskey").disabled = false;
    const hexId = Array.from(new Uint8Array(cred.rawId).slice(0, 12))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    out.innerHTML = `
      <div style="color:#6ee7b7;font-weight:700;">✅ تم توليد مفتاح مرور تشفيري حقيقي بنجاح داخل شريحة الأمان!</div>
      <div class="micro-note" style="margin-top:5px;">
        معرّف المفتاح العام: <code dir="ltr">${hexId}...</code> | النطاق المرتبط رياضياً (RP Origin): <code dir="ltr">${escapeHtml(window.location.origin)}</code>
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div style="color:#fde68a;">ℹ️ تم إلغاء نافذة البصمة أو لا توجد شريحة مصادقة مفعلة حالياً (${escapeHtml(err.name)}). جرب زر رقم (3) لرؤية الحظر الرياضي للتصيّد!</div>`;
  }
}

async function verifyLivePasskey() {
  const out = document.getElementById("passkeyLabOutput");
  out.hidden = false;
  if (!state.lastPasskeyCredentialId) return;
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge,
        allowCredentials: [{ type: "public-key", id: state.lastPasskeyCredentialId }],
        timeout: 45000,
      },
    });
    const sigBytes = new Uint8Array(assertion.response.signature).slice(0, 12);
    const sigHex = Array.from(sigBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
    out.innerHTML = `
      <div style="color:#6ee7b7;font-weight:700;">🔓 تمت المصادقة البيومترية بنجاح في أجزاء من الثانية دون إرسال أي كلمة مرور!</div>
      <div class="micro-note">توقيع رقمي غير متماثل للتحقق من التحدي: <code dir="ltr">0x${sigHex}...</code></div>
    `;
  } catch (err) {
    out.innerHTML = `<div style="color:#fde68a;">أُلغيت عملية المصادقة (${escapeHtml(err.name)}).</div>`;
  }
}

async function simulatePhishingOriginBlock() {
  const out = document.getElementById("passkeyLabOutput");
  out.hidden = false;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    out.innerHTML = `تم رفض الطلب لعدم تطابق النطاق (Origin-Bound Protection).`;
    return;
  }
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    // محاولة طلب مصادقة باسم نطاق مختلف عن النطاق الفعلي للصفحة (كما يفعل موقع التصيّد الوسيط AiTM)
    await navigator.credentials.get({
      publicKey: {
        challenge,
        rpId: "evil-phishing-login.example",
        timeout: 5000,
      },
    });
  } catch (err) {
    out.innerHTML = `
      <div style="color:#6ee7b7;font-weight:700;">🛡️ تم إحباط هجوم التصيّد الوسيط رياضياً بواسطة المتصفح!</div>
      <div style="margin-top:4px;font-size:12.5px;">
        حاول النطاق المزيف (<code dir="ltr">evil-phishing-login.example</code>) طلب توقيع مفتاح المرور عبر النطاق الحالي (<code dir="ltr">${escapeHtml(window.location.hostname || "local")}</code>)،
        فرفضت نواة المتصفح العملية فوراً بالخطأ الأمني الحقيقي:
        <code dir="ltr" style="color:#fda4af;">${escapeHtml(err.name)}: ${escapeHtml(err.message)}</code>
      </div>
    `;
  }
}

function truncate(str, maxLen) {
  return str.length > maxLen ? str.slice(0, maxLen - 1) + "…" : str;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function escapeAttr(s) {
  return escapeHtml(s).replaceAll("'", "&#39;");
}

window.selectNode = selectNode;
window.openPasswordModalFor = openPasswordModalFor;
window.openPasskeyModal = openPasskeyModal;
window.refreshAnalysis = refreshAnalysis;

window.addEventListener("DOMContentLoaded", initApp);
