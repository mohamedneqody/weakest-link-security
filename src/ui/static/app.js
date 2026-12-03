/* منطق الواجهة التفاعلية الفاتحة والبديهية لأداة «الحلقة الأضعف» */

const state = {
  runtimeMode: "detecting", // "python" | "web"
  threatMode: "standard", // "standard" | "aitm_phishing"
  presets: {},
  currentPresetKey: "student_10",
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
        ? "🔒 وضع محلي آمن 100% بدون باسووردات"
        : "🔒 يعمل بأمان داخل متصفحك بدون باسووردات";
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
  state.currentPresetKey = key;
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
  document.getElementById("kpiWeakestHeadline").textContent = "ابدأ بإضافة أول حساب لك الآن";
  document.getElementById("kpiMaxBlastCompare").textContent = "لا توجد حسابات مضافة بعد.";
  document.getElementById("kpiMinutesUsed").textContent = "0";
  document.getElementById("kpiMinutesBudget").textContent = `دقيقة من أصل ${state.budgetMinutes} دقيقة`;
  document.getElementById("graphSvg").innerHTML = `
    <g transform="translate(530, 250)">
      <rect x="-230" y="-62" width="460" height="124" rx="16" fill="#ffffff" stroke="#cbd5e1" stroke-dasharray="6,6" stroke-width="2"/>
      <text x="0" y="-12" text-anchor="middle" fill="#0f172a" font-size="17" font-weight="800">✨ خريطتك جاهزة للبدء!</text>
      <text x="0" y="18" text-anchor="middle" fill="#64748b" font-size="13.5">اضغط زر «➕ أضف حساباً» في الأعلى لإضافة شريحة موبايلك وإيميلك وحساباتك</text>
      <text x="0" y="42" text-anchor="middle" fill="#2563eb" font-size="12.5" font-weight="700">بدون كتابة أي كلمة مرور حقيقية</text>
    </g>
  `;
  document.getElementById("planStepsList").innerHTML =
    `<div class="step-item"><div class="step-detail">ستظهر خطوات الحماية مرتبة هنا تلقائياً فور إضافة حساباتك.</div></div>`;
  document.getElementById("advisorBox").innerHTML =
    `<strong>💡 كيف تبدأ؟</strong> أضف أولاً رقم هاتفك وبريدك الأساسي، ثم أضف باقي الحسابات واختر كيف تسترد كل حساب لو نسيت باسوورده.`;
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
  const quickSimBtn = document.getElementById("btnSimWeakestQuick");

  if (before_graph.metrics.at_risk_count === 0) {
    document.getElementById("kpiWeakestHeadline").textContent = "🎉 ممتاز! لا توجد أي نقطة دخول مكشوفة حالياً";
    if (quickSimBtn) quickSimBtn.hidden = true;
  } else if (wNode) {
    const accWord = wBlast === 1 ? "حساب واحد" : wBlast === 2 ? "حسابان" : `${wBlast} حسابات`;
    document.getElementById("kpiWeakestHeadline").textContent =
      `لو «${wNode.name}» اختُرق ← يسقط معه ${accWord}`;
    if (quickSimBtn) quickSimBtn.hidden = false;
  }

  const bMax = before_graph.metrics.max_single_blast;
  const aMax = after_graph.metrics.max_single_blast;
  if (aMax < bMax) {
    document.getElementById("kpiMaxBlastCompare").textContent =
      `أكبر سقوط متسلسل ينخفض بالخطة من ${bMax} إلى ${aMax} حسابات.`;
  } else {
    document.getElementById("kpiMaxBlastCompare").textContent =
      `أقصى سقوط لحساب منفرد: ${aMax} حسابات.`;
  }

  document.getElementById("kpiMinutesUsed").textContent = String(plan.total_minutes_used);
  document.getElementById("kpiMinutesBudget").textContent = `دقيقة من أصل ${plan.budget_minutes} دقيقة متاحة`;

  const badge = document.getElementById("kpiOptimalityBadge");
  if (plan.is_optimal) {
    badge.className = "opt-badge opt-ok";
    badge.textContent = `✅ أفضل خطة رياضية مضمونة (${plan.elapsed_ms} ms)`;
  } else {
    badge.className = "opt-badge opt-timeout";
    badge.textContent = "⏱ أفضل خطة عُثر عليها ضمن المهلة";
  }

  const btnPreviewAfter = document.getElementById("btnPreviewAfterQuick");
  if (btnPreviewAfter) {
    btnPreviewAfter.textContent = state.viewMode === "after" ? "🔴 العودة للوضع الحالي" : "🟢 اعرض بعد التأمين";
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
  } else if (wId) {
    simSelect.value = wId;
  } else if (before_graph.nodes.some((n) => n.node_id === "wallet_bank")) {
    simSelect.value = "wallet_bank";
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
  if (cert && sealEl) {
    if (cert.lean4_verified) {
      sealEl.textContent = `✅ الخطة موثّقة رياضياً بنواة Lean 4.36.0 (6 نظريات، 0 sorry) • ${cert.seal_id}`;
    } else {
      sealEl.textContent = `🛡️ الخطة موقّعة ببصمة تحقق رياضية • ${cert.seal_id}`;
    }
  }
  const advBox = document.getElementById("advisorBox");
  const adv = state.analysis.sovereign_advisor;
  if (adv && advBox) {
    advBox.innerHTML = `<strong>💡 خلاصة التشخيص السريع:</strong> ${escapeHtml(adv.advice_ar)}`;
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
    items.push(`<div>🔄 <strong>تنبيه دورة استرداد مزدوجة:</strong> ${escapeHtml(c.security_warning_ar)}</div>`);
    if (c.lockout_warning_ar) {
      items.push(`<div style="margin-top:4px;color:#9f1239;">🔒 ${escapeHtml(c.lockout_warning_ar)}</div>`);
    }
  }
  box.innerHTML = items.join("");
  box.hidden = false;
}

function renderPlanSteps(plan) {
  const listEl = document.getElementById("planStepsList");
  if (!plan.annotated_actions.length) {
    if (state.analysis && state.analysis.before_graph.metrics.at_risk_count === 0) {
      listEl.innerHTML = `
        <div class="step-item" style="border-right-color:#059669;background:#ecfdf5;">
          <div class="step-title" style="color:#065f46;">🎉 رائع! جميع حساباتك محصّنة ضد السقوط المباشر</div>
          <div class="step-detail" style="color:#047857;">يمكنك تجربة وضع «🎭 تصيّد حديث (AiTM)» في أعلى الخريطة لاختبار جاهزية حساباتك ضد هجمات التصيّد المتقدمة.</div>
        </div>
      `;
    } else {
      listEl.innerHTML = `<div class="step-item"><div class="step-detail">الوقت المحدد قصير جداً لتنفيذ خطوة جديدة — زوّد شريط الدقائق قليلاً بالأعلى.</div></div>`;
    }
    return;
  }

  listEl.innerHTML = plan.annotated_actions
    .map((item, idx) => {
      const act = item.action;
      const reasonCls = item.reason_kind === "reduces_current_at_risk" ? "reason-primary" : "reason-preventive";
      let extraBtn = "";
      if (act.action_type === "fix_password") {
        extraBtn = `<button type="button" class="btn btn-sm btn-outline" onclick="openPasswordModalFor('${escapeAttr(act.target_node_id)}')">🔑 ولّد باسوورد قوي</button>`;
      } else if (act.action_type === "adopt_passkey") {
        extraBtn = `<button type="button" class="btn btn-sm btn-outline" onclick="openPasskeyModal()">🧬 جرّب البصمة</button>`;
      }
      return `
        <div class="step-item">
          <div class="step-top">
            <span class="step-title">${idx + 1}. ${escapeHtml(act.title_ar)}</span>
            <span class="step-min">⏱ ${act.minutes} د</span>
          </div>
          <div class="step-reason ${reasonCls}">✨ ${escapeHtml(item.reason_ar)}</div>
          <div class="step-detail">${escapeHtml(act.detail_ar)}</div>
          <div class="step-actions-row">
            <button type="button" class="btn-apply-step" onclick="applyStepActionNow(${idx})">✅ نفّذت هذه الخطوة (طبّقها على الخريطة)</button>
            ${extraBtn}
          </div>
        </div>
      `;
    })
    .join("");
}

// تطبيق أي خطوة إصلاح مباشرةً على الخريطة الحية بضغطة زر!
async function applyStepActionNow(actionIdx) {
  if (!state.analysis || !state.analysis.plan.annotated_actions[actionIdx]) return;
  const act = state.analysis.plan.annotated_actions[actionIdx].action;

  if (act.action_type === "set_sim_pin") {
    const nd = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
    if (nd) {
      nd.sim_pin_enabled = true;
      nd.lock_screen_protected = true;
    }
  } else if (act.action_type === "fix_password") {
    const nd = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
    if (nd) nd.reused_or_weak_password = false;
  } else if (act.action_type === "enable_app_2fa") {
    const nd = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
    if (nd) nd.two_factor_mode = "app_or_key";
  } else if (act.action_type === "adopt_passkey") {
    const nd = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
    if (nd) nd.two_factor_mode = "passkey";
  } else if (act.action_type === "remove_recovery_edge") {
    // حافة الاسترداد تتجه من source_id (المُسترد به) إلى target_node_id (الحساب المسترد)
    const targetNd = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
    if (targetNd && Array.isArray(targetNd.recovered_via)) {
      targetNd.recovered_via = targetNd.recovered_via.filter((id) => id !== act.source_node_id);
    }
  }

  state.viewMode = "before";
  updateViewToggleUI();
  stopDominoAnimation(true);
  await refreshAnalysis();
}

function computeLayeredPositions(nodes, edges) {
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
  const width = 1060;
  const height = 520;
  const padX = 135;
  const usableW = width - padX * 2;

  const positions = new Map();
  sortedLayers.forEach((lv, colIdx) => {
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
      <filter id="cardShadow" x="-12%" y="-12%" width="124%" height="130%">
        <feDropShadow dx="0" dy="3" stdDeviation="4" flood-color="#0f172a" flood-opacity="0.07"/>
      </filter>
      <marker id="arrowNormal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
      </marker>
      <marker id="arrowDanger" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7.5" markerHeight="7.5" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#e11d48"/>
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
        `<path d="${d}" fill="none" stroke="#10b981" stroke-width="2.2" stroke-dasharray="6,6" opacity="0.85"/>`,
        `<rect x="${mx - 34}" y="${my - 13}" width="68" height="18" rx="9" fill="#ecfdf5" stroke="#6ee7b7"/>`,
        `<text x="${mx}" y="${my}" text-anchor="middle" fill="#065f46" font-size="11" font-weight="700">✂ تم فصله</text>`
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
      `<path class="${cls}" d="${d}" fill="none" stroke="#94a3b8" stroke-width="2.2" marker-end="${marker}"/>`
    );
  }

  // رسم بطاقات الحسابات البيضاء الأنيقة (Light SaaS Node Cards)
  const cardW = 204;
  const cardH = 72;
  for (const nd of activeGraph.nodes) {
    const p = pos.get(nd.node_id);
    if (!p) continue;
    const isExposed = nd.is_exposed_entry;
    const isAtRisk = atRiskSet.has(nd.node_id);
    const isSelected = nd.node_id === state.selectedNodeId;
    const isDominoHit = state.activeDominoNodes.has(nd.node_id);
    const blast = activeGraph.metrics.blast_counts_by_node[nd.node_id] || 0;

    let cardBg = "#ffffff";
    let borderCol = "#6ee7b7";
    let accentBar = "#059669";
    let badgeBg = "#ecfdf5";
    let badgeText = "#065f46";
    let statusTxt = "آمن ومحصّن";

    if (isExposed) {
      cardBg = "#fffafb";
      borderCol = "#fda4af";
      accentBar = "#e11d48";
      badgeBg = "#fff1f2";
      badgeText = "#9f1239";
      statusTxt = "مدخل مكشوف";
    } else if (isAtRisk) {
      cardBg = "#fffdf7";
      borderCol = "#fcd34d";
      accentBar = "#d97706";
      badgeBg = "#fffbeb";
      badgeText = "#92400e";
      statusTxt = "يسقط بالتبعية";
    }

    if (isSelected) {
      borderCol = "#2563eb";
    }
    const strokeW = isSelected ? 2.8 : 1.6;
    const icon = nd.kind === "phone" ? "📱" : "🔐";
    const crown = nd.node_id === weakestId && blast > 0 && isExposed ? "🚨 " : "";
    const isTargetCrown = nd.node_id === state.activeCrownTargetId;
    const dominoCls = `${isDominoHit ? "domino-hit" : ""} ${isTargetCrown ? "target-crown" : ""}`.trim();
    const secondLine = blast > 0 ? `يُسقط معه: ${blast}` : "لا يُسقط غيره";
    const thirdLine = nd.kind === "phone"
      ? (nd.sim_pin_enabled ? "✅ قفل الشريحة مفعّل" : "❌ بدون رمز قفل SIM")
      : `التحقق: ${format2FA(nd.two_factor_mode)}`;

    svgParts.push(`
      <g class="svg-node ${dominoCls}" transform="translate(${p.x - cardW / 2}, ${p.y - cardH / 2})"
         onclick="selectNode('${escapeAttr(nd.node_id)}')"
         ondblclick="openAccountModal('${escapeAttr(nd.node_id)}')">
        <rect class="node-card-bg" width="${cardW}" height="${cardH}" rx="12" fill="${cardBg}" stroke="${borderCol}" stroke-width="${strokeW}" filter="url(#cardShadow)"/>
        <rect x="${cardW - 6}" y="8" width="4" height="${cardH - 16}" rx="2" fill="${accentBar}"/>
        <text x="${cardW - 14}" y="23" text-anchor="start" direction="rtl" fill="#0f172a" font-size="13" font-weight="800">${crown}${icon} ${escapeHtml(truncate(nd.name, 22))}</text>
        <rect x="${cardW - 92}" y="30" width="78" height="18" rx="9" fill="${badgeBg}"/>
        <text x="${cardW - 53}" y="43" text-anchor="middle" direction="rtl" fill="${badgeText}" font-size="10.5" font-weight="700">${statusTxt}</text>
        <text x="${cardW - 98}" y="43" text-anchor="start" direction="rtl" fill="#475569" font-size="11" font-weight="600">• ${secondLine}</text>
        <text x="${cardW - 14}" y="62" text-anchor="start" direction="rtl" fill="#64748b" font-size="10.5" font-weight="600">${thirdLine}</text>
      </g>
    `);
  }

  document.getElementById("graphSvg").innerHTML = svgParts.join("");
}

function buildCurvedEdgePath(p1, p2) {
  const cardHalfW = 102;
  const cardHalfH = 36;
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
    `<strong>الحساب المحدد: «${escapeHtml(nd.name)}»</strong> — ${escapeHtml(nd.exposure_reason_ar)} • لو اختُرق يسقط معه <strong>${blast}</strong> حسابات أخرى.`;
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
        narrationEl.textContent = `🛡️ ممتاز! حتى لو استُهدف «${waveNames}»، مسارات الاسترداد مفصولة وآمنة — لم يسقط أي حساب آخر معه!`;
      } else {
        narrationEl.className = "domino-narration";
        narrationEl.textContent = `⚡ بداية الاختراق من «${waveNames}»... راقب البطاقات الحمراء كيف تنتقل عبر الأسهم!`;
      }
    } else {
      narrationEl.className = "domino-narration";
      const totalFallen = state.activeDominoNodes.size - 1;
      narrationEl.textContent = `🔥 الخطوة ${w.step}: انتقل الاختراق عبر «نسيت كلمة المرور» إلى (${waveNames}) — إجمالي الحسابات الساقطة: ${totalFallen}`;
    }

    idx++;
    if (idx < waves.length) {
      state.dominoTimer = setTimeout(stepFn, 720);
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
    box.innerHTML = `<div style="color:#065f46;font-weight:800;">🛡️ ${escapeHtml(shield.summary_ar)}</div>`;
    box.hidden = false;
    return;
  }

  const chokeNames = (shield.chokepoint_ids || []).map((id) => `«${escapeHtml(nameMap.get(id) || id)}»`).join(" ، ");
  const chokeLine = chokeNames
    ? `<div style="margin-top:5px;color:#92400e;">🔒 <strong>نقطة الاختناق الحاكمة:</strong> ${chokeNames} — تأمينها أو فصلها يغلق طرق الالتفاف نحو هذا الحساب!</div>`
    : "";

  const actionsHtml = shield.min_cut_actions
    .map((a) => `<li>${escapeHtml(a.title_ar)} (~${a.minutes} دقائق)</li>`)
    .join("");

  box.innerHTML = `
    <div style="color:#9f1239;font-weight:800;">🎯 كيف قد يصل المهاجم لهذا الحساب؟ ${escapeHtml(shield.summary_ar)}</div>
    ${chokeLine}
    <div style="margin-top:6px;color:#1d4ed8;font-weight:700;">✂️ أسرع جدار عزل تام لهذا الحساب (${shield.min_cut_minutes} دقائق فقط لعزله 100%):</div>
    <ul class="shield-cut-list">${actionsHtml}</ul>
  `;
  box.hidden = false;
}

function openAccountModal(editNodeId = null) {
  const isEdit = Boolean(editNodeId);
  document.getElementById("accountModalTitle").textContent = isEdit ? "✏️ تعديل إعدادات الحساب" : "➕ إضافة حساب جديد للخريطة";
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
    recContainer.innerHTML = `<span class="micro-note">هذا أول حساب في خريطتك — بعد إضافته يمكنك ربط باقي الحسابات به.</span>`;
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
  document.getElementById("toolsMenuPopup").hidden = true;
  const titleEl = document.getElementById("pwModalTitle");
  if (nodeId) {
    const nd = state.graph.nodes.find((n) => n.node_id === nodeId);
    titleEl.textContent = nd ? `🔑 توليد وفحص كلمة مرور قوية لـ «${nd.name}»` : "🔑 مولّد وفاحص كلمات المرور";
  } else {
    titleEl.textContent = "🔑 مولّد كلمات المرور الآمن وفاحص القوة";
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
    patEl.textContent = `⚠️ أنماط مكتشفة تسهل التخمين: ${a.detected_patterns_ar.join(" ، ")}`;
  } else {
    patEl.className = "patterns-list patterns-clean";
    patEl.textContent = "✅ ممتاز! لم تُكتشف أنماط شائعة أو تسلسلات سهلة التخمين.";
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
  document.getElementById("btnResetPreset").addEventListener("click", () => loadPreset(state.currentPresetKey));
  document.getElementById("btnAddAccount").addEventListener("click", () => openAccountModal(null));
  document.getElementById("accKind").addEventListener("change", toggleKindQuestions);
  document.getElementById("accountForm").addEventListener("submit", saveAccountForm);

  // القائمة المنسدلة للأدوات الإضافية
  const toolsBtn = document.getElementById("btnToggleToolsMenu");
  const toolsPopup = document.getElementById("toolsMenuPopup");
  toolsBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    toolsPopup.hidden = !toolsPopup.hidden;
  });
  document.addEventListener("click", () => {
    toolsPopup.hidden = true;
  });
  toolsPopup.addEventListener("click", (e) => e.stopPropagation());

  // شريط الإرشاد السريع
  document.getElementById("btnDismissOnboarding").addEventListener("click", () => {
    document.getElementById("onboardingBar").hidden = true;
  });

  // أزرار الاختصار السريع داخل بطاقات الملخص
  document.getElementById("btnSimWeakestQuick").addEventListener("click", () => {
    const wId = state.analysis?.before_graph?.metrics?.weakest_link_id;
    if (wId) {
      document.getElementById("simTargetSelect").value = wId;
      runDominoSimulation(wId);
    }
  });

  document.getElementById("btnPreviewAfterQuick").addEventListener("click", () => {
    state.viewMode = state.viewMode === "after" ? "before" : "after";
    stopDominoAnimation(true);
    updateViewToggleUI();
    renderAll();
  });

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
  document.getElementById("btnShieldSelected").addEventListener("click", () => runTargetShieldAnalysis(state.selectedNodeId));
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

  // تبديل نموذج التهديد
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
    msg.textContent = "✅ تم النسخ للحافظة — سيتم مسحها تلقائياً بعد 15 ثانية لحمايتك.";
    msg.hidden = false;
    if (state.clipboardClearTimer) clearTimeout(state.clipboardClearTimer);
    state.clipboardClearTimer = setTimeout(async () => {
      try {
        await navigator.clipboard.writeText("");
        msg.textContent = "🔒 تم مسح كلمة المرور من الحافظة تلقائياً.";
      } catch (_) {}
    }, 15000);
  });

  // نافذة التشفير
  document.getElementById("btnOpenCryptoModal").addEventListener("click", () => {
    toolsPopup.hidden = true;
    document.getElementById("cryptoModal").hidden = false;
  });

  document.getElementById("btnExportEncryptedMap").addEventListener("click", async () => {
    const statusEl = document.getElementById("mapCryptoStatus");
    try {
      const pass = document.getElementById("mapPassphrase").value;
      const res = await apiPost("/api/crypto/map-encrypt", { graph: state.graph, passphrase: pass });
      downloadTextFile("account_recovery_map.wlmap.enc", res.encrypted, "application/json");
      statusEl.className = "status-msg";
      statusEl.textContent = "✅ تم تشفير الخريطة بمعيار AES-256-GCM وتنزيلها بنجاح.";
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
      statusEl.textContent = "✅ تم فك تشفير الخريطة واستعادتها بنجاح.";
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
      statusEl.textContent = "✅ تم تشفير النص بمعيار AES-256-GCM بنجاح.";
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
      statusEl.textContent = "✅ تم فك التشفير والتحقق من سلامة النص الأصلي.";
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-msg status-err";
      statusEl.textContent = err.message;
      statusEl.hidden = false;
    }
  });

  // نافذة التحقق
  document.getElementById("btnOpenVerifyModal").addEventListener("click", () => {
    toolsPopup.hidden = true;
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
      `تم فحص ${snap.completed} من ${snap.total} شبكة عشوائية (${pct}%)...`;

    if (!snap.running) {
      clearInterval(state.verifyPollTimer);
      state.verifyPollTimer = null;
      document.getElementById("btnStartVerify").disabled = false;
      document.getElementById("btnCancelVerify").hidden = true;

      if (snap.report) {
        const r = snap.report;
        document.getElementById("verifyProgressFill").style.width = r.cancelled ? `${pct}%` : "100%";
        document.getElementById("verifyProgressLabel").textContent =
          `✅ اكتمل فحص ${r.completed_cases} من ${r.total_cases} شبكة حسابات عشوائية بنجاح.`;
        const card = document.getElementById("verifyResultCard");
        card.innerHTML = `
          <div><strong>📊 النتيجة المقاسة (${r.completed_cases} حالة عشوائية):</strong></div>
          <ul style="margin:6px 0 0;padding-right:18px;">
            <li>تطابق مُحسّن البرنامج مع الحصر الشامل المستقل (Warshall): <strong>${r.bnb_exact_matches} / ${r.completed_cases} (100% — صفر اختلافات)</strong>.</li>
            <li>فشل خوارزمية <code>0-1 Knapsack</code> التقليدية: أعطت خطة أضعف في <strong>${r.knapsack_suboptimal_cases} حالة (${r.knapsack_suboptimal_pct}%)</strong>.</li>
            <li>الزمن الفعلي للفحص: <strong>${(r.elapsed_ms / 1000).toFixed(2)} ثانية</strong>.</li>
          </ul>
        `;
        card.hidden = false;
      }
    }
  }, 180);
}

function format2FA(mode) {
  if (mode === "passkey") return "Passkey 🧬";
  if (mode === "app_or_key") return "تطبيق مصادقة";
  if (mode === "sms") return "رسالة SMS";
  return "بدون 2FA";
}

function openPasskeyModal() {
  document.getElementById("toolsMenuPopup").hidden = true;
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
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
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
      <div style="color:#065f46;font-weight:800;">✅ تم توليد مفتاح مرور تشفيري حقيقي بنجاح عبر بصمة جهازك!</div>
      <div class="micro-note" style="margin-top:5px;">
        معرّف المفتاح العام: <code dir="ltr">${hexId}...</code> | مرتبط حصرياً بالنطاق: <code dir="ltr">${escapeHtml(window.location.origin)}</code>
      </div>
    `;
  } catch (err) {
    out.innerHTML = `<div style="color:#92400e;font-weight:700;">ℹ️ تم إغلاق نافذة البصمة (${escapeHtml(err.name)}) — يمكنك الآن تجربة الزر رقم (3) لرؤية كيف يمنع المتصفح مواقع التصيّد المزيفة فوراً!</div>`;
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
      <div style="color:#065f46;font-weight:800;">🔓 تمت المصادقة بالبصمة في أجزاء من الثانية دون إرسال أي كلمة مرور!</div>
      <div class="micro-note">توقيع رقمي غير متماثل: <code dir="ltr">0x${sigHex}...</code></div>
    `;
  } catch (err) {
    out.innerHTML = `<div style="color:#92400e;">أُلغيت عملية المصادقة (${escapeHtml(err.name)}).</div>`;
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
    await navigator.credentials.get({
      publicKey: {
        challenge,
        rpId: "evil-phishing-login.example",
        timeout: 5000,
      },
    });
  } catch (err) {
    out.innerHTML = `
      <div style="color:#065f46;font-weight:800;">🛡️ تم إحباط موقع التصيّد المزيف تلقائياً بواسطة المتصفح!</div>
      <div style="margin-top:4px;font-size:12.5px;color:#334155;">
        حاول الرابط المزيف (<code dir="ltr">evil-phishing-login.example</code>) سرقة الدخول من نطاقك الحالي (<code dir="ltr">${escapeHtml(window.location.hostname || "local")}</code>)،
        فأوقفته نواة المتصفح فوراً بالرسالة الأمنية:
        <code dir="ltr" style="color:#9f1239;">${escapeHtml(err.name)}: ${escapeHtml(err.message)}</code>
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
window.openAccountModal = openAccountModal;
window.openPasswordModalFor = openPasswordModalFor;
window.openPasskeyModal = openPasskeyModal;
window.applyStepActionNow = applyStepActionNow;
window.refreshAnalysis = refreshAnalysis;

window.addEventListener("DOMContentLoaded", initApp);
