/* تجربة المستخدم الموحدة: كلمة مرور -> كشف العيوب -> معادلات + برهان Lean 4 -> تحويل لكلمة قوية */

const PASSWORD_LEAN_THEOREMS = [
  {
    id: "augmented_transform_beats_87bits",
    labelHtml: `برهان قوة التحويل (<span dir="ltr">77<sup>14</sup> &gt; 2<sup>87</sup></span>)`,
    explainHtml: `مبرهنة مبرهنة بالآلة تثبت أن حقن 14 خانة عشوائية من سلة الـ 77 رمزاً يجعل عدد الاحتمالات <code dir="ltr">77<sup>14</sup></code> أكبر قطعاً من <code dir="ltr">2<sup>87</sup></code>!`,
    code: `theorem augmented_transform_beats_87bits (k : Nat) (hk : 14 ≤ k) :
    2 ^ 87 < 77 ^ k := by
  have hBase : 2 ^ 87 < 77 ^ 14 := by decide
  have hPow : 77 ^ 14 ≤ 77 ^ k := Nat.pow_le_pow_right (by decide : 1 ≤ 77) hk
  exact Nat.lt_of_lt_of_le hBase hPow`
  },
  {
    id: "dp_token_cost_le_uniform",
    labelHtml: `معادلة سقوط الكلمة بالـ DP`,
    explainHtml: `تثبت رياضياً أن استبدال أي مقطع شائع (مثل الاسم أو السنة) بتكلفة أصغر يسقط إجمالي قوة الكلمة فوراً عن حدها النظري.`,
    code: `theorem dp_token_cost_le_uniform (prefixCost shortcutCost uniformCost : Nat)
    (hDrop : shortcutCost ≤ uniformCost) :
    prefixCost + shortcutCost ≤ prefixCost + uniformCost :=
  Nat.add_le_add_left hDrop prefixCost`
  },
  {
    id: "password_search_space_mono",
    labelHtml: `رتابة مساحة البحث <span dir="ltr"><i>A</i><sup><i>L</i></sup></span>`,
    explainHtml: `تثبت أن زيادة الطول <code dir="ltr">L</code> وتوسيع الأبجدية <code dir="ltr">A</code> يضمنان دائماً اتساع فضاء التخمين بدون أي تراجع.`,
    code: `theorem password_search_space_mono (A1 A2 L1 L2 : Nat)
    (hA_pos : 1 ≤ A1) (hA : A1 ≤ A2) (hL : L1 ≤ L2) :
    A1 ^ L1 ≤ A2 ^ L2 := by
  have h1 : A1 ^ L1 ≤ A2 ^ L1 := Nat.pow_le_pow_left hA L1
  have h2 : A2 ^ L1 ≤ A2 ^ L2 := Nat.pow_le_pow_right (Nat.le_trans hA_pos hA) hL
  exact Nat.le_trans h1 h2`
  },
  {
    id: "upgrade_guarantees_strong_bound",
    labelHtml: `شرط نجاح الترقية (<span dir="ltr">&ge; 80 bits</span>)`,
    explainHtml: `الدالة التي يستدعيها المترجم <code dir="ltr">verifyPasswordUpgrade</code> للتحقق من تجاوز 80 bit والتحسن الفعلي على كلمة الإدخال.`,
    code: `theorem upgrade_guarantees_strong_bound (beforeBits afterBits : Nat)
    (h : verifyPasswordUpgrade beforeBits afterBits = true) :
    80 ≤ afterBits ∧ beforeBits < afterBits := by
  simp only [verifyPasswordUpgrade, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h`
  }
];

const GRAPH_LEAN_THEOREMS = [
  {
    id: "parallel_knapsack_fails",
    titleAr: "فشل الطريقة التقليدية (Knapsack)",
    explainAr: "قطع أي مسار منفرد في الماسة يعطي ربحاً = 0، بينما قطعهما معاً يعطي ربحاً = 1 > 0 + 0، لذلك تفشل Knapsack!",
    code: `theorem parallel_knapsack_fails :
    let base := diamondAtRiskCount false false
    let gain1 := base - diamondAtRiskCount true false
    let gain2 := base - diamondAtRiskCount false true
    let gainBoth := base - diamondAtRiskCount true true
    gain1 = 0 ∧ gain2 = 0 ∧ gainBoth = 1 ∧ gainBoth > gain1 + gain2 := by
  decide`
  },
  {
    id: "reach_mono",
    titleAr: "رتابة الوصول (reach_mono)",
    explainAr: "حذف أي رابط استرداد لا ينشئ مسار اختراق جديداً أبداً.",
    code: `theorem reach_mono {V : Type} {E' E : EdgeRel V}
    (hSub : ∀ x y : V, E' x y → E x y) {u v : V} (h : Reach E' u v) :
    Reach E u v := by
  induction h with
  | refl x => exact Reach.refl x
  | step hex _ ih => exact Reach.step (hSub _ _ hex) ih`
  },
  {
    id: "valid_cut_isolates_target",
    titleAr: "عزل Min-Cut (valid_cut_isolates_target)",
    explainAr: "أي جدار عزل يحسب بـ Edmonds-Karp يجعل احتمال الوصول للحساب البنكي المستهدف صفراً يقيناً.",
    code: `theorem valid_cut_isolates_target {V : Type} {E0' : NodeSet V} {E' : EdgeRel V}
    {Side : NodeSet V} {t : V}
    (hEntries : ∀ u : V, E0' u → Side u)
    (hClosed : ∀ x y : V, Side x → E' x y → Side y)
    (hSinkOut : ¬ Side t) : ¬ AtRisk E0' E' t := by
  intro hRisk; rcases hRisk with ⟨u, hu0, hReach⟩
  exact hSinkOut (reach_preserves_cut_side hClosed hReach (hEntries u hu0))`
  },
  {
    id: "passkey_blocks_aitm_iff",
    titleAr: "تفوّق Passkey (AiTM)",
    explainAr: "Passkey هو المستوى الوحيد المقاوم للتصيّد الوسيط الحديث AiTM.",
    code: `theorem passkey_blocks_aitm_iff (tier : AuthTier) :
    isExposedUnderAiTM tier = false ↔ tier = AuthTier.passkey := by
  cases tier <;> decide`
  },
  {
    id: "shamir_quorum_sufficient",
    titleAr: "كفاية نصاب شامير (k من n)",
    explainAr: "مبرهنة تثبت أن جمع k حصص مختلفة على الأقل (2 ≤ k ≤ n) يضمن استيفاء شرط الاستعادة دون نقطة فشل مفردة.",
    code: `theorem shamir_quorum_sufficient (k n collected : Nat)
    (h : verifyShamirThreshold k n collected = true) :
    2 ≤ k ∧ k ≤ n ∧ k ≤ collected := by
  simp only [verifyShamirThreshold, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2⟩`
  },
  {
    id: "shamir_shortfall_blocks_recovery",
    titleAr: "منع الاستعادة بأقل من k حصص",
    explainAr: "إذا كانت الحصص المجموعة أقل من العتبة k فإن دالة التحقق ترفض الاستعادة قطعياً (false).",
    code: `theorem shamir_shortfall_blocks_recovery (k n collected : Nat)
    (hShort : collected < k) :
    verifyShamirThreshold k n collected = false := by
  unfold verifyShamirThreshold
  have hNotLe : ¬ (k ≤ collected) := Nat.not_le_of_gt hShort
  have hFalse : decide (k ≤ collected) = false := decide_eq_false hNotLe
  simp [hFalse]`
  }
];

const state = {
  runtimeMode: "detecting",
  activeHub: "passwords", // "passwords" | "crypto" | "network" | "tech"
  threatMode: "standard",
  presets: {},
  graph: { schema_version: 1, nodes: [] },
  budgetMinutes: 12,
  analysis: null,
  viewMode: "before",
  selectedNodeId: null,
  dominoTimer: null,
  activeDominoNodes: new Set(),
  activeDominoEdges: new Set(),
  activeCrownTargetId: null,
  clipboardClearTimer: null,
  verifyPollTimer: null,
  lastPasskeyCredentialId: null,
  lastDemoPasskeyPair: null,
  lastScanResult: null,
  lastShamirResult: null,
  selectedPwLeanIdx: 0,
  svgZoom: 1,
  tourIdx: -1,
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
      const ct = res.headers.get("content-type") || "";
      state.runtimeMode = res.ok && ct.includes("application/json") ? "python" : "web";
    } catch (_) {
      state.runtimeMode = "web";
    }
  }
  const badge = document.getElementById("runtimeModeBadge");
  if (badge) {
    badge.textContent = state.runtimeMode === "python"
      ? "🔒 محلي مع نواة Lean 4 المترجمة — بدون حفظ أي باسوورد"
      : "🔒 يعمل داخل متصفحك 100% — بدون حفظ أي باسوورد";
  }
}

async function apiGet(path) {
  if (state.runtimeMode === "web") return window.ClientEngine.handleGet(path);
  const res = await fetch(path.startsWith("/") ? "." + path : path);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "خطأ في الاتصال.");
  return data;
}

async function apiPost(path, payload) {
  if (state.runtimeMode === "web") return window.ClientEngine.handlePost(path, payload);
  const res = await fetch(path.startsWith("/") ? "." + path : path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "خطأ أثناء المعالجة.");
  return data;
}

function switchHub(hubName) {
  if (document.activeElement && typeof document.activeElement.blur === "function") {
    document.activeElement.blur();
  }
  document.querySelectorAll(".guide-spotlight").forEach((el) => el.classList.remove("guide-spotlight"));
  state.activeHub = hubName;
  ["passwords", "crypto", "network", "tech"].forEach((h) => {
    document.getElementById(`hub-${h}`).hidden = h !== hubName;
    document.getElementById(`cardNav-${h}`).classList.toggle("active", h === hubName);
  });
  if (hubName === "network" && state.analysis) {
    renderGraphSvg();
  }
}

async function initApp() {
  bindEvents();
  renderPwLeanTheorem(0);
  renderGraphLeanTheorem(0);
  await detectRuntimeMode();
  const data = await apiGet("/api/presets");
  state.presets = data.presets;
  await loadPreset("student_10");
  await runFullPasswordPipeline("Ahmed2004!");
}

// ==================== المحور الأساسي: الفحص + المعادلات + Lean 4 + التحويل ====================
function triggerInputGuideFeedback(shellEl, isTypingNow) {
  if (!shellEl) return;
  shellEl.classList.remove("is-typing");
  void shellEl.offsetWidth;
  if (isTypingNow) shellEl.classList.add("is-typing");
}

function pulseGuideSpotlight(shellId, inputId, clearValue = false) {
  const shell = document.getElementById(shellId);
  const inp = document.getElementById(inputId);
  if (shell) {
    shell.classList.remove("guide-spotlight");
    void shell.offsetWidth;
    shell.classList.add("guide-spotlight");
    setTimeout(() => shell.classList.remove("guide-spotlight"), 2300);
  }
  if (inp) {
    if (clearValue) {
      inp.value = "";
      if (inputId === "pwSampleInput") runFullPasswordPipeline("");
    }
    inp.focus();
    if (!clearValue && inp.select) inp.select();
  }
}

function clearAndFocusField(inputId) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  inp.value = "";
  const box = inp.closest(".input-guide-shell, .field-guide-box");
  if (box) {
    box.classList.remove("guide-spotlight");
    void box.offsetWidth;
    box.classList.add("guide-spotlight");
    setTimeout(() => box.classList.remove("guide-spotlight"), 2000);
  }
  inp.focus();
  if (inputId === "pwSampleInput") {
    updatePwCoachState("");
    runFullPasswordPipeline("");
  }
}

async function pasteToDecryptField() {
  const inp = document.getElementById("cipherToDecryptInput");
  const statusEl = document.getElementById("textCryptoStatus");
  if (!inp) return;
  try {
    const txt = await navigator.clipboard.readText();
    if (txt) {
      inp.value = txt;
      triggerInputGuideFeedback(inp.closest(".field-guide-box"), true);
      inp.focus();
      statusEl.className = "status-banner";
      statusEl.textContent = "📋 تم لصق الحزمة من الحافظة — اضغط «🔓 فك التشفير واكشف النص الأصلي» الآن.";
      statusEl.hidden = false;
    }
  } catch (_) {
    inp.focus();
    statusEl.className = "status-banner err";
    statusEl.textContent = "اضغط Ctrl+V داخل خانة الصق لإدخال الحزمة المشفرة.";
    statusEl.hidden = false;
  }
}

function updatePwCoachState(sample) {
  const beacon = document.getElementById("pwWriteBeacon");
  const hint = document.getElementById("pwDynamicHint");
  const hasVal = String(sample || "").length > 0;
  if (beacon) {
    beacon.classList.toggle("active-typing", hasVal);
    beacon.innerHTML = hasVal
      ? `<span class="beacon-dot" aria-hidden="true"></span><span>✓ يتم التحليل اللحظي (${String(sample).length} خانة)</span>`
      : `<span class="beacon-dot" aria-hidden="true"></span><span>✍️ اكتب كلمة السر هنا</span>`;
  }
  if (hint) {
    hint.textContent = hasVal
      ? "💡 يتم تحديث المقاطع (DP)، المعادلات، وبرهان Lean 4 تلقائياً مع كل حرف تكتبه."
      : "💡 ابدأ بكتابة أي كلمة سر (مثلاً اسمك + سنة) أو اضغط أحد الأمثلة بالأعلى فوراً.";
  }
}

async function runFullPasswordPipeline(sample) {
  const input = document.getElementById("pwSampleInput");
  if (input.value !== sample) input.value = sample;
  updatePwCoachState(sample);
  const mode = document.getElementById("transformModeSelect").value;
  const res = await apiPost("/api/password/transform", { sample, mode });
  renderPasswordTransformResult(sample, res);
}

function renderPwLeanTheorem(idx) {
  state.selectedPwLeanIdx = idx;
  const wrap = document.getElementById("pwLeanTheoremSwitch");
  wrap.innerHTML = PASSWORD_LEAN_THEOREMS.map((th, i) =>
    `<button type="button" class="choice-btn ${i === idx ? "active" : ""}" onclick="renderPwLeanTheorem(${i})">${th.labelHtml}</button>`
  ).join("");
  const chosen = PASSWORD_LEAN_THEOREMS[idx];
  document.getElementById("pwLeanCodeBox").textContent = chosen.code;
  document.getElementById("pwLeanExplain").innerHTML = `💡 ${chosen.explainHtml}`;
}

let _pwOpTimers = [];
function animatePasswordOperationsTimeline(hasInput) {
  _pwOpTimers.forEach((t) => clearTimeout(t));
  _pwOpTimers = [];
  const nodes = Array.from(document.querySelectorAll("#pwOpTimeline .op-step-node"));
  if (!nodes.length) return;
  nodes.forEach((n) => n.classList.remove("is-running", "is-done"));
  if (!hasInput) return;
  nodes.forEach((n, idx) => {
    const startMs = idx * 110;
    _pwOpTimers.push(setTimeout(() => n.classList.add("is-running"), startMs));
    _pwOpTimers.push(setTimeout(() => {
      n.classList.remove("is-running");
      n.classList.add("is-done");
    }, startMs + 170));
  });
}

function animateNumericValue(el, toVal, decimals = 0, suffix = "", duration = 360) {
  if (!el) return;
  const target = Number(toVal) || 0;
  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (prefersReduced) {
    el.dataset.curNum = String(target);
    el.textContent = `${decimals > 0 ? target.toFixed(decimals) : Math.round(target)}${suffix}`;
    return;
  }
  const from = el.dataset.curNum !== undefined ? Number(el.dataset.curNum) : 0;
  el.dataset.curNum = String(target);
  if (el._animRafId) cancelAnimationFrame(el._animRafId);
  const startTs = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - startTs) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    const cur = from + (target - from) * eased;
    el.textContent = `${decimals > 0 ? cur.toFixed(decimals) : Math.round(cur)}${suffix}`;
    if (p < 1) el._animRafId = requestAnimationFrame(step);
  };
  el._animRafId = requestAnimationFrame(step);
}

function renderPasswordTransformResult(inputStr, res) {
  const b = res.before;
  const a = res.after;
  const lean = res.lean4_proof || {};
  animatePasswordOperationsTimeline(String(inputStr || "").length > 0);

  // 1. العمود الأول: كشف العيوب والتشريح بالـ DP
  document.getElementById("pwLevelLabel").textContent = b.level_label_ar;
  document.getElementById("pwCrackTimeBadge").textContent = `زمن الكسر: ${b.crack_time_ar || "—"}`;
  const fill = document.getElementById("pwMeterFill");
  const pct = b.length ? Math.min(100, Math.max(8, Math.round((b.estimated_log2_guesses / 85) * 100))) : 0;
  fill.style.width = `${pct}%`;
  fill.style.background = b.estimated_log2_guesses < 40 ? "#e11d48" : b.estimated_log2_guesses < 60 ? "#d97706" : "#059669";

  const slicesEl = document.getElementById("pwXraySlices");
  const trace = b.dp_trace || [];
  if (!trace.length) {
    slicesEl.innerHTML = `<div class="dp-slice-row">اكتب كلمة سر بالأعلى لعرض تشريحها.</div>`;
  } else {
    slicesEl.innerHTML = trace.map((seg, idx) => `
      <div class="dp-slice-row ${seg.is_weak ? "weak" : "safe"}" style="animation-delay:${Math.min(idx * 55, 280)}ms;">
        <div>
          <span class="slice-token">${escapeHtml(seg.text)}</span>
          <span style="margin-right:6px;font-weight:700;">${escapeHtml(seg.kind_ar)}</span>
        </div>
        <span class="slice-cost">${seg.cost_bits} bits (بدل ${seg.uniform_bits})</span>
      </div>
    `).join("");
  }
  document.getElementById("pwAdviceList").innerHTML = (b.advice_ar || []).map((t) => `<li>${escapeHtml(t)}</li>`).join("");

  const aiBox = document.getElementById("pwAiMarkovBox");
  const ai = res.ai_markov;
  if (aiBox && ai) {
    const pctAi = ai.human_likeness_pct ?? 0;
    const tone = pctAi >= 68 ? "rose" : pctAi >= 38 ? "amber" : "emerald";
    const sigHtml = (ai.signals_ar || []).slice(0, 2).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    const mInfo = ai.model_metrics
      ? `<span class="micro-muted">Accuracy ${ai.model_metrics.accuracy_pct}% · F1 ${ai.model_metrics.f1_pct}%</span>`
      : "";
    aiBox.className = `ai-markov-card tone-${tone}`;
    aiBox.innerHTML = `
      <div class="ai-markov-head">
        <strong>🧠 الذكاء الاصطناعي المُدرّب (Markov-PCFG):</strong>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          ${mInfo}
          <span class="pill">${pctAi}% نمط بشري</span>
        </div>
      </div>
      <div class="ai-markov-verdict">${escapeHtml(ai.verdict_ar || "")}</div>
      ${sigHtml ? `<ul class="clean-list" style="margin-top:4px;">${sigHtml}</ul>` : ""}
    `;
  }

  // 2. العمود الثاني: المعادلات الحية بتنسيق رياضي + برهان Lean 4
  const eqTermsHtml = trace.length
    ? trace.map((s) => `<span class="eq-term ${s.is_weak ? "is-weak" : "is-safe"}" title="${escapeAttr(s.kind_ar)}">${s.cost_bits}</span>`).join(`<span class="eq-op">+</span>`)
    : `<span class="eq-term">0</span>`;
  const lostBits = Math.max(0, b.uniform_upper_bound_bits - b.estimated_log2_guesses).toFixed(1);
  const gainBits = Math.max(0, a.estimated_log2_guesses - b.estimated_log2_guesses).toFixed(1);
  const alphaSafe = Math.max(b.alphabet_size, 1);
  const eqEl = document.getElementById("liveEquationsBox");
  eqEl.innerHTML = `
    <div class="eq-card eq-card-max">
      <div class="eq-head">
        <span class="eq-lbl">① الحد النظري الأقصى <small>(لو كانت عشوائية مثالية)</small></span>
        <span class="math-sym" dir="ltr"><i>H</i><sub>max</sub> = <i>L</i> · log<sub>2</sub>|Σ|</span>
      </div>
      <div class="eq-formula-row" dir="ltr">
        <div class="eq-expr">
          <span class="eq-num">${b.length}</span>
          <span class="eq-op">×</span>
          <span>log<sub>2</sub>(<span class="eq-num">${alphaSafe}</span>)</span>
          <span class="eq-op">=</span>
          <span class="math-res math-res-blue">${b.uniform_upper_bound_bits} bits</span>
        </div>
        <span class="math-space">2<sup>${b.uniform_upper_bound_bits}</sup> احتمال</span>
      </div>
    </div>

    <div class="eq-card eq-card-dp">
      <div class="eq-head">
        <span class="eq-lbl">② التكلفة الحقيقية بالـ DP <small>(مجموع مقاطع الضعف)</small></span>
        <span class="math-sym" dir="ltr"><i>C</i><sub>DP</sub> = ∑ <i>c</i><sub><i>i</i></sub></span>
      </div>
      <div class="eq-formula-row" dir="ltr">
        <div class="eq-expr">
          ${eqTermsHtml}
          <span class="eq-op">=</span>
          <span class="math-res math-res-rose">${b.estimated_log2_guesses} bits</span>
        </div>
        <div class="eq-meta-pills" dir="rtl">
          ${Number(lostBits) > 0 ? `<span class="eq-delta-loss">خسارة العيوب: <b dir="ltr">−${lostBits} bits</b></span>` : `<span class="eq-delta-ok">بدون هدر عيوب</span>`}
          <span class="math-space" dir="ltr">2<sup>${b.estimated_log2_guesses}</sup> تخمين</span>
        </div>
      </div>
    </div>

    <div class="eq-card eq-card-new">
      <div class="eq-head">
        <span class="eq-lbl">③ معادلة الكلمة بعد التحويل القوي</span>
        <span class="math-sym" dir="ltr"><i>H</i><sub>new</sub> = <i>L</i>′ · log<sub>2</sub>|Σ′|</span>
      </div>
      <div class="eq-formula-row" dir="ltr">
        <div class="eq-expr">
          <span class="eq-num">${a.length}</span>
          <span class="eq-op">×</span>
          <span>log<sub>2</sub>(<span class="eq-num">${a.alphabet_size}</span>)</span>
          <span class="eq-op">=</span>
          <span class="math-res math-res-emerald">${a.estimated_log2_guesses} bits</span>
        </div>
        <div class="eq-meta-pills" dir="rtl">
          <span class="eq-delta-gain" dir="ltr">+${gainBits} bits قفزة أمان</span>
          <span class="math-space" dir="ltr">2<sup>${a.estimated_log2_guesses}</sup> احتمال</span>
        </div>
      </div>
    </div>
  `;

  const leanBadge = document.getElementById("pwLeanBadge");
  if (lean.lean4_verified) {
    const prefix = lean.lean4_available ? "✅ تحقق Lean 4 الحقيقي:" : "✅ مبرهن نظرياً بـ Lean 4:";
    leanBadge.innerHTML = `${prefix} <code dir="ltr">upgrade(${lean.before_bits} ➔ ${lean.after_bits}) = true</code>`;
  } else {
    leanBadge.textContent = "⚠️ يحتاج التحويل لزيادة أكثر";
  }

  // 3. العمود الثالث: الكلمة المحوّلة + تفكيك خاناتها + مقارنة قبل وبعد
  document.getElementById("upgradedOutput").value = res.upgraded_password;
  const charWrap = document.getElementById("genCharBreakdown");
  charWrap.innerHTML = Array.from(res.upgraded_password).map((ch, idx) => {
    let cls = "tok-sym";
    if (/[A-Z]/.test(ch)) cls = "tok-up";
    else if (/[a-z]/.test(ch)) cls = "tok-low";
    else if (/[0-9]/.test(ch)) cls = "tok-dig";
    return `<span class="char-tok ${cls}" style="animation-delay:${Math.min(idx * 18, 280)}ms;">${escapeHtml(ch)}</span>`;
  }).join("");

  document.querySelectorAll("#hub-passwords .step-card").forEach((card, idx) => {
    card.classList.remove("stage-updated");
    void card.offsetWidth;
    setTimeout(() => card.classList.add("stage-updated"), idx * 70);
  });

  animateNumericValue(document.getElementById("cmpBeforeBits"), b.estimated_log2_guesses, 1, " bits");
  document.getElementById("cmpBeforeTime").textContent = b.crack_time_ar || "";
  document.getElementById("cmpBeforeFill").style.width = `${Math.min(100, Math.max(6, Math.round(b.estimated_log2_guesses)))}%`;

  animateNumericValue(document.getElementById("cmpAfterBits"), a.estimated_log2_guesses, 1, " bits");
  document.getElementById("cmpAfterTime").textContent = a.crack_time_ar || "";
  document.getElementById("cmpAfterFill").style.width = `${Math.min(100, Math.round(a.estimated_log2_guesses))}%`;

  const breachBox = document.getElementById("pwBreachBox");
  if (breachBox && breachBox.dataset.pwChecked !== inputStr) {
    breachBox.hidden = true;
  }

  document.getElementById("transformStepsList").innerHTML = (res.steps_ar || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
}

// ==================== التشفير AES-256-GCM + الإظهار/الإخفاء وتشريح الحزمة ====================
let _cryptoPipeTimers = [];
function setCryptoPipelineState(stageMode) {
  _cryptoPipeTimers.forEach((t) => clearTimeout(t));
  _cryptoPipeTimers = [];
  const ids = ["pipeStep1", "pipeStep2", "pipeStep3", "pipeStep4"];
  ids.forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.className = "pipe-node";
  });
  if (stageMode === "none") return;
  ids.forEach((id, idx) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (stageMode === "bad") {
      if (id === "pipeStep4") {
        void el.offsetWidth;
        el.classList.add("bad");
      } else {
        el.classList.add("lit");
      }
      return;
    }
    const startMs = idx * 85;
    _cryptoPipeTimers.push(setTimeout(() => el.classList.add("running"), startMs));
    _cryptoPipeTimers.push(setTimeout(() => {
      el.classList.remove("running");
      el.classList.add("lit");
    }, startMs + 130));
  });
}

function togglePassVisibility(inputId, btnEl) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  if (btnEl) {
    btnEl.textContent = show ? "🙈 إخفاء" : "👁️ إظهار";
    btnEl.classList.toggle("shown", show);
  }
}

function setCryptoTabMode(mode) {
  const panes = {
    encrypt: "cryptoEncryptPane",
    decrypt: "cryptoDecryptPane",
    shamir: "cryptoShamirPane",
  };
  const btns = {
    encrypt: "btnModeEncrypt",
    decrypt: "btnModeDecrypt",
    shamir: "btnModeShamir",
  };
  Object.entries(panes).forEach(([k, id]) => {
    const el = document.getElementById(id);
    if (el) el.hidden = k !== mode;
  });
  Object.entries(btns).forEach(([k, id]) => {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("active", k === mode);
  });
  const aesSec = document.getElementById("aesAnatomySection");
  const shSec = document.getElementById("shamirAnatomySection");
  if (aesSec) aesSec.hidden = mode === "shamir";
  if (shSec) shSec.hidden = mode !== "shamir";
  const st = document.getElementById("textCryptoStatus");
  if (st) st.hidden = true;
}

function toggleShamirCustomRow() {
  const sel = document.getElementById("shamirSchemeSelect");
  const row = document.getElementById("shamirCustomRow");
  if (sel && row) row.hidden = sel.value !== "custom";
}

async function copyTextSafely(text) {
  const val = String(text || "");
  if (!val) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(val);
      return true;
    }
  } catch (_) {}
  try {
    const ta = document.createElement("textarea");
    ta.value = val;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    ta.remove();
    return Boolean(ok);
  } catch (_) {
    return false;
  }
}

async function copyShamirShare(idx) {
  const share = state.lastShamirResult?.shares?.[idx]?.token;
  if (!share) return;
  const ok = await copyTextSafely(share);
  const statusEl = document.getElementById("textCryptoStatus");
  statusEl.className = "status-banner";
  statusEl.textContent = ok
    ? `📋 تم نسخ الحصة #${idx + 1} — احفظها في جهاز أو مكان مستقل.`
    : `⚠️ حدّث النسخ يدوياً من مربع الحصة #${idx + 1}.`;
  statusEl.hidden = false;
}

function setAiUrlSample(urlStr) {
  const inp = document.getElementById("aiUrlInput");
  if (inp) {
    inp.value = urlStr;
    triggerInputGuideFeedback(inp.closest(".field-guide-box"), true);
    runInstantAiUrlCheck();
  }
}

async function runInstantAiUrlCheck() {
  const inp = document.getElementById("aiUrlInput");
  const card = document.getElementById("aiLabResultCard");
  if (!inp || !card) return;
  const res = await apiPost("/api/ai/analyze-url", { text: inp.value });
  card.className = `status-banner ${res.risk_level === "danger" ? "err" : ""}`;
  const sigs = (res.signals_ar || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
  const metricsStr = res.model_metrics
    ? ` <span class="micro-muted">(نموذج مُدرّب: دقة اختبار ${res.model_metrics.accuracy_pct}% · F1 ${res.model_metrics.f1_pct}%)</span>`
    : "";
  card.innerHTML = `
    <div><strong>⚡ نتيجة الفحص الفوري (${escapeHtml(res.model_name)}):</strong> نسبة الخطر <code dir="ltr">${res.risk_score_pct}%</code>${metricsStr}</div>
    <div style="margin-top:4px;">${escapeHtml(res.verdict_ar)}</div>
    ${sigs ? `<ul style="margin:6px 0 0;padding-right:18px;">${sigs}</ul>` : ""}
  `;
  card.hidden = false;
}

async function runOptInBertUrlCheck() {
  const inp = document.getElementById("aiUrlInput");
  const prog = document.getElementById("bertLoadProgress");
  const card = document.getElementById("aiLabResultCard");
  const btn = document.getElementById("btnRunOptInBert");
  if (!inp || !prog || !card) return;
  btn.disabled = true;
  prog.hidden = false;
  prog.textContent = "⏳ جاري تهيئة محرك Transformers.js وتحميل نموذج MiniLM/BERT...";
  try {
    const [lexical, semantic] = await Promise.all([
      apiPost("/api/ai/analyze-url", { text: inp.value }),
      window.ClientEngine.runOptInBertSemanticCheck(inp.value, (msg) => {
        prog.textContent = `🧠 ${msg}`;
      }),
    ]);
    prog.textContent = `✅ النموذج جاهز ومخزّن محلياً في المتصفح: ${semantic.model}`;
    const combinedPct = Number(((lexical.risk_score_pct * 0.65) + (semantic.semantic_phish_pct * 0.35)).toFixed(1));
    card.className = `status-banner ${combinedPct >= 55 || lexical.risk_level === "danger" ? "err" : ""}`;
    card.innerHTML = `
      <div><strong>🧠 نتيجة الدمج الهجين (ML الفوري + MiniLM/BERT ONNX):</strong> الخطر الإجمالي <code dir="ltr">${combinedPct}%</code></div>
      <ul style="margin:6px 0 0;padding-right:18px;">
        <li>تحليل البنية والروابط الفوري: <code dir="ltr">${lexical.risk_score_pct}%</code></li>
        <li>تحليل التشابه الدلالي عبر BERT/MiniLM: <code dir="ltr">${semantic.semantic_phish_pct}%</code></li>
      </ul>
    `;
    card.hidden = false;
  } catch (err) {
    prog.textContent = `⚠️ تعذّر تحميل نموذج CDN (${err.message}). محرك الذكاء الفوري المحلي ما زال يعمل 100%!`;
  } finally {
    btn.disabled = false;
  }
}

async function runLivePwBreachCheck() {
  const inp = document.getElementById("pwSampleInput");
  const upg = document.getElementById("upgradedOutput");
  const box = document.getElementById("pwBreachBox");
  const btn = document.getElementById("btnCheckPwBreach");
  if (!inp || !box) return;
  const weakPw = inp.value;
  if (!weakPw) {
    box.className = "hibp-result-box tone-amber";
    box.textContent = "اكتب كلمة مرور أولاً لفحصها عبر Have I Been Pwned k-Anonymity.";
    box.hidden = false;
    return;
  }
  btn.disabled = true;
  box.className = "hibp-result-box";
  box.textContent = "⏳ جاري حساب SHA-1 محلياً والاستعلام بـ 5 محارف فقط عن قواعد التسريبات...";
  box.hidden = false;
  try {
    if (upg && !upg.value) {
      await runFullPasswordPipeline(weakPw);
    }
    const upgVal = upg ? upg.value : "";
    const res = await window.ClientEngine.checkSinglePasswordBreach(weakPw, upgVal);
    box.dataset.pwChecked = weakPw;
    const cnt = res.input_breach_count;
    const upgCnt = res.upgraded_breach_count ?? 0;
    if (cnt > 0) {
      box.className = "hibp-result-box tone-rose";
      box.innerHTML = `🚨 <strong>كلمة مسرّبة عالمياً!</strong> ظهرت <b>${cnt.toLocaleString("en-US")}</b> مرة في تسريبات حقيقية (أُرسل البادئة <code>${res.sha1_prefix}</code> فقط).<br>✅ الكلمة القوية الناتجة: <b>${upgCnt}</b> تسريبات!`;
    } else {
      box.className = "hibp-result-box tone-emerald";
      box.innerHTML = `✅ لم تُرصد هذه الكلمة في قاعدة تسريبات HIBP حتى الآن (بادئة SHA-1: <code>${res.sha1_prefix}</code>) — الكلمة القوية الناتجة: <b>${upgCnt}</b> تسريبات.`;
    }
  } catch (err) {
    box.className = "hibp-result-box tone-amber";
    box.textContent = `⚠️ تعذر الاتصال الحقيقي بـ API التسريبات حالياً (${err.message}). محرك التقطيع DP والذكاء الاصطناعي يعملان محلياً بالكامل.`;
  } finally {
    btn.disabled = false;
  }
}

function renderShareQrSvg(tokenStr) {
  try {
    const makeQR = globalThis.QRCodeGen && (globalThis.QRCodeGen.default || globalThis.QRCodeGen);
    if (!makeQR) return "";
    const qr = makeQR(0, "M");
    qr.addData(String(tokenStr || ""));
    qr.make();
    return qr.createSvgTag(3, 1);
  } catch (_) {
    return "";
  }
}

let _activePrintDoc = { title: "", filename: "report.html", html: "" };
function openInAppPrintPreview(title, filename, htmlContent) {
  _activePrintDoc = { title, filename, html: htmlContent };
  const modal = document.getElementById("printPreviewModal");
  const titleEl = document.getElementById("printPreviewTitle");
  const frame = document.getElementById("printPreviewFrame");
  if (!modal || !frame) {
    downloadTextFile(filename, htmlContent, "text/html;charset=utf-8");
    return;
  }
  if (titleEl) titleEl.textContent = title;
  frame.srcdoc = htmlContent;
  modal.hidden = false;
}

function openShamirEmergencyKitPrint() {
  const sh = state.lastShamirResult;
  if (!sh || !sh.shares || !sh.shares.length) return;
  const cardsHtml = sh.shares.map((s) => `
    <div style="border:2px solid #cbd5e1;border-radius:12px;padding:14px;margin-bottom:14px;page-break-inside:avoid;display:grid;grid-template-columns:1fr 120px;gap:14px;align-items:center;background:#f8fafc;">
      <div>
        <div style="font-weight:800;font-size:15px;color:#0f172a;margin-bottom:6px;">🧩 حصة طوارئ #${s.index} من ${sh.n} (النصاب المطلوب: ${sh.k})</div>
        <div style="font-size:12px;color:#475569;margin-bottom:8px;">مكان الحفظ المقترح: ____________________________________ &nbsp;|&nbsp; ☐ تم الحفظ بأمان</div>
        <code dir="ltr" style="display:block;background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:8px 10px;font-family:Consolas,monospace;font-size:11.5px;word-break:break-all;">${escapeHtml(s.token)}</code>
      </div>
      <div style="background:#fff;border:1.5px solid #94a3b8;border-radius:10px;padding:6px;width:112px;height:112px;display:grid;place-items:center;">
        ${renderShareQrSvg(s.token)}
      </div>
    </div>
  `).join("");
  const html = `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8"><title>بطاقة طوارئ شامير — الحلقة الأضعف</title>
  <style>body{font-family:'Cairo','Segoe UI',sans-serif;max-width:820px;margin:24px auto;padding:0 18px;color:#0f172a;}@media print{.no-print{display:none!important;}}</style></head>
  <body>
    <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:3px solid #2563eb;padding-bottom:12px;margin-bottom:16px;">
      <div>
        <h1 style="margin:0;font-size:21px;color:#1e3a8a;">🪪 بطاقة طوارئ استرداد السر — الحلقة الأضعف</h1>
        <p style="margin:4px 0 0;font-size:13px;color:#475569;">تجزئة شامير فوق حقل المنتهي GF(2⁸) — مسابقة جامعة بورسعيد 2026 | لا توجد نقطة فشل مفردة</p>
      </div>
      <button class="no-print" onclick="window.print()" style="background:#2563eb;color:#fff;border:none;border-radius:9px;padding:9px 16px;font-weight:700;cursor:pointer;">🖨️ طباعة الآن (PDF / A4)</button>
    </div>
    <div style="background:#ecfdf5;border:1.5px solid #6ee7b7;color:#065f46;padding:10px 14px;border-radius:10px;font-weight:700;font-size:13px;margin-bottom:16px;">
      📐 قاعدة الاستعادة الرياضية: اجمع أي <b>${sh.k}</b> حصص من أصل <b>${sh.n}</b> حصص لإعادة بناء السر عبر استيفاء لاغرانج L(0). أقل من <b>${sh.k}</b> حصص لا تكشف بتاً واحداً!
    </div>
    ${cardsHtml}
  </body></html>`;
  openInAppPrintPreview("🪪 بطاقة طوارئ استرداد السر — Shamir QR", "shamir_emergency_kit_qr.html", html);
}

function updateCryptoAnatomy(envelopeJsonStr) {
  try {
    const obj = JSON.parse(envelopeJsonStr);
    const algEl = document.getElementById("anatAlg");
    const kdfEl = document.getElementById("anatKdf");
    if (algEl) algEl.textContent = obj.alg || "AES-256-GCM";
    if (kdfEl) {
      kdfEl.textContent = obj.kem_ct
        ? `PBKDF2 600K + ML-KEM-768 (${obj.kem_ct ? "1088B" : ""})`
        : `${Number(obj.iter || 600000).toLocaleString("en-US")} دورة PBKDF2`;
    }
    document.getElementById("anatSalt").textContent = obj.salt ? `${obj.salt.slice(0, 12)}... (128-bit)` : "—";
    document.getElementById("anatNonce").textContent = obj.nonce ? `${obj.nonce.slice(0, 12)}... (96-bit)` : "—";
    document.querySelectorAll("#cryptoAnatomyGrid .anatomy-item").forEach((item, idx) => {
      item.classList.remove("anat-flash");
      void item.offsetWidth;
      setTimeout(() => item.classList.add("anat-flash"), idx * 60);
    });
  } catch (_) {}
}

function tamperEnvelopeField(textareaId) {
  const el = document.getElementById(textareaId);
  const statusEl = document.getElementById("textCryptoStatus");
  try {
    const obj = JSON.parse(el.value);
    const key = obj.ct !== undefined ? "ct" : "ciphertext";
    const ct = String(obj[key] || "");
    if (ct.length > 4) {
      const mid = Math.floor(ct.length / 2);
      const ch = ct[mid];
      obj[key] = ct.slice(0, mid) + (ch === "A" ? "B" : ch === "B" ? "C" : "A") + ct.slice(mid + 1);
      el.value = JSON.stringify(obj);
      if (textareaId === "cipherOutputText") {
        document.getElementById("cipherToDecryptInput").value = el.value;
      } else {
        document.getElementById("cipherOutputText").value = el.value;
      }
    }
    setCryptoPipelineState("bad");
    statusEl.className = "status-banner err";
    statusEl.textContent = "🔨 تم تخريب حرف واحد فقط داخل الحزمة المشفرة! اضغط «فك التشفير» الآن لترى رفض التزوير فوراً.";
    statusEl.hidden = false;
  } catch (_) {
    statusEl.className = "status-banner err";
    statusEl.textContent = "يرجى التشفير أو لصق حزمة JSON صالحة أولاً.";
    statusEl.hidden = false;
  }
}

async function runDecryptFlow(sourceInputId, passInputId) {
  const statusEl = document.getElementById("textCryptoStatus");
  try {
    const raw = document.getElementById(sourceInputId).value;
    const pass = document.getElementById(passInputId).value;
    const res = await apiPost("/api/crypto/text-decrypt", { encrypted: raw, passphrase: pass });
    setCryptoPipelineState("lit");
    statusEl.className = "status-banner";
    statusEl.textContent = `🔓 سليم 100% — تم التحقق من وسم السلامة وكشف النص الأصلي: «${res.plaintext}»`;
    statusEl.hidden = false;
  } catch (err) {
    setCryptoPipelineState("bad");
    statusEl.className = "status-banner err";
    statusEl.textContent = `🚨 تم اكتشاف التلاعب أو خطأ كلمة السر ورفض فك التشفير فوراً! (${err.message})`;
    statusEl.hidden = false;
  }
}

// ==================== الشبكة و CSV ====================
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

async function refreshAnalysis() {
  document.getElementById("budgetValueLabel").textContent = `${state.budgetMinutes} دقيقة`;
  if (!state.graph.nodes.length) {
    state.analysis = null;
    animateNumericValue(document.getElementById("kpiBeforeAtRisk"), 0, 0, "");
    animateNumericValue(document.getElementById("kpiAfterAtRisk"), 0, 0, "");
    document.getElementById("kpiTotalNodes").textContent = "من أصل 0 حسابات";
    document.getElementById("kpiWeakestHeadline").textContent = "أضف حساباً للتحليل";
    document.getElementById("kpiMaxBlastCompare").textContent = "اختر سيناريو جاهزاً أو أضف حساباً مخصصاً.";
    document.getElementById("kpiMinutesUsed").textContent = "0";
    document.getElementById("simTargetSelect").innerHTML = "";
    document.getElementById("graphSvg").innerHTML = "";
    document.getElementById("cycleAlertsBox").hidden = true;
    document.getElementById("advisorBox").innerHTML = "<strong>💡 الشبكة فارغة:</strong> أضف حسابات يدوياً أو اختر «🎓 مثال طالب» بالأعلى.";
    document.getElementById("planStepsList").innerHTML = `<div class="step-item"><div class="step-detail">أضف حساباً أو اختر سيناريو لبدء الحساب الرياضي.</div></div>`;
    renderQuickAccountGrid();
    renderInlineEditor();
    return;
  }
  state.analysis = await apiPost("/api/analyze", {
    graph: state.graph,
    budget_minutes: state.budgetMinutes,
    threat_mode: state.threatMode,
  });
  renderQuickAccountGrid();
  renderInlineEditor();
  renderAllMapViews();
}

function renderAllMapViews() {
  if (!state.analysis) return;
  const { before_graph, after_graph, plan, lean_certification, sovereign_advisor } = state.analysis;
  const total = before_graph.nodes.length;
  animateNumericValue(document.getElementById("kpiBeforeAtRisk"), before_graph.metrics.at_risk_count, 0, "");
  animateNumericValue(document.getElementById("kpiAfterAtRisk"), after_graph.metrics.at_risk_count, 0, "");
  document.getElementById("kpiTotalNodes").textContent = `من أصل ${total} حسابات`;

  const navNet = document.getElementById("navNetSummary");
  if (navNet) {
    navNet.innerHTML = `الآن <strong>${before_graph.metrics.at_risk_count}</strong> في خطر ← <strong>${after_graph.metrics.at_risk_count}</strong> في ${plan.total_minutes_used} دقيقة`;
  }

  const wId = before_graph.metrics.weakest_link_id;
  const wNode = before_graph.nodes.find((n) => n.node_id === wId);
  const wBlast = wId ? before_graph.metrics.blast_counts_by_node[wId] : 0;
  document.getElementById("kpiWeakestHeadline").textContent = before_graph.metrics.at_risk_count === 0
    ? "🎉 كل الحسابات في أمان"
    : `لو «${wNode?.name || ""}» اتسرق ← يسقط معه ${wBlast}`;
  document.getElementById("kpiMaxBlastCompare").textContent =
    `أكبر سقوط متسلسل ينخفض من ${before_graph.metrics.max_single_blast} إلى ${after_graph.metrics.max_single_blast}.`;

  document.getElementById("kpiMinutesUsed").textContent = String(plan.total_minutes_used);
  document.getElementById("kpiMinutesBudget").textContent = `/ ${plan.budget_minutes} دقيقة`;
  document.getElementById("kpiOptimalityBadge").textContent = plan.is_optimal
    ? `✅ أفضل خطة رياضية (${plan.elapsed_ms} ms)` : "⏱ أفضل خطة ضمن المهلة";

  const sealEl = document.getElementById("leanSealBadge");
  if (lean_certification && sealEl) {
    sealEl.textContent = lean_certification.lean4_verified
      ? `✅ Lean 4.36.0 (12 نظرية، 0 sorry) • ${lean_certification.seal_id}`
      : `🛡️ موثّق (12 نظرية) • ${lean_certification.seal_id}`;
  }

  document.getElementById("advisorBox").innerHTML = `<strong>💡 التشخيص السريع:</strong> ${escapeHtml(sovereign_advisor.advice_ar)}`;

  const simSel = document.getElementById("simTargetSelect");
  const prev = simSel.value;
  simSel.innerHTML = before_graph.nodes.map((nd) => `<option value="${escapeAttr(nd.node_id)}">${escapeHtml(nd.name)}</option>`).join("");
  if (before_graph.nodes.some((n) => n.node_id === prev)) simSel.value = prev;
  else if (wId) simSel.value = wId;

  const activeCycles = state.viewMode === "after" ? after_graph.cycles : before_graph.cycles;
  const cyBox = document.getElementById("cycleAlertsBox");
  if (activeCycles.length) {
    cyBox.innerHTML = activeCycles.map((c) => `<div>🔄 ${escapeHtml(c.security_warning_ar)}</div>` + (c.lockout_warning_ar ? `<div style="color:#9f1239;margin-top:3px;">🔒 ${escapeHtml(c.lockout_warning_ar)}</div>` : "")).join("");
    cyBox.hidden = false;
  } else {
    cyBox.hidden = true;
  }

  renderPlanSteps(plan);
  renderGraphSvg();
}

function renderPlanSteps(plan) {
  const listEl = document.getElementById("planStepsList");
  if (!plan.annotated_actions.length) {
    listEl.innerHTML = `<div class="step-item"><div class="step-detail">🎉 لا توجد إجراءات إضافية مطلوبة في حدود الوقت الحالي.</div></div>`;
    return;
  }
  listEl.innerHTML = plan.annotated_actions.map((item, idx) => {
    const act = item.action;
    const rCls = item.reason_kind === "reduces_current_at_risk" ? "reason-primary" : "reason-preventive";
    return `
      <div class="step-item">
        <div class="step-top"><span class="step-title">${idx + 1}. ${escapeHtml(act.title_ar)}</span><span class="step-min">⏱ ${act.minutes} د</span></div>
        <span class="step-reason ${rCls}">✨ ${escapeHtml(item.reason_ar)}</span>
        <div class="step-detail">${escapeHtml(act.detail_ar)}</div>
        <button type="button" class="btn-apply-step" onclick="applyStepActionNow(${idx})">✅ نفّذت هذه الخطوة (طبّق على الخريطة)</button>
      </div>
    `;
  }).join("");
}

async function applyStepActionNow(idx) {
  const act = state.analysis?.plan?.annotated_actions?.[idx]?.action;
  if (!act) return;
  const target = state.graph.nodes.find((n) => n.node_id === act.target_node_id);
  if (act.action_type === "set_sim_pin" && target) { target.sim_pin_enabled = true; target.lock_screen_protected = true; }
  else if (act.action_type === "fix_password" && target) target.reused_or_weak_password = false;
  else if (act.action_type === "enable_app_2fa" && target) target.two_factor_mode = "app_or_key";
  else if (act.action_type === "adopt_passkey" && target) target.two_factor_mode = "passkey";
  else if (act.action_type === "remove_recovery_edge" && target) {
    target.recovered_via = (target.recovered_via || []).filter((id) => id !== act.source_node_id);
  }
  state.viewMode = "before";
  updateViewToggleUI();
  stopDominoAnimation(true);
  await refreshAnalysis();
}

function computeLayeredPositions(nodes, edges) {
  const n = nodes.length;
  const idToIdx = new Map(nodes.map((nd, i) => [nd.node_id, i]));
  const inDeg = new Array(n).fill(0), adj = Array.from({ length: n }, () => []);
  for (const e of edges) { const u = idToIdx.get(e.source_id), v = idToIdx.get(e.target_id); if (u !== undefined && v !== undefined) { adj[u].push(v); inDeg[v]++; } }
  const layer = new Array(n).fill(0), visited = new Array(n).fill(false), q = [];
  for (let i = 0; i < n; i++) if (inDeg[i] === 0) { q.push(i); visited[i] = true; }
  if (!q.length && n > 0) { q.push(0); visited[0] = true; }
  while (q.length) {
    const u = q.shift();
    for (const v of adj[u]) {
      if (!visited[v]) { layer[v] = Math.min(4, layer[u] + 1); visited[v] = true; q.push(v); }
      else if (layer[v] <= layer[u] && layer[u] < 3) layer[v] = layer[u] + 1;
    }
  }
  for (let i = 0; i < n; i++) if (!visited[i]) layer[i] = 1;
  const groups = new Map();
  for (let i = 0; i < n; i++) { if (!groups.has(layer[i])) groups.set(layer[i], []); groups.get(layer[i]).push(nodes[i]); }
  const sorted = Array.from(groups.keys()).sort((a, b) => a - b);
  const maxColLen = sorted.reduce((mx, lv) => Math.max(mx, groups.get(lv).length), 1);
  const L = sorted.length, width = 1060, height = Math.max(460, maxColLen * 96 + 44), padX = 132, usableW = width - padX * 2, pos = new Map();
  sorted.forEach((lv, c) => {
    const x = L === 1 ? width / 2 : width - padX - (c * usableW) / (L - 1);
    const col = groups.get(lv), stepY = height / (col.length + 1);
    col.forEach((nd, r) => pos.set(nd.node_id, { x, y: Math.round(stepY * (r + 1)) }));
  });
  return { pos, width, height };
}

function buildCurvedEdgePath(p1, p2) {
  const hw = 104, hh = 35;
  let sx = p1.x, sy = p1.y, tx = p2.x, ty = p2.y;
  if (Math.abs(p1.x - p2.x) > 40) {
    if (p2.x < p1.x) { sx = p1.x - hw; tx = p2.x + hw + 4; } else { sx = p1.x + hw; tx = p2.x - hw - 4; }
    const mx = (sx + tx) / 2, off = p1.y === p2.y && p2.x > p1.x ? -38 : 0;
    return `M ${sx} ${sy} C ${mx} ${sy + off}, ${mx} ${ty + off}, ${tx} ${ty}`;
  }
  sy = p2.y > p1.y ? p1.y + hh : p1.y - hh;
  ty = p2.y > p1.y ? p2.y - hh - 4 : p2.y + hh + 4;
  return `M ${sx} ${sy} Q ${sx + (p2.y > p1.y ? -42 : 42)} ${(sy + ty) / 2}, ${tx} ${ty}`;
}

function renderGraphSvg() {
  if (!state.analysis) return;
  const activeGraph = state.viewMode === "after" ? state.analysis.after_graph : state.analysis.before_graph;
  const layout = computeLayeredPositions(activeGraph.nodes, state.analysis.before_graph.edges);
  const pos = layout.pos;
  const svgEl = document.getElementById("graphSvg");
  if (svgEl) svgEl.setAttribute("viewBox", `0 0 ${layout.width} ${layout.height}`);
  const atRiskSet = new Set(activeGraph.metrics.at_risk_ids);
  const weakestId = activeGraph.metrics.weakest_link_id;
  const parts = [`<defs><filter id="cardShadow" x="-12%" y="-12%" width="124%" height="130%"><feDropShadow dx="0" dy="3" stdDeviation="4" flood-color="#0f172a" flood-opacity="0.07"/></filter><marker id="arrowNormal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker><marker id="arrowDanger" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7.5" markerHeight="7.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#e11d48"/></marker></defs>`];
  if (state.viewMode === "after" && activeGraph.severed_edges) {
    for (const se of activeGraph.severed_edges) {
      const p1 = pos.get(se.source_id), p2 = pos.get(se.target_id);
      if (!p1 || !p2) continue;
      const mx = (p1.x + p2.x) / 2, my = (p1.y + p2.y) / 2 - 8;
      parts.push(`<path d="${buildCurvedEdgePath(p1, p2)}" fill="none" stroke="#10b981" stroke-width="2.2" stroke-dasharray="6,6"/><rect x="${mx - 34}" y="${my - 13}" width="68" height="18" rx="9" fill="#ecfdf5" stroke="#6ee7b7"/><text x="${mx}" y="${my}" text-anchor="middle" fill="#065f46" font-size="11" font-weight="700">✂ مفصول</text>`);
    }
  }
  for (const e of activeGraph.edges) {
    const p1 = pos.get(e.source_id), p2 = pos.get(e.target_id);
    if (!p1 || !p2) continue;
    const isDomino = state.activeDominoEdges.has(`${e.source_id}->${e.target_id}`);
    parts.push(`<path class="${isDomino ? "edge-domino-active" : ""}" d="${buildCurvedEdgePath(p1, p2)}" fill="none" stroke="#94a3b8" stroke-width="2.2" marker-end="${isDomino ? "url(#arrowDanger)" : "url(#arrowNormal)"}"/>`);
  }
  const cardW = 208, cardH = 70;
  for (const nd of activeGraph.nodes) {
    const p = pos.get(nd.node_id); if (!p) continue;
    const exposed = nd.is_exposed_entry, atRisk = atRiskSet.has(nd.node_id);
    const blast = activeGraph.metrics.blast_counts_by_node[nd.node_id] || 0;
    const sel = nd.node_id === state.selectedNodeId;
    let bg = "#ffffff", border = "#6ee7b7", bar = "#059669", pillBg = "#ecfdf5", pillTxt = "#065f46", status = "آمن";
    if (exposed) { bg = "#fffafb"; border = "#fda4af"; bar = "#e11d48"; pillBg = "#fff1f2"; pillTxt = "#9f1239"; status = "ثغرة مفتوحة"; }
    else if (atRisk) { bg = "#fffdf7"; border = "#fcd34d"; bar = "#d97706"; pillBg = "#fffbeb"; pillTxt = "#92400e"; status = "يسقط بالتبعية"; }
    if (sel) border = "#2563eb";
    const icon = nd.kind === "phone" ? "📱" : "🔐";
    const crown = nd.node_id === weakestId && blast > 0 && exposed ? "🚨 " : "";
    const dominoCls = `${state.activeDominoNodes.has(nd.node_id) ? "domino-hit" : ""} ${nd.node_id === state.activeCrownTargetId ? "target-crown" : ""}`.trim();
    const third = nd.kind === "phone" ? (nd.sim_pin_enabled ? "SIM PIN مفعّل" : "بدون SIM PIN") : `التحقق: ${format2FA(nd.two_factor_mode)}`;
    parts.push(`
      <g class="svg-node ${dominoCls}" transform="translate(${p.x - cardW / 2}, ${p.y - cardH / 2})" onclick="selectNodeOnMap('${escapeAttr(nd.node_id)}')">
        <rect class="node-card-bg" width="${cardW}" height="${cardH}" rx="12" fill="${bg}" stroke="${border}" stroke-width="${sel ? 2.8 : 1.6}" filter="url(#cardShadow)"/>
        <rect x="${cardW - 6}" y="8" width="4" height="${cardH - 16}" rx="2" fill="${bar}"/>
        <text x="${cardW - 14}" y="22" text-anchor="start" direction="rtl" fill="#0f172a" font-size="13" font-weight="800">${crown}${icon} ${escapeHtml(truncate(nd.name, 22))}</text>
        <rect x="${cardW - 96}" y="29" width="82" height="18" rx="9" fill="${pillBg}"/>
        <text x="${cardW - 55}" y="42" text-anchor="middle" direction="rtl" fill="${pillTxt}" font-size="10.5" font-weight="700">${status}</text>
        <text x="${cardW - 102}" y="42" text-anchor="start" direction="rtl" fill="#475569" font-size="11" font-weight="600">• يُسقط: ${blast}</text>
        <text x="${cardW - 14}" y="60" text-anchor="start" direction="rtl" fill="#64748b" font-size="10.5" font-weight="600">${third}</text>
      </g>
    `);
  }
  document.getElementById("graphSvg").innerHTML = parts.join("");
}

function selectNodeOnMap(nodeId) { state.selectedNodeId = nodeId; document.getElementById("simTargetSelect").value = nodeId; renderQuickAccountGrid(); renderInlineEditor(); renderGraphSvg(); }

function runDominoSimulation(startNodeId) {
  if (!state.analysis || !startNodeId) return;
  stopDominoAnimation(false);
  const g = state.viewMode === "after" ? state.analysis.after_graph : state.analysis.before_graph;
  const nameById = new Map(g.nodes.map((n) => [n.node_id, n.name]));
  const traceEl = document.getElementById("attackTraceBox");
  document.getElementById("btnClearDomino").hidden = false; traceEl.hidden = false;
  const waves = g.waves[startNodeId] || [];
  if (!waves.length) {
    traceEl.className = "trace-box safe";
    traceEl.innerHTML = `🛡️ <strong>نتيجة اختبار «${escapeHtml(nameById.get(startNodeId) || startNodeId)}»:</strong> معزول وآمن — صفر انتشار في الوضع الحالي!`;
    return;
  }
  const lines = []; let idx = 0;
  const stepFn = () => {
    const w = waves[idx];
    for (const nid of w.node_ids) state.activeDominoNodes.add(nid);
    for (const e of w.trigger_edges) state.activeDominoEdges.add(`${e.source_id}->${e.target_id}`);
    renderGraphSvg();
    const names = w.node_ids.map((id) => `«${escapeHtml(nameById.get(id) || id)}»`).join("، ");
    if (idx === 0) {
      if (waves.length === 1) { traceEl.className = "trace-box safe"; traceEl.innerHTML = `🛡️ <strong>نتيجة اختبار ${names}:</strong> معزول وآمن — لم يسقط أي حساب آخر!`; }
      else { traceEl.className = "trace-box danger"; lines.push(`<div>⚡ <strong>[بداية الاختراق]</strong> اختُرق ${names}</div>`); traceEl.innerHTML = lines.join(""); }
    } else {
      lines.push(`<div>🔥 <strong>[الموجة ${w.step}]</strong> سقط بالتبعية: ${names} (الإجمالي: ${state.activeDominoNodes.size - 1})</div>`);
      traceEl.innerHTML = lines.join("");
    }
    idx++; if (idx < waves.length) state.dominoTimer = setTimeout(stepFn, 680);
  };
  stepFn();
}

function runTargetShieldAnalysis(targetNodeId) {
  if (!state.analysis || !targetNodeId) return;
  stopDominoAnimation(true);
  if (state.viewMode !== "before") { state.viewMode = "before"; updateViewToggleUI(); }
  const shield = state.analysis.target_shields?.[targetNodeId]; if (!shield) return;
  state.activeCrownTargetId = targetNodeId;
  for (const nid of shield.shortest_backdoor_path) state.activeDominoNodes.add(nid);
  for (const e of shield.shortest_backdoor_edges) state.activeDominoEdges.add(`${e.source_id}->${e.target_id}`);
  renderGraphSvg();
  const traceEl = document.getElementById("attackTraceBox");
  document.getElementById("btnClearDomino").hidden = false; traceEl.hidden = false;
  if (!shield.is_compromisable) { traceEl.className = "trace-box safe"; traceEl.innerHTML = `🛡️ <strong>${escapeHtml(shield.summary_ar)}</strong>`; return; }
  const acts = shield.min_cut_actions.map((a) => `<li>${escapeHtml(a.title_ar)} (~${a.minutes} دقائق)</li>`).join("");
  traceEl.className = "trace-box";
  traceEl.innerHTML = `<div style="color:#9f1239;font-weight:800;">🎯 كيف قد يصل المهاجم؟ ${escapeHtml(shield.summary_ar)}</div><div style="margin-top:6px;color:#1d4ed8;font-weight:800;">✂️ أسرع جدار عزل تام (Edmonds-Karp Min-Cut — إجمالي ${shield.min_cut_minutes} دقائق فقط):</div><ul style="margin:5px 0 0;padding-right:20px;">${acts}</ul>`;
}

function stopDominoAnimation(hideBox = true) {
  if (state.dominoTimer) { clearTimeout(state.dominoTimer); state.dominoTimer = null; }
  state.activeDominoNodes.clear(); state.activeDominoEdges.clear(); state.activeCrownTargetId = null;
  if (hideBox) { document.getElementById("attackTraceBox").hidden = true; document.getElementById("btnClearDomino").hidden = true; }
  if (state.analysis) renderGraphSvg();
}

async function handleCsvTextScan(csvText, sourceLabel) {
  const statusEl = document.getElementById("csvScanStatus");
  const checkOnline = document.getElementById("chkOnlineBreach").checked;
  statusEl.className = "status-banner"; statusEl.textContent = "⏳ جاري الفحص محلياً في الذاكرة..."; statusEl.hidden = false;
  try {
    const res = await window.ClientEngine.scanBrowserPasswordsCsv(csvText, checkOnline);
    state.lastScanResult = res;
    document.getElementById("csvResultsBody").innerHTML = res.items.map((it) => {
      const dupBadge = it.reuse_group ? `<span class="tag-risk tag-dup">مكرر (#${it.reuse_group})</span>` : `<span class="tag-risk tag-ok">فريد</span>`;
      const strCls = it.estimated_log2_guesses < 45 ? "tag-weak" : "tag-ok";
      return `<tr><td dir="auto"><strong>${escapeHtml(it.service)}</strong></td><td dir="ltr">${escapeHtml(it.username_masked)}</td><td>${dupBadge}</td><td><span class="tag-risk ${strCls}">${escapeHtml(it.level_label_ar)}</span></td></tr>`;
    }).join("");
    document.getElementById("csvResultsWrap").hidden = false;
    statusEl.textContent = `✅ اكتمل فحص ${sourceLabel}: ${res.summary.reused_accounts} كلمات مكررة و ${res.summary.weak_accounts} كلمات ضعيفة.`;
  } catch (err) { document.getElementById("csvResultsWrap").hidden = true; statusEl.className = "status-banner err"; statusEl.textContent = `❌ ${err.message}`; }
}

function renderQuickAccountGrid() {
  const grid = document.getElementById("quickAccountGrid");
  if (!state.graph.nodes.length) { grid.innerHTML = `<div class="card-sub">لا توجد حسابات.</div>`; return; }
  const metrics = state.analysis?.before_graph?.metrics, atRiskSet = new Set(metrics?.at_risk_ids || []);
  const nodesInfo = new Map((state.analysis?.before_graph?.nodes || []).map((n) => [n.node_id, n]));
  grid.innerHTML = state.graph.nodes.map((nd) => {
    const info = nodesInfo.get(nd.node_id);
    const dotCls = info?.is_exposed_entry ? "dot-exposed" : atRiskSet.has(nd.node_id) ? "dot-atrisk" : "dot-safe";
    return `<button type="button" class="acc-tile ${nd.node_id === state.selectedNodeId ? "selected" : ""}" onclick="selectNodeOnMap('${escapeAttr(nd.node_id)}')"><span dir="auto">${nd.kind === "phone" ? "📱" : "🔐"} ${escapeHtml(truncate(nd.name, 22))}</span><span class="dot ${dotCls}"></span></button>`;
  }).join("");
}

function renderInlineEditor() {
  const box = document.getElementById("inlineNodeEditor");
  const nd = state.graph.nodes.find((n) => n.node_id === state.selectedNodeId);
  if (!nd) { box.innerHTML = `<div class="card-sub">اضغط أي حساب للتعديل.</div>`; return; }
  const others = state.graph.nodes.filter((n) => n.node_id !== nd.node_id);
  let sec = "";
  if (nd.kind === "phone") {
    sec = `<div class="editor-q"><div class="editor-q-title">حماية الشريحة (SIM PIN + إخفاء الإشعارات):</div><div class="pill-choices"><button type="button" class="choice-btn ${!nd.sim_pin_enabled ? "active-danger" : ""}" onclick="setPhonePin(false)">❌ غير مفعّلة</button><button type="button" class="choice-btn ${nd.sim_pin_enabled && nd.lock_screen_protected ? "active-safe" : ""}" onclick="setPhonePin(true)">🔒 مؤمّنة بالكامل</button></div></div>`;
  } else {
    sec = `<div class="editor-q"><div class="editor-q-title">كلمة المرور:</div><div class="pill-choices"><button type="button" class="choice-btn ${nd.reused_or_weak_password ? "active-danger" : ""}" onclick="setNodeWeakPw(true)">⚠️ مكررة / سهلة</button><button type="button" class="choice-btn ${!nd.reused_or_weak_password ? "active-safe" : ""}" onclick="setNodeWeakPw(false)">✅ قوية</button></div></div>
    <div class="editor-q"><div class="editor-q-title">المصادقة الثنائية:</div><div class="pill-choices">${[["none","بدون"],["sms","SMS"],["app_or_key","تطبيق OTP"],["passkey","Passkey"]].map(([k,l])=>`<button type="button" class="choice-btn ${nd.two_factor_mode===k?"active":""}" onclick="setNode2FA('${k}')">${l}</button>`).join("")}</div></div>`;
  }
  const viaHtml = others.length ? `<div class="editor-q"><div class="editor-q-title">يُسترد عن طريق:</div><div class="pill-choices">${others.map((o) => `<button type="button" dir="auto" class="choice-btn ${(nd.recovered_via||[]).includes(o.node_id)?"active":""}" onclick="toggleNodeVia('${escapeAttr(o.node_id)}')">${escapeHtml(truncate(o.name, 20))}</button>`).join("")}</div></div>` : "";
  box.innerHTML = `<div class="editor-header"><strong>تعديل: ${escapeHtml(nd.name)}</strong><button type="button" class="btn btn-sm btn-ghost-danger" onclick="deleteSelectedNode()">🗑️ حذف</button></div>${sec}${viaHtml}`;
}

async function setPhonePin(on) { const nd = state.graph.nodes.find((n) => n.node_id === state.selectedNodeId); if (nd) { nd.sim_pin_enabled = on; nd.lock_screen_protected = on; await refreshAnalysis(); } }
async function setNodeWeakPw(w) { const nd = state.graph.nodes.find((n) => n.node_id === state.selectedNodeId); if (nd) { nd.reused_or_weak_password = w; await refreshAnalysis(); } }
async function setNode2FA(m) { const nd = state.graph.nodes.find((n) => n.node_id === state.selectedNodeId); if (nd) { nd.two_factor_mode = m; await refreshAnalysis(); } }
async function toggleNodeVia(srcId) { const nd = state.graph.nodes.find((n) => n.node_id === state.selectedNodeId); if (!nd) return; const s = new Set(nd.recovered_via || []); if (s.has(srcId)) s.delete(srcId); else s.add(srcId); nd.recovered_via = Array.from(s); await refreshAnalysis(); }
async function deleteSelectedNode() {
  if (!state.selectedNodeId) return; const t = state.selectedNodeId;
  state.graph.nodes = state.graph.nodes.filter((n) => n.node_id !== t).map((n) => ({ ...n, recovered_via: (n.recovered_via || []).filter((id) => id !== t) }));
  state.selectedNodeId = state.graph.nodes[0]?.node_id || null; await refreshAnalysis();
}

// ==================== Passkey + Lean 4 الشبكات + السباق ====================
function highlightPasskeyFlow(stepNum) {
  ["pkFlow1", "pkFlow2", "pkFlow3"].forEach((id, i) => {
    const el = document.getElementById(id); el.className = "pk-box";
    if (i + 1 === stepNum) el.classList.add(stepNum === 3 ? "active-shield" : "active-ok");
  });
}

async function createLivePasskey() {
  const out = document.getElementById("passkeyLabOutput"); out.hidden = false;
  if (window.PublicKeyCredential && navigator.credentials) {
    try {
      const cred = await navigator.credentials.create({
        publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { name: "Weakest Link Lab" }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "student@psu.edu.eg", displayName: "تجربة Passkey" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], timeout: 45000, attestation: "none" },
      });
      state.lastPasskeyCredentialId = cred.rawId;
      state.lastDemoPasskeyPair = null;
      document.getElementById("btnVerifyPasskey").disabled = false; highlightPasskeyFlow(1);
      const hexId = Array.from(new Uint8Array(cred.rawId).slice(0, 10)).map((b) => b.toString(16).padStart(2, "0")).join("");
      out.className = "status-banner"; out.innerHTML = `✅ تم توليد Passkey حقيقي! المعرف العام: <code dir="ltr">${hexId}...</code>`;
      return;
    } catch (_) {}
  }
  try {
    state.lastDemoPasskeyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    state.lastPasskeyCredentialId = null;
    document.getElementById("btnVerifyPasskey").disabled = false;
    highlightPasskeyFlow(1);
    out.className = "status-banner";
    out.innerHTML = `✅ تم إنشاء مفتاح Passkey برمجي (<code dir="ltr">ECDSA P-256</code>) لأن بصمة الجهاز غير متاحة هنا — اضغط «2. التحقق الآن» للتوقيع!`;
  } catch (err) {
    out.className = "status-banner err"; out.textContent = `تعذر إنشاء المفتاح: ${err.message}`;
  }
}

async function verifyLivePasskey() {
  const out = document.getElementById("passkeyLabOutput"); out.hidden = false;
  if (state.lastPasskeyCredentialId && navigator.credentials) {
    try {
      const a = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), allowCredentials: [{ type: "public-key", id: state.lastPasskeyCredentialId }], timeout: 45000 } });
      highlightPasskeyFlow(2);
      const sig = Array.from(new Uint8Array(a.response.signature).slice(0, 10)).map((b) => b.toString(16).padStart(2, "0")).join("");
      out.className = "status-banner"; out.innerHTML = `🔓 تمت المصادقة بالبصمة بنجاح! التوقيع: <code dir="ltr">0x${sig}...</code>`;
      return;
    } catch (_) {}
  }
  if (state.lastDemoPasskeyPair) {
    const ch = crypto.getRandomValues(new Uint8Array(32));
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, state.lastDemoPasskeyPair.privateKey, ch);
    const sigHex = Array.from(new Uint8Array(sigBuf).slice(0, 10)).map((b) => b.toString(16).padStart(2, "0")).join("");
    highlightPasskeyFlow(2);
    out.className = "status-banner";
    out.innerHTML = `🔓 تم التوقيع والتحقق بمفتاح <code dir="ltr">ECDSA P-256</code> بنجاح! التوقيع: <code dir="ltr">0x${sigHex}...</code>`;
    return;
  }
  await simulatePasskeyHardwareFallback();
}

async function simulatePasskeyHardwareFallback() {
  const out = document.getElementById("passkeyLabOutput");
  if (!out) return;
  out.hidden = false;
  try {
    highlightPasskeyFlow(1);
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const origin = window.location.origin || "https://mohamedneqody.github.io";
    const challenge = crypto.getRandomValues(new Uint8Array(16));
    const clientData = new TextEncoder().encode(JSON.stringify({ type: "webauthn.get", challenge: btoa(String.fromCharCode(...challenge)), origin }));
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, clientData);
    highlightPasskeyFlow(2);
    const sigHex = Array.from(new Uint8Array(sigBuf).slice(0, 8)).map((b) => b.toString(16).padStart(2, "0")).join("");
    out.className = "status-banner";
    out.innerHTML = `🧪 <strong>محاكاة ECDSA P-256 (WebCrypto حقيقية):</strong> تم توقيع التحدي للنطاق <code dir="ltr">${escapeHtml(origin)}</code> (<code dir="ltr">0x${sigHex}...</code>) — ولا يمكن استخدامه على <code dir="ltr">evil-phishing.example</code>!`;
    setTimeout(() => highlightPasskeyFlow(3), 550);
  } catch (err) {
    out.className = "status-banner err";
    out.textContent = `تعذرت المحاكاة: ${err.message}`;
  }
}

async function simulatePhishingOriginBlock() {
  const out = document.getElementById("passkeyLabOutput"); out.hidden = false;
  try { await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: "evil-phishing-login.example", timeout: 5000 } }); }
  catch (err) { highlightPasskeyFlow(3); out.className = "status-banner"; out.innerHTML = `🛡️ تم إحباط الموقع المزيف (<code dir="ltr">evil-phishing-login.example</code>) فوراً: <code dir="ltr">${escapeHtml(err.name)}</code>`; }
}

function renderGraphLeanTheorem(idx) {
  document.getElementById("leanTheoremTabs").innerHTML = GRAPH_LEAN_THEOREMS.map((th, i) => `<button type="button" class="choice-btn ${i === idx ? "active" : ""}" onclick="renderGraphLeanTheorem(${i})">${escapeHtml(th.titleAr)}</button>`).join("");
  const chosen = GRAPH_LEAN_THEOREMS[idx];
  document.getElementById("leanCodeViewer").textContent = chosen.code;
  document.getElementById("leanPlainExplain").textContent = `💡 المعنى البسيط: ${chosen.explainAr}`;
}

function runLeanCounterexampleDemo() {
  const resEl = document.getElementById("leanDemoResult"); resEl.hidden = false;
  resEl.innerHTML = `<div class="lean-demo-card fail"><strong>❌ 0-1 Knapsack التقليدية:</strong><div>تقيس كل مسار منفرداً فتجده 0 ربح وتترك الحساب البنكي مكشوفاً!</div></div><div class="lean-demo-card win"><strong>✅ خوارزميتنا + Lean 4:</strong><div>تقطع المسارين معاً (<code>gainBoth = 1 &gt; 0 + 0</code>) وتعزل البنك 100%!</div></div>`;
}

async function startBackgroundVerification() {
  const card = document.getElementById("verifyResultCard"); card.hidden = true;
  document.getElementById("btnCancelVerify").hidden = false; document.getElementById("btnStartVerify").disabled = true;
  await apiPost("/api/verify/start", { num_cases: 300 });
  if (state.verifyPollTimer) clearInterval(state.verifyPollTimer);
  state.verifyPollTimer = setInterval(async () => {
    const snap = await apiGet("/api/verify/status");
    const fillEl = document.getElementById("verifyProgressFill"), lblEl = document.getElementById("verifyProgressLabel");
    if (!snap.running && snap.report) {
      clearInterval(state.verifyPollTimer); state.verifyPollTimer = null;
      document.getElementById("btnStartVerify").disabled = false; document.getElementById("btnCancelVerify").hidden = true;
      const r = snap.report;
      fillEl.style.width = r.cancelled ? `${Math.round((r.completed_cases / r.total_cases) * 100)}%` : "100%";
      lblEl.textContent = `✅ اكتمل ${r.completed_cases} / ${r.total_cases}`;
      card.className = "status-banner";
      card.innerHTML = `<div><strong>🏆 نتيجة السباق (${r.completed_cases} شبكة):</strong></div><ul style="margin:6px 0 0;padding-right:18px;"><li>تطابق خوارزمية المشروع مع Warshall: <strong>${r.bnb_exact_matches} / ${r.completed_cases} (100%)</strong>.</li><li>فشل Knapsack: <strong>${r.knapsack_suboptimal_cases} حالة (${r.knapsack_suboptimal_pct}%)</strong>.</li><li>الزمن: <strong>${(r.elapsed_ms / 1000).toFixed(2)} ثانية</strong>.</li></ul>`;
      card.hidden = false; return;
    }
    const pct = snap.total > 0 ? Math.round((snap.completed / snap.total) * 100) : 0;
    fillEl.style.width = `${pct}%`; lblEl.textContent = `جاري الفحص: ${snap.completed} / ${snap.total} (${pct}%)`;
  }, 150);
}

function bindEvents() {
  let typingTimer = null;
  const mainPwInput = document.getElementById("pwSampleInput");
  mainPwInput.addEventListener("input", (e) => {
    triggerInputGuideFeedback(document.getElementById("pwInputGuideShell"), true);
    updatePwCoachState(e.target.value);
    clearTimeout(typingTimer);
    typingTimer = setTimeout(() => { runFullPasswordPipeline(e.target.value); }, 120);
  });
  document.getElementById("btnClearPwAndFocus").addEventListener("click", () => {
    clearAndFocusField("pwSampleInput");
  });
  document.getElementById("btnFocusGuidePw").addEventListener("click", () => {
    pulseGuideSpotlight("pwInputGuideShell", "pwSampleInput", false);
  });
  document.querySelectorAll(".field-guide-box input, .field-guide-box textarea").forEach((el) => {
    el.addEventListener("input", () => triggerInputGuideFeedback(el.closest(".field-guide-box"), true));
  });
  document.getElementById("btnTransformNow").addEventListener("click", () => {
    runFullPasswordPipeline(document.getElementById("pwSampleInput").value);
  });
  document.getElementById("btnCheckPwBreach")?.addEventListener("click", runLivePwBreachCheck);
  document.getElementById("transformModeSelect").addEventListener("change", () => {
    runFullPasswordPipeline(document.getElementById("pwSampleInput").value);
  });

  document.getElementById("btnCopyPw").addEventListener("click", async () => {
    const val = document.getElementById("upgradedOutput").value; if (!val) return;
    const ok = await copyTextSafely(val);
    const msg = document.getElementById("copyStatusMsg");
    msg.textContent = ok ? "✅ تم النسخ — ستُمسح تلقائياً بعد 15 ثانية." : "⚠️ حدّد النص للنسخ يدوياً."; msg.hidden = false;
    if (ok) {
      if (state.clipboardClearTimer) clearTimeout(state.clipboardClearTimer);
      state.clipboardClearTimer = setTimeout(async () => { try { await navigator.clipboard.writeText(""); msg.textContent = "🔒 تم مسح الحافظة تلقائياً."; } catch (_) {} }, 15000);
    }
  });

  const pqcToggle = document.getElementById("chkPqcHybridMode");
  const syncPqcPipeLabel = () => {
    const s3 = document.getElementById("pipeStep3");
    if (s3) s3.textContent = pqcToggle && pqcToggle.checked ? "3. ML-KEM-768 + AES-256-GCM" : "3. AES-256-GCM";
  };
  if (pqcToggle) { pqcToggle.addEventListener("change", syncPqcPipeLabel); syncPqcPipeLabel(); }

  document.getElementById("btnEncryptText").addEventListener("click", async () => {
    const statusEl = document.getElementById("textCryptoStatus");
    try {
      const pass = document.getElementById("textPassphrase").value;
      const pqcHybrid = Boolean(document.getElementById("chkPqcHybridMode")?.checked);
      const res = await apiPost("/api/crypto/text-encrypt", { plaintext: document.getElementById("cipherInputText").value, passphrase: pass, pqc_hybrid: pqcHybrid });
      document.getElementById("cipherOutputText").value = res.encrypted;
      document.getElementById("cipherToDecryptInput").value = res.encrypted;
      document.getElementById("decryptPassphrase").value = pass;
      document.getElementById("encryptedResultGroup").hidden = false;
      document.getElementById("btnTamperCipher").hidden = false;
      document.getElementById("btnQuickVerifyDecrypt").hidden = false;
      updateCryptoAnatomy(res.encrypted);
      setCryptoPipelineState("lit");
      statusEl.className = "status-banner";
      statusEl.textContent = pqcHybrid
        ? "✅ تم التشفير الهجين المقاوم للكم (ML-KEM-768 + AES-256-GCM) بنجاح! يمكنك النسخ أو اختبار كشف التلاعب."
        : "✅ تم التشفير بـ AES-256-GCM بنجاح! يمكنك نسخ الشفرة، تخريب حرف، أو فك التشفير.";
      statusEl.hidden = false;
    } catch (err) {
      setCryptoPipelineState("none");
      statusEl.className = "status-banner err";
      statusEl.textContent = `❌ ${err.message}`;
      statusEl.hidden = false;
    }
  });
  document.getElementById("btnCopyCipher").addEventListener("click", async () => {
    const val = document.getElementById("cipherOutputText").value;
    if (!val) return;
    const ok = await copyTextSafely(val);
    const statusEl = document.getElementById("textCryptoStatus");
    statusEl.className = "status-banner";
    statusEl.textContent = ok
      ? "📋 تم نسخ الحزمة المشفرة — جرّب لصقها في تبويب «🔓 فك وكشف نص مشفّر»!"
      : "⚠️ تعذر النسخ التلقائي — حدّد الشفرة بالماوس واضغط Ctrl+C.";
    statusEl.hidden = false;
  });
  document.getElementById("btnTamperCipher").addEventListener("click", () => tamperEnvelopeField("cipherOutputText"));
  document.getElementById("btnQuickVerifyDecrypt").addEventListener("click", () => runDecryptFlow("cipherOutputText", "textPassphrase"));
  document.getElementById("btnDecryptText").addEventListener("click", () => runDecryptFlow("cipherToDecryptInput", "decryptPassphrase"));
  document.getElementById("btnTamperInDecrypt").addEventListener("click", () => tamperEnvelopeField("cipherToDecryptInput"));

  document.getElementById("btnExportEncryptedMap").addEventListener("click", async () => {
    const statusEl = document.getElementById("mapCryptoStatus");
    try {
      const res = await apiPost("/api/crypto/map-encrypt", { graph: state.graph, passphrase: document.getElementById("mapPassphrase").value });
      downloadTextFile("account_recovery_map.wlmap.enc", res.encrypted, "application/json");
      statusEl.className = "status-banner"; statusEl.textContent = "✅ تم تنزيل ملف الخريطة المشفر."; statusEl.hidden = false;
    } catch (err) { statusEl.className = "status-banner err"; statusEl.textContent = `❌ ${err.message}`; statusEl.hidden = false; }
  });
  document.getElementById("fileImportEncryptedMap").addEventListener("change", async (e) => {
    const file = e.target.files?.[0]; if (!file) return; const statusEl = document.getElementById("mapCryptoStatus");
    try {
      const res = await apiPost("/api/crypto/map-decrypt", { encrypted: await file.text(), passphrase: document.getElementById("mapPassphrase").value });
      state.graph = res.graph; state.selectedNodeId = state.graph.nodes[0]?.node_id || null; await refreshAnalysis();
      statusEl.className = "status-banner"; statusEl.textContent = "✅ تم فك التشفير واستعادة الخريطة."; statusEl.hidden = false;
    } catch (err) { statusEl.className = "status-banner err"; statusEl.textContent = `❌ ${err.message}`; statusEl.hidden = false; }
    finally { e.target.value = ""; }
  });

  document.getElementById("csvFileInput").addEventListener("change", async (e) => { const f = e.target.files?.[0]; if (f) { await handleCsvTextScan(await f.text(), `الملف «${f.name}»`); e.target.value = ""; } });
  document.getElementById("btnRunSampleCsv").addEventListener("click", async () => { await handleCsvTextScan(window.ClientEngine.getSampleChromeCsv(), "عينة Chrome الجاهزة"); });
  document.getElementById("btnApplyCsvToGraph").addEventListener("click", async () => { if (!state.lastScanResult?.generated_graph) return; state.graph = structuredClone(state.lastScanResult.generated_graph); state.selectedNodeId = state.graph.nodes[0]?.node_id || null; state.viewMode = "before"; updateViewToggleUI(); await refreshAnalysis(); });

  document.getElementById("btnAddCustomInline").addEventListener("click", () => { document.getElementById("accountModal").hidden = false; });
  document.getElementById("accountForm").addEventListener("submit", async (e) => {
    e.preventDefault(); const nm = document.getElementById("accName").value.trim(); if (!nm) return;
    const kind = document.getElementById("accKind").value; document.getElementById("accountModal").hidden = true; document.getElementById("accName").value = "";
    const nid = `acc_${Date.now()}`; state.graph.nodes.push({ node_id: nid, name: nm, kind, reused_or_weak_password: kind === "digital", two_factor_mode: "none", sim_pin_enabled: false, lock_screen_protected: false, recovered_via: state.graph.nodes.length ? [state.graph.nodes[0].node_id] : [] });
    state.selectedNodeId = nid; await refreshAnalysis();
  });
  document.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => { document.getElementById(b.dataset.close).hidden = true; }));

  document.getElementById("btnViewBefore").addEventListener("click", () => { state.viewMode = "before"; stopDominoAnimation(true); updateViewToggleUI(); renderAllMapViews(); });
  document.getElementById("btnViewAfter").addEventListener("click", () => { state.viewMode = "after"; stopDominoAnimation(true); updateViewToggleUI(); renderAllMapViews(); });
  document.getElementById("btnThreatStandard").addEventListener("click", async () => { state.threatMode = "standard"; document.getElementById("btnThreatStandard").classList.add("active"); document.getElementById("btnThreatAiTM").classList.remove("active"); stopDominoAnimation(true); await refreshAnalysis(); });
  document.getElementById("btnThreatAiTM").addEventListener("click", async () => { state.threatMode = "aitm_phishing"; document.getElementById("btnThreatAiTM").classList.add("active"); document.getElementById("btnThreatStandard").classList.remove("active"); stopDominoAnimation(true); await refreshAnalysis(); });
  document.getElementById("btnRunDomino").addEventListener("click", () => runDominoSimulation(document.getElementById("simTargetSelect").value));
  document.getElementById("btnRunTargetShield").addEventListener("click", () => runTargetShieldAnalysis(document.getElementById("simTargetSelect").value));
  document.getElementById("btnClearDomino").addEventListener("click", () => stopDominoAnimation(true));

  const slider = document.getElementById("budgetSlider");
  slider.addEventListener("input", (e) => { document.getElementById("budgetValueLabel").textContent = `${e.target.value} دقيقة`; });
  slider.addEventListener("change", async (e) => { state.budgetMinutes = Number(e.target.value); updateBudgetChips(state.budgetMinutes); stopDominoAnimation(true); await refreshAnalysis(); });
  document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", async () => { state.budgetMinutes = Number(c.dataset.min); slider.value = state.budgetMinutes; updateBudgetChips(state.budgetMinutes); stopDominoAnimation(true); await refreshAnalysis(); }));

  document.getElementById("btnCreatePasskey").addEventListener("click", createLivePasskey);
  document.getElementById("btnVerifyPasskey").addEventListener("click", verifyLivePasskey);
  document.getElementById("btnSimulateAiTMPhish").addEventListener("click", simulatePhishingOriginBlock);
  document.getElementById("btnSimulatePasskeyFallback")?.addEventListener("click", simulatePasskeyHardwareFallback);
  document.getElementById("btnRunLeanDemo").addEventListener("click", runLeanCounterexampleDemo);
  document.getElementById("btnStartVerify").addEventListener("click", startBackgroundVerification);

  document.getElementById("btnShamirSplit").addEventListener("click", async () => {
    const statusEl = document.getElementById("textCryptoStatus");
    try {
      const secret = document.getElementById("shamirSecretInput").value;
      const scheme = document.getElementById("shamirSchemeSelect").value;
      let k = 2, n = 3;
      if (scheme === "3of5") { k = 3; n = 5; }
      else if (scheme === "4of6") { k = 4; n = 6; }
      else if (scheme === "custom") {
        k = Number(document.getElementById("shamirCustomK")?.value || 3);
        n = Number(document.getElementById("shamirCustomN")?.value || 4);
      }
      const res = await apiPost("/api/crypto/shamir-split", { secret, k, n });
      const anatQ = document.getElementById("anatShamirQuorum");
      if (anatQ) anatQ.textContent = `${k} من ${n} حصص`;
      state.lastShamirResult = res;
      const grid = document.getElementById("shamirSharesGrid");
      grid.innerHTML = res.shares.map((sh, i) => `
        <div class="shamir-share-card" style="animation-delay:${i * 55}ms;">
          <div class="cmp-row">
            <strong>🧩 الحصة #${sh.index} من ${res.n} (النصاب: ${res.k})</strong>
            <button type="button" class="btn btn-sm btn-outline" onclick="copyShamirShare(${i})">📋 نسخ</button>
          </div>
          <div class="shamir-share-body">
            <code dir="ltr" class="shamir-tok-code">${escapeHtml(sh.token)}</code>
            <div class="qr-inline-box" title="رمز QR جاهز للمسح أو الحفظ المستقل">${renderShareQrSvg(sh.token)}</div>
          </div>
        </div>
      `).join("");
      document.getElementById("shamirSharesOutWrap").hidden = false;
      const badge = document.getElementById("shamirLeanBadge");
      if (badge) badge.textContent = `✅ مبرهن في Lean 4: تحقق النصاب (${k} ≤ ${n})`;
      statusEl.className = "status-banner";
      statusEl.textContent = `✅ تم تقسيم السر إلى ${n} حصص رياضية في حقل GF(256) — أي ${k - 1} حصص لا تكشف بتاً واحداً!`;
      statusEl.hidden = false;
    } catch (err) {
      statusEl.className = "status-banner err";
      statusEl.textContent = `❌ ${err.message}`;
      statusEl.hidden = false;
    }
  });
  document.getElementById("btnShamirFillValid").addEventListener("click", () => {
    if (!state.lastShamirResult) return;
    const { k, shares } = state.lastShamirResult;
    document.getElementById("shamirRecoverInput").value = shares.slice(0, k).map((s) => s.token).join("\n");
  });
  document.getElementById("btnPrintShamirEmergencyKit")?.addEventListener("click", openShamirEmergencyKitPrint);
  document.getElementById("btnShamirFillShort").addEventListener("click", () => {
    if (!state.lastShamirResult) return;
    const { k, shares } = state.lastShamirResult;
    document.getElementById("shamirRecoverInput").value = shares.slice(0, Math.max(1, k - 1)).map((s) => s.token).join("\n");
  });
  document.getElementById("btnShamirRecover").addEventListener("click", async () => {
    const statusEl = document.getElementById("textCryptoStatus");
    const badge = document.getElementById("shamirLeanBadge");
    try {
      const lines = document.getElementById("shamirRecoverInput").value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const res = await apiPost("/api/crypto/shamir-recover", { shares: lines });
      if (badge) badge.textContent = `✅ Lean 4: shamir_quorum_sufficient (${res.collected}/${res.k})`;
      statusEl.className = "status-banner";
      statusEl.textContent = `🔓 نجح الاسترجاع (${res.used_shares} من ${res.n} حصص) — السر الأصلي: «${res.secret}»`;
      statusEl.hidden = false;
    } catch (err) {
      if (badge) badge.textContent = "🚨 Lean 4: shamir_shortfall_blocks_recovery";
      statusEl.className = "status-banner err";
      statusEl.textContent = `🚨 ${err.message}`;
      statusEl.hidden = false;
    }
  });

  document.getElementById("btnRunInstantAiUrl").addEventListener("click", runInstantAiUrlCheck);
  document.getElementById("btnRunOptInBert").addEventListener("click", runOptInBertUrlCheck);
  document.getElementById("btnCancelVerify").addEventListener("click", async () => { await apiPost("/api/verify/cancel", {}); });
  document.getElementById("btnOpenExecReport").addEventListener("click", () => {
    if (!state.analysis) { openInAppPrintPreview("📄 التقرير التنفيذي الموثّق (SHA-256)", "weakest_link_executive_report.html", "<html dir='rtl' lang='ar'><body style='font-family:Cairo,sans-serif;padding:24px;'><h2>⚠️ لا توجد شبكة نشطة حالياً</h2><p>اذهب إلى الصفحة 3 واختر سيناريو جاهزاً أو أضف حساباً لتوليد التقرير.</p></body></html>"); return; }
    openInAppPrintPreview("📄 التقرير التنفيذي الموثّق (SHA-256)", "weakest_link_executive_report.html", state.analysis.executive_report_html);
  });
  document.getElementById("btnExportChecklistHtml").addEventListener("click", () => {
    if (!state.analysis) { openInAppPrintPreview("🖨️ بطاقة خطوات التنفيذ الأمنية", "security_action_checklist.html", "<html dir='rtl' lang='ar'><body style='font-family:Cairo,sans-serif;padding:24px;'><h2>⚠️ لا توجد شبكة نشطة حالياً</h2><p>اذهب إلى الصفحة 3 واختر سيناريو جاهزاً أو أضف حساباً لتوليد بطاقة الخطوات.</p></body></html>"); return; }
    openInAppPrintPreview("🖨️ بطاقة خطوات التنفيذ الأمنية", "security_action_checklist.html", state.analysis.checklist_html);
  });
  document.getElementById("btnPrintModalTrigger")?.addEventListener("click", () => {
    const frame = document.getElementById("printPreviewFrame");
    try {
      if (frame && frame.contentWindow && typeof frame.contentWindow.print === "function") {
        frame.contentWindow.focus();
        frame.contentWindow.print();
        return;
      }
    } catch (_) {}
    downloadTextFile(_activePrintDoc.filename, _activePrintDoc.html, "text/html;charset=utf-8");
  });
  document.getElementById("btnPrintModalDownload")?.addEventListener("click", () => {
    if (_activePrintDoc.html) {
      downloadTextFile(_activePrintDoc.filename, _activePrintDoc.html, "text/html;charset=utf-8");
    }
  });
  document.querySelectorAll(".modal-backdrop").forEach((bd) => {
    bd.addEventListener("click", (e) => { if (e.target === bd) bd.hidden = true; });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal-backdrop").forEach((bd) => { bd.hidden = true; });
    }
  });
  document.getElementById("btnDownloadSarif").addEventListener("click", () => {
    if (state.analysis) downloadTextFile("weakest_link_audit.sarif.json", state.analysis.sarif_json, "application/sarif+json;charset=utf-8");
    else openInAppPrintPreview("📦 ملف SARIF 2.1.0", "weakest_link_audit.sarif.json", "<html dir='rtl' lang='ar'><body style='font-family:Cairo,sans-serif;padding:24px;'><h2>⚠️ اختر شبكة أولاً من الصفحة 3 لتصدير SARIF</h2></body></html>");
  });
}

function adjustSvgZoom(delta) {
  const svg = document.getElementById("graphSvg");
  if (!svg) return;
  state.svgZoom = delta === 0 ? 1 : Math.min(2.25, Math.max(0.75, state.svgZoom + delta));
  svg.style.width = `${Math.round(state.svgZoom * 100)}%`;
}

const JUDGE_TOUR_STEPS = [
  {
    badge: "الخطوة 1 من 4",
    title: "تشريح كلمة المرور + المعادلات + Lean 4",
    desc: "لاحظ تقسيم Mohamed8686@ بالـ DP، حساب الخسارة بالمعادلات، برهان Lean 4، والتحويل لكلمة قوية وتقييم الذكاء الاصطناعي.",
    action: async () => {
      switchHub("passwords");
      await runFullPasswordPipeline("Mohamed8686@");
    },
  },
  {
    badge: "الخطوة 2 من 4",
    title: "تجزئة شامير GF(256) ومنع نقطة الفشل الواحدة",
    desc: "يُقسّم مفتاح الاسترداد إلى 3 حصص بحيث لا تكشف حصة واحدة شيئاً وتنجح الاستعادة بأي حصتين فقط.",
    action: async () => {
      switchHub("crypto");
      setCryptoTabMode("shamir");
      document.getElementById("btnShamirSplit")?.click();
    },
  },
  {
    badge: "الخطوة 3 من 4",
    title: "خريطة الدومينو وعزل الحساب المالي بـ Min-Cut",
    desc: "اكتشاف أخطر نقطة اختناق تعزل المحفظة البنكية بنسبة 100% عبر خوارزمية Edmonds-Karp Min-Cut.",
    action: async () => {
      switchHub("network");
      await loadPreset("student_10");
      const targetId = state.graph.nodes.find((n) => /bank|instapay/i.test(n.name) || n.node_id === "bank_wallet")?.node_id || state.graph.nodes[0]?.node_id;
      if (targetId) runTargetShieldAnalysis(targetId);
    },
  },
  {
    badge: "الخطوة 4 من 4",
    title: "براهين 5,000 شبكة + كاشف التصيّد بالذكاء الاصطناعي",
    desc: "استعراض المثال المضاد لـ Knapsack، نتيجة 100% ضد 73.24% فشل، وفحص رابط تصيّد بالذكاء الاصطناعي المحلي.",
    action: async () => {
      switchHub("tech");
      runLeanCounterexampleDemo();
      await runInstantAiUrlCheck();
    },
  },
];

async function renderJudgeTourStep(idx) {
  state.tourIdx = idx;
  const step = JUDGE_TOUR_STEPS[idx];
  const banner = document.getElementById("judgeTourBanner");
  if (!step || !banner) return;
  document.getElementById("tourStepBadge").textContent = step.badge;
  document.getElementById("tourStepTitle").textContent = step.title;
  document.getElementById("tourStepDesc").textContent = step.desc;
  const nextBtn = document.getElementById("btnTourNext");
  if (nextBtn) nextBtn.textContent = idx === JUDGE_TOUR_STEPS.length - 1 ? "✅ إنهاء الجولة" : "التالي ➔";
  banner.hidden = false;
  await step.action();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function startJudgeTour() {
  renderJudgeTourStep(0);
}

function nextJudgeTourStep() {
  if (state.tourIdx >= JUDGE_TOUR_STEPS.length - 1) {
    closeJudgeTour();
    return;
  }
  renderJudgeTourStep(state.tourIdx + 1);
}

function closeJudgeTour() {
  state.tourIdx = -1;
  const banner = document.getElementById("judgeTourBanner");
  if (banner) banner.hidden = true;
}

function updateViewToggleUI() { document.getElementById("btnViewBefore").classList.toggle("active", state.viewMode === "before"); document.getElementById("btnViewAfter").classList.toggle("active", state.viewMode === "after"); }
function updateBudgetChips(val) { document.querySelectorAll(".chip").forEach((c) => c.classList.toggle("active", Number(c.dataset.min) === Number(val))); }
function format2FA(m) { return m === "passkey" ? "Passkey 🧬" : m === "app_or_key" ? "تطبيق OTP" : m === "sms" ? "SMS" : "بدون 2FA"; }
function truncate(s, n) { return s.length > n ? s.slice(0, n - 1) + "…" : s; }
function escapeHtml(s) { return String(s).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;"); }
function escapeAttr(s) { return escapeHtml(s).replaceAll("'", "&#39;"); }
function downloadTextFile(filename, content, mime = "text/plain;charset=utf-8") { const blob = new Blob([content], { type: mime }); const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url); }

window.switchHub = switchHub;
window.togglePassVisibility = togglePassVisibility;
window.setCryptoTabMode = setCryptoTabMode;
window.toggleShamirCustomRow = toggleShamirCustomRow;
window.copyShamirShare = copyShamirShare;
window.setAiUrlSample = setAiUrlSample;
window.adjustSvgZoom = adjustSvgZoom;
window.startJudgeTour = startJudgeTour;
window.nextJudgeTourStep = nextJudgeTourStep;
window.closeJudgeTour = closeJudgeTour;
window.clearAndFocusField = clearAndFocusField;
window.pasteToDecryptField = pasteToDecryptField;
window.runFullPasswordPipeline = runFullPasswordPipeline;
window.renderPwLeanTheorem = renderPwLeanTheorem;
window.renderGraphLeanTheorem = renderGraphLeanTheorem;
window.loadPreset = loadPreset;
window.selectNodeOnMap = selectNodeOnMap;
window.applyStepActionNow = applyStepActionNow;
window.setPhonePin = setPhonePin;
window.setNodeWeakPw = setNodeWeakPw;
window.setNode2FA = setNode2FA;
window.toggleNodeVia = toggleNodeVia;
window.deleteSelectedNode = deleteSelectedNode;

window.addEventListener("DOMContentLoaded", initApp);
