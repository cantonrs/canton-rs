/* Canton Studio v2 — Live Read-Only Inspector + In-Memory Scenarios & Sandbox (DOM-only, zero external assets) */
(() => {
  "use strict";

  const WELCOME_STORAGE_KEY = "canton_studio_hide_welcome_v1";

  const ACS_COLUMNS = [
    { key: "contract_id", label: "contract_id", type: "id", visible: true },
    { key: "template", label: "template", type: "entity", visible: true },
    { key: "offset", label: "offset", type: "int64", visible: true },
    { key: "signatories", label: "signatories", type: "party[]", visible: true },
    { key: "observers", label: "observers", type: "party[]", visible: true },
    { key: "payload", label: "payload", type: "json", visible: true },
  ];

  const state = {
    view: "acs",
    liveReady: false,
    instanceName: "local",
    participantId: "",
    party: "",
    parties: [],
    allContracts: [],
    filteredContracts: [],
    selectedContract: null,
    contractSnippets: null,
    inspectorTab: "fields",
    sidebarTemplate: "",
    filters: [],
    updates: [],
    expandedUpdateKeys: new Set(),
    packages: [],
    packageDetails: {},
    selectedPackageId: null,
    knownTemplates: [],
    scenarios: [],
    executedScenarios: {},
    selectedScenarioId: null,
    scenarioSubTab: "table",
    expandedScenarioRows: new Set(),
    sandbox: { offset: 0, parties: [], contracts: [] },
    selectedSbxContract: null,
    ledgerEnd: 0,
    snippetTab: "curl",
    snippets: { cli: "", curl: "", ledgerApi: { method: "GET", path: "/v2/state/ledger-end" } },
    sseSource: null,
    ssePaused: false,
    pausedUpdates: [],
    modalContext: null,
    missingAuthParties: [],
  };

  const el = (id) => document.getElementById(id);

  function clearEl(target) {
    while (target && target.firstChild) target.removeChild(target.firstChild);
  }

  function node(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function shortId(s, keep) {
    if (!s || typeof s !== "string") return "—";
    const k = keep || 8;
    return s.length <= k * 2 + 3 ? s : s.slice(0, k) + "…" + s.slice(-6);
  }

  function shortParty(p) {
    if (!p || typeof p !== "string") return "—";
    const idx = p.indexOf("::");
    return idx > 0 ? p.slice(0, idx) : shortId(p, 7);
  }

  function shortTemplate(t) {
    if (!t || typeof t !== "string") return "—";
    const parts = t.replace(/^#/, "").split(":");
    return parts.length >= 3 ? parts.slice(1).join(":") : t;
  }

  function formatUptime(secs) {
    if (secs === undefined || secs === null || Number.isNaN(Number(secs))) return "—";
    const s = Math.max(0, Math.floor(Number(secs)));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return h + "h " + m + "m";
    if (m > 0) return m + "m " + r + "s";
    return r + "s";
  }

  function compactJsonPreview(obj) {
    if (!obj || typeof obj !== "object") return String(obj ?? "{}");
    const keys = Object.keys(obj);
    if (keys.length === 0) return "{}";
    const parts = keys.slice(0, 4).map((k) => {
      const v = obj[k];
      const disp = typeof v === "string" && v.includes("::") ? shortParty(v) : JSON.stringify(v);
      return k + ": " + disp;
    });
    return "{ " + parts.join(", ") + (keys.length > 4 ? ", +" + (keys.length - 4) + " more" : "") + " }";
  }

  let toastTimer = null;
  function showToast(msg) {
    const t = el("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 1900);
  }

  /* Subtle button-only state morph on copy — zero toast popup */
  async function copyText(text, triggerBtn) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      if (triggerBtn) {
        if (triggerBtn.classList.contains("btn-copy-icon")) {
          triggerBtn.classList.add("copied");
          if (triggerBtn._copyTimer) clearTimeout(triggerBtn._copyTimer);
          triggerBtn._copyTimer = setTimeout(() => triggerBtn.classList.remove("copied"), 1200);
        } else {
          const prev = triggerBtn.textContent;
          triggerBtn.textContent = "Copied";
          setTimeout(() => { triggerBtn.textContent = prev; }, 1100);
        }
      }
    } catch (_err) {}
  }

  function createCopyIconButton(getValueFn, label, extraClass) {
    const btn = node("button", "btn-copy-icon" + (extraClass ? " " + extraClass : ""));
    btn.type = "button";
    btn.title = label || "Copy";
    btn.setAttribute("aria-label", label || "Copy");
    btn.appendChild(node("span", "icon-copy"));
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const val = typeof getValueFn === "function" ? getValueFn() : getValueFn;
      copyText(val, btn);
    });
    return btn;
  }

  function makeCopyCell(display, fullValue, mono, label, wrapFull) {
    const wrap = node("div", wrapFull ? "cell-flex cell-flex-wrap" : "cell-flex");
    const span = node("span", (wrapFull ? "cell-full" : "cell-trunc") + (mono ? " mono" : ""), display);
    span.title = fullValue || display;
    wrap.appendChild(span);
    if (fullValue) {
      wrap.appendChild(createCopyIconButton(fullValue, label || "Copy", "cell-copy-btn"));
    }
    return wrap;
  }

  function makeCodeBlockWithCopy(codeText, copyLabel, extraPreCls) {
    const wrap = node("div", "code-wrap");
    const pre = node("pre", "code-box" + (extraPreCls ? " " + extraPreCls : ""));
    const preCode = node("code", "", codeText || "");
    pre.appendChild(preCode);
    wrap.appendChild(createCopyIconButton(() => preCode.textContent, copyLabel || "Copy", "code-copy-floating"));
    wrap.appendChild(pre);
    return wrap;
  }

  function showError(msg) {
    const b = el("global-error");
    if (!msg) {
      b.textContent = "";
      b.classList.add("hidden");
    } else {
      b.textContent = msg;
      b.classList.remove("hidden");
    }
  }

  async function apiGet(path, skipGlobalSnippet) {
    const res = await fetch(path, { method: "GET", headers: { Accept: "application/json" } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    if (!skipGlobalSnippet && data && data.snippets) setSnippets(data.snippets);
    return data;
  }

  function setSnippets(snip) {
    if (!snip) return;
    state.snippets = snip;
    const ref = snip.ledgerApi ? (snip.ledgerApi.method + " " + snip.ledgerApi.path) : "";
    el("snippet-api-ref").textContent = ref;
    if (ref && el("status-api-label")) el("status-api-label").textContent = ref;
    renderSnippetCode();
  }

  function renderSnippetCode() {
    el("snippet-code-text").textContent =
      state.snippetTab === "cli" ? (state.snippets.cli || "") : (state.snippets.curl || "");
  }

  function buildPartyPills(parties) {
    const wrap = node("div", "party-pills");
    if (!Array.isArray(parties) || parties.length === 0) {
      wrap.appendChild(node("span", "muted", "—"));
      return wrap;
    }
    parties.forEach((p) => {
      const pill = node("span", "party-pill", shortParty(p));
      pill.title = p;
      wrap.appendChild(pill);
    });
    return wrap;
  }

  function renderJsonBox(val) {
    const box = node("div", "json-box");
    box.appendChild(createCopyIconButton(() => JSON.stringify(val ?? {}, null, 2), "Copy JSON", "code-copy-floating"));
    box.appendChild(buildJsonDom(val));
    return box;
  }

  function buildPayloadTable(arg) {
    const obj = (arg && typeof arg === "object") ? arg : {};
    const keys = Object.keys(obj);
    const ftbl = node("table", "inspector-kv-table");
    const ftb = document.createElement("tbody");
    if (keys.length === 0) {
      const r = document.createElement("tr");
      r.appendChild(node("td", "ik-key", "(empty)"));
      r.appendChild(node("td", "ik-val mono muted", "{}"));
      ftb.appendChild(r);
      ftbl.appendChild(ftb);
      return ftbl;
    }
    keys.forEach((k) => {
      const r = node("tr", "kv-grid-row");
      r.appendChild(node("td", "ik-key", k));
      const vtd = node("td", "ik-val");
      const v = obj[k];
      if (typeof v === "string") {
        vtd.appendChild(makeCopyCell(v, v, true, "Copy " + k, true));
      } else if (typeof v === "object" && v !== null) {
        vtd.appendChild(renderJsonBox(v));
      } else {
        const raw = String(v);
        vtd.appendChild(makeCopyCell(raw, raw, true, "Copy " + k, true));
      }
      r.appendChild(vtd);
      ftb.appendChild(r);
    });
    ftbl.appendChild(ftb);
    return ftbl;
  }

  function buildJsonDom(val) {
    if (val === null || val === undefined) return node("span", "muted", "null");
    if (typeof val === "string") return node("span", "json-v-str", JSON.stringify(val));
    if (typeof val === "number" || typeof val === "boolean") return node("span", "json-v-num", String(val));
    if (Array.isArray(val)) {
      if (val.length === 0) return node("span", "muted", "[]");
      const wrap = node("div", "json-indent");
      val.forEach((item, idx) => {
        const line = node("div", "json-line");
        line.appendChild(node("span", "json-k", "[" + idx + "]"));
        line.appendChild(buildJsonDom(item));
        wrap.appendChild(line);
      });
      return wrap;
    }
    if (typeof val === "object") {
      const keys = Object.keys(val);
      if (keys.length === 0) return node("span", "muted", "{}");
      const wrap = node("div", "json-indent");
      keys.forEach((k) => {
        const line = node("div", "json-line");
        line.appendChild(node("span", "json-k", k + ":"));
        line.appendChild(buildJsonDom(val[k]));
        wrap.appendChild(line);
      });
      return wrap;
    }
    return node("span", "", String(val));
  }

  function enhanceSelects(root) {
    (root || document).querySelectorAll("select.studio-select").forEach((sel) => {
      if (sel.parentElement && sel.parentElement.classList.contains("select-wrap")) return;
      const wrap = document.createElement("div");
      wrap.className = "select-wrap"
        + (sel.classList.contains("select-block") ? " select-wrap-block" : "")
        + (sel.classList.contains("select-xs") ? " select-wrap-xs" : "");
      sel.parentNode.insertBefore(wrap, sel);
      wrap.appendChild(sel);
    });
  }

  /* ── Built-in Demo Scenarios & Sandbox Seed (works even before backend reload) ── */

  const P_BANK = "Bank::1220150eefc4d6986fc0d11a211191931cd687faad2efc4de22a57b2d625eff59400";
  const P_INV = "Investor::12207a88b9102cde4519a0312bc88901fedcba9876543210fedcba09876543211122";
  const P_EXCH = "Exchange::1220ff9120ab44123c9081de7765a30bc1129044ff12aa9801bc3344de5566aa7788";
  const P_CUST = "Custodian::12203344aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";
  const P_REG = "Regulator::122099887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";

  const DEMO_SCENARIOS = [
    {
      id: "STO.Test:bondLifecycleAndCoupon",
      module: "STO.Test",
      name: "bondLifecycleAndCoupon",
      package: "sto-issuance v2.4.0",
      description: "Issues a KTB security token bond, pays a non-consuming Q4 coupon, and transfers ownership (1 archived + 2 active contracts).",
      status: "PASS",
      durationMs: 4.2,
      parties: ["Bank", "Custodian", "Investor", "Exchange", "Regulator"],
      returnValue: { finalBondCid: "#2:0", couponReceiptCid: "#1:1", settled: true },
      logs: [
        "trace: [1/3] KYC verified for Investor & Exchange",
        "trace: [2/3] Bond KR7005930003 issued (500,000,000 KRW)",
        "trace: [3/3] Secondary transfer Investor -> Exchange completed; original #0:0 archived",
      ],
      contracts: [
        {
          contractId: "#0:0",
          template: "STO.Issuance:SecurityTokenBond",
          active: false,
          createdOffset: 1,
          archivedOffset: 3,
          witnesses: ["Bank", "Custodian", "Investor", "Regulator"],
          fields: { issuer: "Bank", registrar: "Custodian", investor: "Investor", isin: "KR7005930003", ticker: "KTB-27A", faceValue: "500000000.00", couponRateBps: "365", currency: "KRW" },
        },
        {
          contractId: "#1:1",
          template: "STO.Issuance:CouponReceipt",
          active: true,
          createdOffset: 2,
          archivedOffset: null,
          witnesses: ["Bank", "Investor", "Regulator"],
          fields: { issuer: "Bank", investor: "Investor", regulator: "Regulator", isin: "KR7005930003", periodLabel: "2026-Q4", payoutAmount: "4562500.00", currency: "KRW" },
        },
        {
          contractId: "#2:0",
          template: "STO.Issuance:SecurityTokenBond",
          active: true,
          createdOffset: 3,
          archivedOffset: null,
          witnesses: ["Bank", "Custodian", "Exchange", "Regulator"],
          fields: { issuer: "Bank", registrar: "Custodian", investor: "Exchange", isin: "KR7005930003", ticker: "KTB-27A", faceValue: "500000000.00", couponRateBps: "365", currency: "KRW" },
        },
      ],
      transactions: [
        { step: 1, kind: "submit", actAs: ["Bank", "Custodian"], summary: "Create STO.Issuance:SecurityTokenBond (#0:0)", status: "OK" },
        { step: 2, kind: "submit", actAs: ["Bank"], summary: "Exercise PayCoupon on #0:0 (non-consuming) -> Created CouponReceipt (#1:1)", status: "OK" },
        { step: 3, kind: "submit", actAs: ["Investor", "Custodian"], summary: "Exercise TransferBond on #0:0 (consuming) -> Archived #0:0, Created #2:0", status: "OK" },
      ],
    },
    {
      id: "Settlement.Test:atomicDvpSwap",
      module: "Settlement.Test",
      name: "atomicDvpSwap",
      package: "dvp-settlement v1.2.0",
      description: "Atomic Delivery-versus-Payment swap between Investor and Exchange with sub-transaction privacy against Regulator.",
      status: "PASS",
      durationMs: 3.8,
      parties: ["Bank", "Investor", "Exchange", "Custodian", "Regulator"],
      returnValue: { cashNewOwner: "Investor", assetNewOwner: "Exchange", atomic: true },
      logs: [
        "trace: Proposal created at #1:0; Regulator cannot see private cash leg #0:0",
        "trace: AcceptAndSettle atomically swapped USD 75,000 for 100 KTB-27A",
      ],
      contracts: [
        {
          contractId: "#0:0",
          template: "AssetHolding:AssetHolding",
          active: false,
          createdOffset: 1,
          archivedOffset: 3,
          witnesses: ["Bank", "Exchange"],
          fields: { issuer: "Bank", owner: "Exchange", assetSymbol: "USD", amount: "75000.00" },
        },
        {
          contractId: "#1:0",
          template: "Settlement.DvP:DvPProposal",
          active: false,
          createdOffset: 2,
          archivedOffset: 3,
          witnesses: ["Investor", "Exchange", "Custodian"],
          fields: { proposer: "Investor", counterparty: "Exchange", deliverAsset: "KTB-27A", deliverQty: "100.00", receiveAmount: "75000.00" },
        },
        {
          contractId: "#2:1",
          template: "AssetHolding:AssetHolding",
          active: true,
          createdOffset: 3,
          archivedOffset: null,
          witnesses: ["Bank", "Investor"],
          fields: { issuer: "Bank", owner: "Investor", assetSymbol: "USD", amount: "75000.00" },
        },
        {
          contractId: "#2:2",
          template: "Splice.Token:Holding",
          active: true,
          createdOffset: 3,
          archivedOffset: null,
          witnesses: ["Custodian", "Exchange"],
          fields: { registrar: "Custodian", owner: "Exchange", instrumentId: "KTB-27A", quantity: "100.00", locked: "false" },
        },
      ],
      transactions: [
        { step: 1, kind: "submit", actAs: ["Bank", "Exchange"], summary: "Create AssetHolding USD 75,000 (#0:0)", status: "OK" },
        { step: 2, kind: "submit", actAs: ["Investor"], summary: "Create DvPProposal (#1:0)", status: "OK" },
        { step: 3, kind: "submit", actAs: ["Exchange", "Custodian"], summary: "Exercise AcceptAndSettle on #1:0 -> Archived #0:0 & #1:0, Created #2:1 & #2:2", status: "OK" },
      ],
    },
    {
      id: "AssetHolding.Test:unauthorizedTransferGuard",
      module: "AssetHolding.Test",
      name: "unauthorizedTransferGuard",
      package: "sample-contract v0.1.0",
      description: "Verifies that single-party submit without co-signatory fails via submitMustFail, then succeeds with multi-party actAs.",
      status: "PASS",
      durationMs: 2.1,
      parties: ["Bank", "Investor", "Exchange"],
      returnValue: { rejectedSingleParty: true, authorizedHoldingCid: "#1:0" },
      logs: [
        "trace: submitMustFail [Bank] -> DAML_AUTHORIZATION_ERROR (missing Investor) verified",
        "trace: submitMulti [Bank, Investor] -> Created #1:0",
      ],
      contracts: [
        {
          contractId: "#1:0",
          template: "AssetHolding:AssetHolding",
          active: true,
          createdOffset: 2,
          archivedOffset: null,
          witnesses: ["Bank", "Investor"],
          fields: { issuer: "Bank", owner: "Investor", assetSymbol: "CC-USD", amount: "250000.00" },
        },
      ],
      transactions: [
        { step: 1, kind: "submitMustFail", actAs: ["Bank"], summary: "Rejected missing signatory Investor (expected guard pass)", status: "EXPECTED_FAIL" },
        { step: 2, kind: "submitMulti", actAs: ["Bank", "Investor"], summary: "Create AssetHolding (#1:0)", status: "OK" },
      ],
    },
    {
      id: "Compliance.Test:subTransactionPrivacyAudit",
      module: "Compliance.Test",
      name: "subTransactionPrivacyAudit",
      package: "sample-contract v0.1.0",
      description: "Proves Regulator sees KYC attestations & coupon receipts while private cash balances remain undisclosed.",
      status: "PASS",
      durationMs: 2.9,
      parties: ["Bank", "Custodian", "Investor", "Regulator"],
      returnValue: { regulatorVisibleCount: 1, investorVisibleCount: 2 },
      logs: [
        "trace: KycAttestation #0:0 disclosed to Regulator",
        "trace: Private cash holding #1:0 hidden from Regulator",
      ],
      contracts: [
        {
          contractId: "#0:0",
          template: "AssetHolding:KycAttestation",
          active: true,
          createdOffset: 1,
          archivedOffset: null,
          witnesses: ["Custodian", "Investor", "Regulator"],
          fields: { provider: "Custodian", subject: "Investor", jurisdiction: "KR", riskTier: "INSTITUTIONAL_TIER_1" },
        },
        {
          contractId: "#1:0",
          template: "Splice.Token:Holding",
          active: true,
          createdOffset: 2,
          archivedOffset: null,
          witnesses: ["Bank", "Investor"],
          fields: { registrar: "Bank", owner: "Investor", instrumentId: "USDC", quantity: "1200000.00", locked: "false" },
        },
      ],
      transactions: [
        { step: 1, kind: "submit", actAs: ["Custodian"], summary: "Create KycAttestation (#0:0)", status: "OK" },
        { step: 2, kind: "submit", actAs: ["Bank", "Investor"], summary: "Create private Holding (#1:0)", status: "OK" },
      ],
    },
    {
      id: "Market.Test:bootstrapInstitutionalDesk",
      module: "Market.Test",
      name: "bootstrapInstitutionalDesk",
      package: "token-standard v0.10.1",
      description: "Seeds 5 institutional parties, mints treasury holdings, and locks collateral for margin trading.",
      status: "PASS",
      durationMs: 5.4,
      parties: ["Bank", "Custodian", "Investor", "Exchange", "Regulator"],
      returnValue: { seededContracts: 3, totalLockedUsd: "500000.00" },
      logs: [
        "trace: Allocated 5 institutional parties",
        "trace: Minted & locked USD 500,000 margin collateral for Exchange clearing",
      ],
      contracts: [
        {
          contractId: "#0:0",
          template: "AssetHolding:Ping",
          active: true,
          createdOffset: 1,
          archivedOffset: null,
          witnesses: ["Bank", "Exchange"],
          fields: { sender: "Bank", receiver: "Exchange" },
        },
        {
          contractId: "#1:0",
          template: "Splice.Token:Holding",
          active: false,
          createdOffset: 2,
          archivedOffset: 3,
          witnesses: ["Bank", "Investor"],
          fields: { registrar: "Bank", owner: "Investor", instrumentId: "USD", quantity: "500000.00", locked: "false" },
        },
        {
          contractId: "#2:0",
          template: "Splice.Token:Holding",
          active: true,
          createdOffset: 3,
          archivedOffset: null,
          witnesses: ["Bank", "Investor", "Exchange"],
          fields: { registrar: "Bank", owner: "Investor", instrumentId: "USD", quantity: "500000.00", locked: "true" },
        },
      ],
      transactions: [
        { step: 1, kind: "submit", actAs: ["Bank"], summary: "Create Ping connectivity check (#0:0)", status: "OK" },
        { step: 2, kind: "submitMulti", actAs: ["Bank", "Investor"], summary: "Mint unlocked Holding (#1:0)", status: "OK" },
        { step: 3, kind: "submit", actAs: ["Investor"], summary: "Exercise Lock on #1:0 -> Archived #1:0, Created locked #2:0", status: "OK" },
      ],
    },
    {
      id: "Coupon.Test:couponDayCountAssertion",
      module: "Coupon.Test",
      name: "couponDayCountAssertion",
      package: "sto-issuance v2.4.0",
      description: "Checks ACT/365 vs ACT/360 day-count convention on quarterly KTB coupon accrual.",
      status: "FAIL",
      durationMs: 1.7,
      parties: ["Bank", "Custodian", "Investor"],
      returnValue: null,
      logs: [
        "trace: [1/2] Bond KR7005930003 issued (500,000,000 KRW @ 365 bps)",
        "trace: [2/2] AssertionFailed: expected 4562500.00 (ACT/365), got 4500000.00 (ACT/360)",
      ],
      contracts: [
        {
          contractId: "#0:0",
          template: "STO.Issuance:SecurityTokenBond",
          active: true,
          createdOffset: 1,
          archivedOffset: null,
          witnesses: ["Bank", "Custodian", "Investor"],
          fields: { issuer: "Bank", registrar: "Custodian", investor: "Investor", isin: "KR7005930003", ticker: "KTB-27A", faceValue: "500000000.00", couponRateBps: "365", currency: "KRW" },
        },
      ],
      transactions: [
        { step: 0, txId: "TX #0", kind: "submitMulti", actAs: ["Bank", "Custodian"], summary: "Create SecurityTokenBond (#0:0)", status: "OK" },
        { step: 1, txId: "ASSERT #1", kind: "assertEq", actAs: ["Bank"], status: "FAIL", failReason: "AssertionFailed at Coupon/Test.daml:29:5 — expected ACT/365 payout 4562500.00, actual 4500000.00" },
      ],
    },
  ];

  const DEMO_TEMPLATES = [
    {
      templateId: "#sample-contract:AssetHolding:Ping",
      shortKey: "AssetHolding:Ping",
      shortName: "AssetHolding:Ping (2 cols)",
      signatoryFields: ["sender"],
      observerFields: ["receiver"],
      fields: [
        { name: "sender", type: "Party" },
        { name: "receiver", type: "Party" },
      ],
      choices: [
        { name: "Respond", consuming: true, controllers: ["receiver"], argFields: [] },
        { name: "Archive", consuming: true, controllers: ["sender"], argFields: [] },
      ],
    },
    {
      templateId: "#sample-contract:AssetHolding:KycAttestation",
      shortKey: "AssetHolding:KycAttestation",
      shortName: "AssetHolding:KycAttestation (4 cols)",
      signatoryFields: ["provider"],
      observerFields: ["subject"],
      fields: [
        { name: "provider", type: "Party" },
        { name: "subject", type: "Party" },
        { name: "jurisdiction", type: "Text" },
        { name: "riskTier", type: "Text" },
      ],
      choices: [
        { name: "RevokeKyc", consuming: true, controllers: ["provider"], argFields: [{ name: "reason", type: "Text" }] },
      ],
    },
    {
      templateId: "#token-standard:Splice.Token:Holding",
      shortKey: "Splice.Token:Holding",
      shortName: "Splice.Token:Holding (5 cols)",
      signatoryFields: ["registrar", "owner"],
      observerFields: [],
      fields: [
        { name: "registrar", type: "Party" },
        { name: "owner", type: "Party" },
        { name: "instrumentId", type: "Text" },
        { name: "quantity", type: "Numeric 10" },
        { name: "locked", type: "Bool" },
      ],
      choices: [
        { name: "Transfer", consuming: true, controllers: ["owner"], argFields: [{ name: "newOwner", type: "Party" }, { name: "amount", type: "Numeric 10" }] },
        { name: "Archive", consuming: true, controllers: ["registrar", "owner"], argFields: [] },
      ],
    },
    {
      templateId: "#sample-contract:AssetHolding:AssetHolding",
      shortKey: "AssetHolding:AssetHolding",
      shortName: "AssetHolding:AssetHolding (5 cols)",
      signatoryFields: ["issuer", "owner"],
      observerFields: ["auditor"],
      fields: [
        { name: "issuer", type: "Party" },
        { name: "owner", type: "Party" },
        { name: "auditor", type: "Party" },
        { name: "assetSymbol", type: "Text" },
        { name: "amount", type: "Decimal" },
      ],
      choices: [
        { name: "Transfer", consuming: true, controllers: ["owner"], argFields: [{ name: "newOwner", type: "Party" }] },
        { name: "Archive", consuming: true, controllers: ["issuer", "owner"], argFields: [] },
      ],
    },
    {
      templateId: "#sto-issuance:STO.Issuance:SecurityTokenBond",
      shortKey: "STO.Issuance:SecurityTokenBond",
      shortName: "STO.Issuance:SecurityTokenBond (14 cols)",
      signatoryFields: ["issuer", "registrar"],
      observerFields: ["investor", "regulator"],
      fields: [
        { name: "issuer", type: "Party" },
        { name: "registrar", type: "Party" },
        { name: "investor", type: "Party" },
        { name: "regulator", type: "Party" },
        { name: "isin", type: "Text" },
        { name: "ticker", type: "Text" },
        { name: "series", type: "Text" },
        { name: "faceValue", type: "Decimal" },
        { name: "couponRateBps", type: "Int64" },
        { name: "currency", type: "Text" },
        { name: "issueDate", type: "Date" },
        { name: "maturityDate", type: "Date" },
        { name: "kycTier", type: "Text" },
        { name: "transferRestricted", type: "Bool" },
      ],
      choices: [
        { name: "PayCoupon", consuming: false, controllers: ["issuer"], argFields: [{ name: "periodLabel", type: "Text" }, { name: "payoutAmount", type: "Decimal" }] },
        { name: "TransferBond", consuming: true, controllers: ["investor", "registrar"], argFields: [{ name: "newInvestor", type: "Party" }] },
      ],
    },
  ];

  function createDemoSandboxSeed() {
    return {
      offset: 4,
      parties: [P_BANK, P_INV, P_EXCH, P_CUST, P_REG],
      contracts: [
        {
          contractId: "sbx-0004",
          templateId: "#sto-issuance:STO.Issuance:SecurityTokenBond",
          active: true,
          createdAtOffset: 4,
          archivedAtOffset: null,
          archivedByChoice: null,
          signatories: [P_BANK, P_CUST],
          observers: [P_INV, P_REG],
          witnessParties: [P_BANK, P_CUST, P_INV, P_REG],
          createArgument: {
            issuer: P_BANK, registrar: P_CUST, investor: P_INV, regulator: P_REG,
            isin: "KR7005930003", ticker: "KTB-27A", series: "2026-S1", faceValue: "500000000.00",
            couponRateBps: "365", currency: "KRW", issueDate: "2026-01-15", maturityDate: "2027-11-01",
            kycTier: "TIER_1", transferRestricted: "false",
          },
        },
        {
          contractId: "sbx-0003",
          templateId: "#sample-contract:AssetHolding:AssetHolding",
          active: true,
          createdAtOffset: 3,
          archivedAtOffset: null,
          archivedByChoice: null,
          signatories: [P_BANK, P_INV],
          observers: [P_REG],
          witnessParties: [P_BANK, P_INV, P_REG],
          createArgument: { issuer: P_BANK, owner: P_INV, auditor: P_REG, assetSymbol: "CC-USD", amount: "250000.00" },
        },
        {
          contractId: "sbx-0002",
          templateId: "#token-standard:Splice.Token:Holding",
          active: true,
          createdAtOffset: 2,
          archivedAtOffset: null,
          archivedByChoice: null,
          signatories: [P_BANK, P_EXCH],
          observers: [],
          witnessParties: [P_BANK, P_EXCH],
          createArgument: { registrar: P_BANK, owner: P_EXCH, instrumentId: "USDC", quantity: "85000.00", locked: "false" },
        },
        {
          contractId: "sbx-0001",
          templateId: "#sample-contract:AssetHolding:Ping",
          active: false,
          createdAtOffset: 1,
          archivedAtOffset: 2,
          archivedByChoice: "Respond",
          signatories: [P_BANK],
          observers: [P_INV],
          witnessParties: [P_BANK, P_INV],
          createArgument: { sender: P_BANK, receiver: P_INV },
        },
      ],
    };
  }

  /* ── Compact Startup Status Modal ───────────────────────────────────── */

  function refreshWelcomeModalStatus() {
    el("welcome-dot").className = "status-dot " + (state.liveReady ? "dot-ok" : "dot-warn");
    el("ws-participant").textContent = state.liveReady
      ? (state.instanceName + " · " + shortParty(state.participantId) + " · offset " + state.ledgerEnd)
      : "Unreachable (Lab only)";
    el("ws-live-policy").textContent = "Read-Only";
    const sbxActive = (state.sandbox.contracts || []).filter((c) => c.active).length;
    el("ws-lab-state").textContent =
      "In-Memory · " + state.scenarios.length + " Scenarios, " + sbxActive + " Contracts";
  }

  function openWelcomeModal(force) {
    let hiddenPref = false;
    try { hiddenPref = localStorage.getItem(WELCOME_STORAGE_KEY) === "1"; } catch (_e) {}
    if (!force && hiddenPref) return;
    el("welcome-dont-show").checked = hiddenPref;
    refreshWelcomeModalStatus();
    el("welcome-modal-backdrop").classList.remove("hidden");
  }

  function closeWelcomeModal() {
    const dontShow = el("welcome-dont-show").checked;
    try {
      if (dontShow) localStorage.setItem(WELCOME_STORAGE_KEY, "1");
      else localStorage.removeItem(WELCOME_STORAGE_KEY);
    } catch (_e) {}
    el("welcome-modal-backdrop").classList.add("hidden");
  }

  /* ── Cluster Health & Nodes Grid ────────────────────────────────────── */

  async function loadHealthAndNodes() {
    try {
      const env = await apiGet("/api/v1/health", state.view !== "nodes");
      const d = env.data || {};
      state.liveReady = Boolean(d.ready);
      state.instanceName = d.instance || "localnet";
      state.participantId = d.participantId || "p1";

      el("health-dot").className = "status-dot " + (state.liveReady ? "dot-ok" : "dot-warn");
      el("nodes-kpi-health").textContent = state.liveReady ? "Ready" : "Degraded";
      el("crumb-instance").textContent = state.instanceName;

      el("ctx-participant").textContent = shortParty(state.participantId);
      el("ctx-participant").title = "Participant ID: " + state.participantId;

      state.ledgerEnd = Number(d.ledgerEndOffset || 0);
      el("ctx-ledger-end").textContent = String(state.ledgerEnd);
      el("nodes-kpi-offset").textContent = String(state.ledgerEnd);
      el("ctx-version").textContent = (d.version && d.version.version) || "3.7.2";

      const upFormatted = formatUptime(d.uptimeSecs);
      el("ctx-uptime").textContent = upFormatted;
      el("nodes-kpi-uptime").textContent = upFormatted;

      const syncs = Array.isArray(d.connectedSynchronizers) ? d.connectedSynchronizers : [];
      const syncName = syncs.length > 0 ? (syncs[0].synchronizerAlias || shortParty(syncs[0].synchronizerId)) : "none";
      el("ctx-sync").textContent = syncName;
      el("nodes-kpi-sync").textContent = syncName;

      const nodes = Array.isArray(d.nodes) ? d.nodes : [];
      const upNodes = nodes.filter((n) => n.state === "up").length;
      el("ctx-nodes-online").textContent = upNodes + "/" + nodes.length + " up";
      el("nav-nodes-count").textContent = String(nodes.length);
      renderNodesGrid(nodes);
      showError("");
    } catch (err) {
      state.liveReady = false;
      el("health-dot").className = "status-dot dot-err";
      el("ctx-participant").textContent = "unreachable";
      el("ctx-nodes-online").textContent = "0 up";
    }
  }

  function renderNodesGrid(nodes) {
    const tbody = el("nodes-tbody");
    const empty = el("nodes-empty");
    clearEl(tbody);
    el("nodes-summary").textContent = nodes.length + " service(s)";
    if (nodes.length === 0) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    nodes.forEach((n, idx) => {
      const tr = document.createElement("tr");
      tr.appendChild(node("td", "cell-rownum", idx + 1));
      tr.appendChild(node("td", "mono", n.name || "—"));
      tr.appendChild(node("td", "mono muted", n.role || "—"));

      const tdState = document.createElement("td");
      const wrap = node("span", "sse-pill");
      wrap.appendChild(node("span", "status-dot " + (n.state === "up" ? "dot-ok" : "dot-err")));
      wrap.appendChild(node("span", "mono", n.state || "unknown"));
      tdState.appendChild(wrap);
      tr.appendChild(tdState);

      const tdEp = document.createElement("td");
      tdEp.appendChild(makeCopyCell(n.endpoint || "—", n.endpoint, true, "Copy endpoint", true));
      tr.appendChild(tdEp);

      const tdMet = document.createElement("td");
      tdMet.appendChild(n.metricsEndpoint ? makeCopyCell(n.metricsEndpoint, n.metricsEndpoint, true, "Copy metrics URL", true) : node("span", "muted", "—"));
      tr.appendChild(tdMet);

      tr.appendChild(node("td", "mono muted", n.pid ?? "—"));
      tr.appendChild(node("td", "mono muted", formatUptime(n.uptimeSecs)));
      tbody.appendChild(tr);
    });
  }

  async function loadParties() {
    try {
      const env = await apiGet("/api/v1/parties", true);
      const list = (env.data && Array.isArray(env.data.parties)) ? env.data.parties : [];
      state.parties = list;
      const sel = el("party-select");
      clearEl(sel);
      const hintCounts = {};
      list.forEach((p) => {
        const h = shortParty(p.party);
        hintCounts[h] = (hintCounts[h] || 0) + 1;
      });
      list.forEach((p) => {
        const opt = document.createElement("option");
        const full = p.party || "";
        const h = shortParty(full);
        const fp = full.includes("::") ? full.split("::")[1].slice(0, 8) : "";
        const label = (hintCounts[h] > 1 && fp) ? (h + "::" + fp + "…") : h;
        opt.value = full;
        opt.textContent = label + (p.isLocal ? "" : " (remote)");
        opt.title = full;
        sel.appendChild(opt);
      });
      if (!state.party && list.length > 0) state.party = list[0].party || "";
      sel.value = state.party;
    } catch (_err) {}
  }

  /* ── View 1: Live Contracts (Read-Only + Privacy Matrix Tab) ────────── */

  function renderColumnsChecklist() {
    const list = el("col-check-list");
    clearEl(list);
    ACS_COLUMNS.forEach((col) => {
      const lbl = node("label", "col-check-item");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = col.visible;
      cb.addEventListener("change", () => {
        col.visible = cb.checked;
        renderAcsHeader();
        renderAcsRows();
      });
      lbl.appendChild(cb);
      lbl.appendChild(node("span", "mono", col.label));
      list.appendChild(lbl);
    });
  }

  function renderAcsHeader() {
    const thead = el("acs-thead");
    clearEl(thead);
    const tr = document.createElement("tr");
    tr.appendChild(node("th", "col-rownum", "#"));
    ACS_COLUMNS.filter((c) => c.visible).forEach((col) => {
      const th = document.createElement("th");
      const inner = node("div", "th-cell");
      inner.appendChild(node("span", "", col.label));
      inner.appendChild(node("span", "col-type", col.type));
      th.appendChild(inner);
      tr.appendChild(th);
    });
    thead.appendChild(tr);
  }

  async function loadAcs() {
    if (!state.party) return;
    const params = new URLSearchParams({
      party: state.party,
      limit: el("acs-limit-select").value || "200",
    });
    const off = el("acs-offset-input").value.trim();
    if (off) params.set("offset", off);

    try {
      const env = await apiGet("/api/v1/acs?" + params.toString());
      const d = env.data || {};
      state.allContracts = Array.isArray(d.contracts) ? d.contracts : [];
      state.activeAtOffset = d.activeAtOffset ?? state.ledgerEnd;
      el("nav-acs-count").textContent = String(state.allContracts.length);
      renderSidebarTemplates();
      applyClientFiltersAndRender();
    } catch (err) {
      showError("ACS query failed: " + err.message);
    }
  }

  function renderSidebarTemplates() {
    const box = el("sidebar-template-list");
    clearEl(box);
    const counts = {};
    state.allContracts.forEach((c) => {
      const short = shortTemplate(c.templateId);
      counts[short] = (counts[short] || 0) + 1;
    });
    const keys = Object.keys(counts).sort();
    const entityTotals = {};
    keys.forEach((k) => {
      const ent = k.includes(":") ? k.split(":").slice(-1)[0] : k;
      entityTotals[ent] = (entityTotals[ent] || 0) + 1;
    });

    keys.forEach((tplName) => {
      const ent = tplName.includes(":") ? tplName.split(":").slice(-1)[0] : tplName;
      const dispName = entityTotals[ent] > 1 ? tplName : ent;
      const isActive = state.view === "acs" && state.sidebarTemplate === tplName;
      const btn = node("button", "tpl-subitem" + (isActive ? " active" : ""));
      btn.type = "button";
      btn.title = tplName;
      btn.appendChild(node("span", "tpl-subitem-name", dispName));
      btn.appendChild(node("span", "nav-count", counts[tplName]));
      btn.addEventListener("click", () => {
        state.sidebarTemplate = state.sidebarTemplate === tplName ? "" : tplName;
        if (state.view !== "acs") switchView("acs");
        el("crumb-view").textContent = state.sidebarTemplate || "Live Contracts";
        renderSidebarTemplates();
        applyClientFiltersAndRender();
      });
      box.appendChild(btn);
    });
  }

  function matchCondition(contract, col, op, rawVal) {
    const val = rawVal.toLowerCase();
    let target = "";
    if (col === "template") target = (contract.templateId || "").toLowerCase();
    else if (col === "contract_id") target = (contract.contractId || "").toLowerCase();
    else if (col === "offset") target = String(contract.createdAtOffset ?? "");
    else if (col === "signatories") target = (contract.signatories || []).join(" ").toLowerCase();
    else if (col === "observers") target = (contract.observers || []).join(" ").toLowerCase();
    else if (col === "payload") target = JSON.stringify(contract.createArgument || {}).toLowerCase();

    if (op === "equals") return target === val || shortTemplate(contract.templateId).toLowerCase() === val;
    if (op === "starts") return target.startsWith(val);
    return target.includes(val);
  }

  function applyClientFiltersAndRender() {
    const kw = el("acs-keyword-input").value.trim().toLowerCase();
    state.filteredContracts = state.allContracts.filter((c) => {
      if (state.sidebarTemplate && shortTemplate(c.templateId) !== state.sidebarTemplate) return false;
      if (kw) {
        const hay = [
          c.contractId,
          c.templateId,
          (c.signatories || []).join(" "),
          (c.observers || []).join(" "),
          JSON.stringify(c.createArgument || {}),
        ].join(" ").toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      for (const f of state.filters) {
        if (!matchCondition(c, f.col, f.op, f.val)) return false;
      }
      return true;
    });

    renderFilterChips();
    renderAcsRows();
    const total = state.allContracts.length;
    const shown = state.filteredContracts.length;
    el("acs-summary").textContent =
      (shown === total ? shown + " row(s)" : shown + " of " + total + " row(s)")
      + " · offset " + (state.activeAtOffset ?? "—")
      + " · party " + shortParty(state.party);
  }

  function renderFilterChips() {
    const bar = el("filter-chips-bar");
    const list = el("filter-chips-list");
    const badge = el("filter-count-badge");
    clearEl(list);

    const activeCount = state.filters.length + (state.sidebarTemplate ? 1 : 0);
    badge.textContent = String(activeCount);
    badge.classList.toggle("hidden", activeCount === 0);
    bar.classList.toggle("hidden", activeCount === 0);

    if (state.sidebarTemplate) {
      const chip = node("span", "filter-chip");
      chip.appendChild(node("span", "filter-chip-col", "template"));
      chip.appendChild(node("span", "filter-chip-op", "="));
      chip.appendChild(node("span", "filter-chip-val", state.sidebarTemplate));
      const rm = node("button", "filter-chip-rm", "×");
      rm.type = "button";
      rm.addEventListener("click", () => {
        state.sidebarTemplate = "";
        el("crumb-view").textContent = "Live Contracts";
        renderSidebarTemplates();
        applyClientFiltersAndRender();
      });
      chip.appendChild(rm);
      list.appendChild(chip);
    }

    state.filters.forEach((f, idx) => {
      const chip = node("span", "filter-chip");
      chip.appendChild(node("span", "filter-chip-col", f.col));
      chip.appendChild(node("span", "filter-chip-op", f.op));
      chip.appendChild(node("span", "filter-chip-val", f.val));
      const rm = node("button", "filter-chip-rm", "×");
      rm.type = "button";
      rm.addEventListener("click", () => {
        state.filters.splice(idx, 1);
        applyClientFiltersAndRender();
      });
      chip.appendChild(rm);
      list.appendChild(chip);
    });
  }

  function renderAcsRows() {
    const tbody = el("acs-tbody");
    const empty = el("acs-empty");
    clearEl(tbody);
    const rows = state.filteredContracts;
    if (rows.length === 0) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    const visCols = ACS_COLUMNS.filter((c) => c.visible);
    rows.forEach((c, idx) => {
      const isSelected = state.selectedContract && state.selectedContract.contractId === c.contractId;
      const tr = document.createElement("tr");
      if (isSelected) tr.classList.add("selected");
      tr.addEventListener("click", () => {
        if (isSelected && !el("contract-drawer").classList.contains("hidden")) {
          el("btn-close-drawer").click();
          return;
        }
        state.selectedContract = c;
        renderAcsRows();
        loadContractDetail(c);
      });

      tr.appendChild(node("td", "cell-rownum", idx + 1));

      visCols.forEach((col) => {
        const td = document.createElement("td");
        if (col.key === "contract_id") {
          td.appendChild(makeCopyCell(shortId(c.contractId, 7), c.contractId, true, "Copy Contract ID"));
        } else if (col.key === "template") {
          td.appendChild(makeCopyCell(shortTemplate(c.templateId), c.templateId, true, "Copy Template ID"));
        } else if (col.key === "offset") {
          td.className = "mono muted";
          td.textContent = String(c.createdAtOffset ?? 0);
        } else if (col.key === "signatories") {
          td.appendChild(buildPartyPills(c.signatories));
        } else if (col.key === "observers") {
          td.appendChild(buildPartyPills(c.observers));
        } else if (col.key === "payload") {
          td.className = "td-payload-preview";
          const prev = node("span", "json-preview", compactJsonPreview(c.createArgument));
          prev.title = JSON.stringify(c.createArgument || {});
          td.appendChild(prev);
        }
        tr.appendChild(td);
      });

      tbody.appendChild(tr);
    });
  }

  function switchInspectorTab(tab) {
    state.inspectorTab = tab;
    el("itab-fields").classList.toggle("active", tab === "fields");
    el("itab-privacy").classList.toggle("active", tab === "privacy");
    el("itab-api").classList.toggle("active", tab === "api");
    el("contract-detail-body").classList.toggle("hidden", tab !== "fields");
    el("contract-privacy-body").classList.toggle("hidden", tab !== "privacy");
    el("contract-api-body").classList.toggle("hidden", tab !== "api");
  }

  async function loadContractDetail(contractRow) {
    const contractId = contractRow.contractId;
    el("contract-drawer").classList.remove("hidden");
    el("inspector-cid-short").textContent = shortId(contractId, 6);
    const body = el("contract-detail-body");
    const privBody = el("contract-privacy-body");
    const apiBody = el("contract-api-body");
    clearEl(body);
    clearEl(privBody);
    clearEl(apiBody);

    let detail = {
      active: true,
      contractId: contractId,
      templateId: contractRow.templateId,
      offset: contractRow.createdAtOffset,
      synchronizerId: "eco-demo-sync",
      signatories: contractRow.signatories || [],
      observers: contractRow.observers || [],
      createArgument: contractRow.createArgument || {},
    };

    try {
      const qs = new URLSearchParams({ party: state.party }).toString();
      const env = await apiGet("/api/v1/contracts/" + encodeURIComponent(contractId) + "?" + qs);
      const d = env.data || {};
      const ce = (d.created && d.created.createdEvent) || {};
      state.contractSnippets = env.snippets || state.snippets;
      detail = {
        active: Boolean(d.active),
        contractId: d.contractId || contractId,
        templateId: ce.templateId || contractRow.templateId,
        offset: ce.offset ?? contractRow.createdAtOffset,
        synchronizerId: (d.created && d.created.synchronizerId) || "eco-demo-sync",
        signatories: ce.signatories || contractRow.signatories || [],
        observers: ce.observers || contractRow.observers || [],
        createArgument: ce.createArgument || contractRow.createArgument || {},
      };
    } catch (_e) {}

    /* Tab 1: Payload FIRST (Structured Table + Raw Payload JSON + Metadata) */
    const arg = detail.createArgument || {};
    const keys = Object.keys(arg);
    body.appendChild(node("div", "inspector-section-title", "Payload (" + keys.length + ")"));
    body.appendChild(buildPayloadTable(arg));

    const rawPaySec = document.createElement("div");
    rawPaySec.appendChild(node("div", "inspector-section-title", "Payload JSON"));
    rawPaySec.appendChild(makeCodeBlockWithCopy(JSON.stringify(arg, null, 2), "Copy payload JSON", "payload-code-box"));
    body.appendChild(rawPaySec);

    body.appendChild(node("div", "inspector-section-title", "Metadata"));
    const tbl = node("table", "inspector-kv-table");
    const tb = document.createElement("tbody");
    const addRow = (k, disp, full) => {
      const r = node("tr", "kv-grid-row");
      r.appendChild(node("td", "ik-key", k));
      const vtd = node("td", "ik-val");
      vtd.appendChild(full ? makeCopyCell(disp, full, true, "Copy " + k, true) : node("span", "mono", disp));
      r.appendChild(vtd);
      tb.appendChild(r);
    };
    addRow("status", detail.active ? "active" : "archived");
    addRow("contract_id", detail.contractId, detail.contractId);
    addRow("template", detail.templateId, detail.templateId);
    addRow("offset", String(detail.offset ?? "—"));
    addRow("synchronizer", detail.synchronizerId, detail.synchronizerId);
    tbl.appendChild(tb);
    body.appendChild(tbl);

    /* Tab 2: Party Visibility Matrix + Full Party ID Copy */
    privBody.appendChild(node("div", "inspector-section-title", "Visibility"));
    const ptbl = node("table", "inspector-kv-table");
    const ptb = document.createElement("tbody");
    state.parties.forEach((pObj) => {
      const pid = pObj.party;
      const isSig = detail.signatories.includes(pid);
      const isObs = detail.observers.includes(pid);
      const r = node("tr", "kv-grid-row");
      r.appendChild(node("td", "ik-key", shortParty(pid)));
      const vtd = node("td", "ik-val");
      const rowWrap = node("div", "cell-flex");
      if (isSig) rowWrap.appendChild(node("span", "state-tag-active", "Signatory"));
      else if (isObs) rowWrap.appendChild(node("span", "party-pill", "Observer"));
      else rowWrap.appendChild(node("span", "muted mono", "—"));
      rowWrap.appendChild(createCopyIconButton(pid, "Copy Party ID", "cell-copy-btn"));
      vtd.appendChild(rowWrap);
      r.appendChild(vtd);
      ptb.appendChild(r);
    });
    ptbl.appendChild(ptb);
    privBody.appendChild(ptbl);

    /* Tab 3: API, CLI & Full Contract Event JSON */
    const sn = state.contractSnippets || state.snippets || {};
    const cSec = document.createElement("div");
    cSec.appendChild(node("div", "inspector-section-title", "Ledger API v2"));
    cSec.appendChild(makeCodeBlockWithCopy(sn.curl || "", "Copy curl"));
    apiBody.appendChild(cSec);

    const cliSec = document.createElement("div");
    cliSec.appendChild(node("div", "inspector-section-title", "canton-rs CLI"));
    cliSec.appendChild(makeCodeBlockWithCopy(sn.cli || "", "Copy CLI"));
    apiBody.appendChild(cliSec);

    const rawEvSec = document.createElement("div");
    rawEvSec.appendChild(node("div", "inspector-section-title", "Contract Event JSON"));
    rawEvSec.appendChild(makeCodeBlockWithCopy(JSON.stringify(detail, null, 2), "Copy contract event JSON", "payload-code-box"));
    apiBody.appendChild(rawEvSec);
  }

  /* ── View 2: In-Memory Scenarios (VS Code Script Results Table View!) ── */

  async function loadScenarios() {
    try {
      const env = await apiGet("/api/v1/lab/scenarios", state.view !== "scenarios");
      const list = (env.data && Array.isArray(env.data.scenarios)) ? env.data.scenarios : [];
      state.scenarios = list.length > 0
        ? list
        : DEMO_SCENARIOS.map((s) => ({ id: s.id, module: s.module, name: s.name, package: s.package, description: s.description }));
    } catch (_err) {
      if (state.scenarios.length === 0) {
        state.scenarios = DEMO_SCENARIOS.map((s) => ({ id: s.id, module: s.module, name: s.name, package: s.package, description: s.description }));
      }
    }
    el("nav-scenarios-count").textContent = String(state.scenarios.length);
    if (!state.selectedScenarioId && state.scenarios.length > 0) {
      state.selectedScenarioId = state.scenarios[0].id;
    }
    renderScenarioList();
    renderActiveScenario();
  }

  function renderScenarioList() {
    const list = el("scenario-list");
    const kw = (el("scen-filter-input") ? el("scen-filter-input").value : "").trim().toLowerCase();
    clearEl(list);
    state.scenarios
      .filter((s) => !kw || (s.id + " " + s.description + " " + s.package).toLowerCase().includes(kw))
      .forEach((s) => {
        const res = state.executedScenarios[s.id] || null;
        const btn = node("button", "pkg-row-btn" + (s.id === state.selectedScenarioId ? " selected" : ""));
        btn.type = "button";
        btn.addEventListener("click", () => {
          state.selectedScenarioId = s.id;
          renderScenarioList();
          renderActiveScenario();
        });
        const top = node("div", "pkg-row-title");
        top.appendChild(node("span", "pkg-row-sub", s.name));
        if (res) {
          const badge = node("span", "welcome-node-inline mono muted");
          badge.appendChild(node("span", "status-dot " + (res.status === "FAIL" ? "dot-err" : "dot-ok")));
          badge.appendChild(node("span", "", res.durationMs + "ms"));
          top.appendChild(badge);
        }
        btn.appendChild(top);
        btn.appendChild(node("div", "mono muted pkg-row-sub", s.module + " · " + s.package));
        list.appendChild(btn);
      });
  }

  function syncScenarioSummaryFooter() {
    const runList = Object.values(state.executedScenarios);
    if (runList.length === 0) {
      el("scenario-summary").textContent = "0 of " + state.scenarios.length + " executed";
      return;
    }
    const passed = runList.filter((r) => r.status !== "FAIL").length;
    const failed = runList.filter((r) => r.status === "FAIL").length;
    el("scenario-summary").textContent =
      runList.length + " of " + state.scenarios.length + " executed · " + passed + " passed"
      + (failed > 0 ? (" · " + failed + " failed") : "");
  }

  async function runSelectedScenario() {
    if (!state.selectedScenarioId) return;
    const btn = el("btn-run-scenario");
    btn.textContent = "Running…";
    let result = null;
    try {
      const res = await fetch("/api/v1/lab/scenarios/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: state.selectedScenarioId }),
      });
      if (res.ok) {
        const out = await res.json();
        if (out.ok && out.scenario) result = out.scenario;
      }
    } catch (_e) {}
    if (!result) {
      const fallback = DEMO_SCENARIOS.find((s) => s.id === state.selectedScenarioId);
      if (fallback) result = Object.assign({}, fallback);
    }
    if (result) {
      state.executedScenarios[result.id] = result;
      showToast((result.status === "FAIL" ? "Failed" : "Passed") + " in " + result.durationMs + " ms");
    }
    renderScenarioList();
    renderActiveScenario();
  }

  async function runAllScenarios() {
    const btn = el("btn-run-all-scenarios");
    btn.textContent = "Running…";
    let results = null;
    try {
      const res = await fetch("/api/v1/lab/scenarios/run-all", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (res.ok) {
        const out = await res.json();
        if (out.ok && Array.isArray(out.scenarios)) results = out.scenarios;
      }
    } catch (_e) {}
    if (!results) {
      results = DEMO_SCENARIOS.map((s) => Object.assign({}, s));
    }
    results.forEach((r) => { state.executedScenarios[r.id] = r; });
    const passed = results.filter((r) => r.status !== "FAIL").length;
    const failed = results.length - passed;
    showToast("Executed " + results.length + " scenarios (" + passed + " passed" + (failed ? ", " + failed + " failed" : "") + ")");
    btn.textContent = "Run All";
    renderScenarioList();
    renderActiveScenario();
  }

  function renderProceduralEventNode(ev) {
    const wrap = node("div", "event-tree-node");
    const line = node("div", "event-tree-line");
    line.appendChild(node("span", "mono", ev.nodeId || "#"));
    if (ev.kind === "Created") {
      line.appendChild(node("span", "kind-tag kind-tag-accent", "create"));
      line.appendChild(node("span", "mono", ev.template || ""));
      if (ev.consumedBy) {
        line.appendChild(node("span", "state-tag-archived", "consumed by " + ev.consumedBy));
      }
    } else {
      line.appendChild(node("span", "kind-tag", ev.consuming ? "exercises (consuming)" : "exercises (non-consuming)"));
      line.appendChild(node("span", "mono", (ev.choice || "Choice") + " on " + (ev.targetCid || "")));
      line.appendChild(node("span", "mono muted", "(" + (ev.template || "") + ")"));
    }
    wrap.appendChild(line);

    const meta = node("div", "tx-proc-meta");
    if (Array.isArray(ev.controllers) && ev.controllers.length > 0) {
      const m = document.createElement("span");
      m.appendChild(node("span", "", "controllers: "));
      m.appendChild(node("b", "", ev.controllers.join(", ")));
      meta.appendChild(m);
    }
    if (Array.isArray(ev.signatories) && ev.signatories.length > 0) {
      const m = document.createElement("span");
      m.appendChild(node("span", "", "signatories: "));
      m.appendChild(node("b", "", ev.signatories.join(", ")));
      meta.appendChild(m);
    }
    if (Array.isArray(ev.observers) && ev.observers.length > 0) {
      const m = document.createElement("span");
      m.appendChild(node("span", "", "observers: "));
      m.appendChild(node("b", "", ev.observers.join(", ")));
      meta.appendChild(m);
    }
    if (Array.isArray(ev.witnesses) && ev.witnesses.length > 0) {
      const m = document.createElement("span");
      m.appendChild(node("span", "", "disclosed to: "));
      m.appendChild(node("b", "", ev.witnesses.join(", ")));
      meta.appendChild(m);
    }
    if (meta.childNodes.length > 0) wrap.appendChild(meta);

    if (ev.withArgs && Object.keys(ev.withArgs).length > 0) {
      wrap.appendChild(renderJsonBox(ev.withArgs));
    }

    if (Array.isArray(ev.children) && ev.children.length > 0) {
      ev.children.forEach((ch) => wrap.appendChild(renderProceduralEventNode(ch)));
    }

    if (ev.returnValue !== undefined && ev.returnValue !== null) {
      const retLine = node("div", "tx-proc-meta");
      const rSpan = document.createElement("span");
      rSpan.appendChild(node("span", "", "return -> "));
      rSpan.appendChild(node("b", "", String(ev.returnValue)));
      retLine.appendChild(rSpan);
      wrap.appendChild(retLine);
    }
    return wrap;
  }

  function loadScenarioIntoSandbox(scen) {
    if (!scen) return;
    const partyMap = {};
    (state.sandbox.parties || []).forEach((p) => { partyMap[shortParty(p)] = p; });
    (scen.parties || []).forEach((sp) => {
      if (!partyMap[sp]) {
        const full = sp + "::1220sbx" + String(Object.keys(partyMap).length + 1).padStart(58, "0");
        state.sandbox.parties.push(full);
        partyMap[sp] = full;
      }
    });
    const toFull = (p) => partyMap[p] || p;

    let off = state.sandbox.offset || 0;
    const imported = (scen.contracts || []).map((c) => {
      off += 1;
      const args = {};
      Object.keys(c.fields || {}).forEach((k) => {
        const v = c.fields[k];
        args[k] = partyMap[v] ? partyMap[v] : v;
      });
      return {
        contractId: "sbx-" + String(off).padStart(4, "0"),
        templateId: "#scenario:" + c.template,
        active: Boolean(c.active),
        createdAtOffset: c.createdOffset || off,
        archivedAtOffset: c.archivedOffset || null,
        archivedByChoice: c.active ? null : "Scenario",
        signatories: (c.signatories || (c.witnesses || []).slice(0, 1)).map(toFull),
        observers: (c.observers || []).map(toFull),
        witnessParties: (c.witnesses || []).map(toFull),
        createArgument: args,
      };
    });

    state.sandbox.offset = off;
    state.sandbox.contracts = imported;
    state.selectedSbxContract = null;
    el("sbx-drawer").classList.add("hidden");
    switchView("sandbox");
    syncSandboxUI();
    showToast("Loaded " + imported.filter((c) => c.active).length + " active contract(s) into Sandbox");
  }

  function renderActiveScenario() {
    const desc = state.scenarios.find((s) => s.id === state.selectedScenarioId);
    const scen = desc ? (state.executedScenarios[desc.id] || null) : null;
    const banner = el("scenario-banner");
    const body = el("scenario-result-body");
    const controls = el("scen-result-controls");
    const runBtn = el("btn-run-scenario");
    clearEl(banner);
    clearEl(body);
    syncScenarioSummaryFooter();

    if (!desc) return;

    const isExecuted = Boolean(scen);
    controls.classList.toggle("hidden", !isExecuted);
    runBtn.textContent = isExecuted ? "Re-run" : "Run";
    runBtn.classList.toggle("studio-btn-accent", !isExecuted);

    if (!isExecuted) {
      const left = document.createElement("div");
      const titleLine = node("div", "brand-title-row");
      titleLine.appendChild(node("span", "mono", desc.id));
      titleLine.appendChild(node("span", "muted mono", desc.package || ""));
      left.appendChild(titleLine);
      left.appendChild(node("p", "scenario-desc", desc.description || ""));
      banner.appendChild(left);

      const emptyWrap = node("div", "scen-empty-state");
      emptyWrap.appendChild(node("div", "", "Not executed yet."));
      const centerRun = node("button", "studio-btn studio-btn-accent", "Run");
      centerRun.type = "button";
      centerRun.addEventListener("click", runSelectedScenario);
      emptyWrap.appendChild(centerRun);
      body.appendChild(emptyWrap);
      return;
    }

    const left = document.createElement("div");
    const titleLine = node("div", "brand-title-row");
    const isFail = scen.status === "FAIL";
    titleLine.appendChild(node("span", isFail ? "state-tag-err" : "state-tag-active", scen.status));
    titleLine.appendChild(node("span", "mono", scen.id));
    titleLine.appendChild(node("span", "muted mono", scen.durationMs + "ms"));
    left.appendChild(titleLine);
    left.appendChild(node("p", "scenario-desc", scen.description));
    banner.appendChild(left);

    const toSbxBtn = node("button", "studio-btn btn-xs", "Load into Sandbox");
    toSbxBtn.type = "button";
    toSbxBtn.title = "Copy this scenario's state into Sandbox to modify or exercise choices";
    toSbxBtn.addEventListener("click", () => loadScenarioIntoSandbox(scen));
    banner.appendChild(toSbxBtn);

    const showArchived = el("scen-show-archived").checked;
    const contracts = (scen.contracts || []).filter((c) => showArchived || c.active);

    if (state.scenarioSubTab === "table") {
      /* Group contracts by template — exact VS Code Daml Studio Script Table View! */
      const byTpl = {};
      contracts.forEach((c) => {
        byTpl[c.template] = byTpl[c.template] || [];
        byTpl[c.template].push(c);
      });

      const parties = scen.parties || [];
      Object.keys(byTpl).forEach((tplName) => {
        const rows = byTpl[tplName];
        const fieldKeys = Object.keys((rows[0] && rows[0].fields) || {});
        const card = node("div", "schema-card");
        const head = node("div", "schema-card-head");
        head.appendChild(node("span", "mono", tplName));
        head.appendChild(node("span", "muted mono", rows.length + " row(s)"));
        card.appendChild(head);

        const scroll = node("div", "grid-scroll");
        const tbl = node("table", "data-grid grid-interactive");
        const thead = document.createElement("thead");
        const hr = document.createElement("tr");
        hr.appendChild(node("th", "col-rownum", ""));
        hr.appendChild(node("th", "mono", "cid"));
        hr.appendChild(node("th", "mono", "status"));
        fieldKeys.forEach((fk) => hr.appendChild(node("th", "mono", fk)));
        parties.forEach((p) => hr.appendChild(node("th", "mono th-party-col", p)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const totalCols = 3 + fieldKeys.length + parties.length;
        const tb = document.createElement("tbody");
        rows.forEach((r) => {
          const rowKey = scen.id + ":" + r.contractId;
          const expanded = state.expandedScenarioRows.has(rowKey);
          const tr = document.createElement("tr");
          if (!r.active) tr.classList.add("row-archived");
          if (expanded) tr.classList.add("selected");
          tr.addEventListener("click", () => {
            if (expanded) state.expandedScenarioRows.delete(rowKey);
            else state.expandedScenarioRows.add(rowKey);
            renderActiveScenario();
          });

          tr.appendChild(node("td", "cell-rownum", expanded ? "▾" : "▸"));
          tr.appendChild(node("td", "mono" + (!r.active ? " row-strike" : ""), r.contractId));
          const stTd = document.createElement("td");
          stTd.appendChild(node("span", r.active ? "state-tag-active" : "state-tag-archived", r.active ? "active" : "archived @" + r.archivedOffset));
          tr.appendChild(stTd);

          fieldKeys.forEach((fk) => {
            tr.appendChild(node("td", "mono", String(r.fields[fk] ?? "—")));
          });

          parties.forEach((p) => {
            const seen = (r.witnesses || []).includes(p);
            const wtd = node("td", "td-witness " + (seen ? "witness-yes" : "witness-no"), seen ? "✓" : "—");
            wtd.title = seen ? (p + " can see " + r.contractId) : (p + " cannot see " + r.contractId);
            tr.appendChild(wtd);
          });
          tb.appendChild(tr);

          if (expanded) {
            const dtr = node("tr", "tx-detail-row");
            const dtd = document.createElement("td");
            dtd.colSpan = totalCols;
            const metaLine = node("div", "tx-proc-meta");
            if (Array.isArray(r.signatories) && r.signatories.length > 0) {
              const s = document.createElement("span");
              s.appendChild(node("span", "", "signatories: "));
              s.appendChild(node("b", "", r.signatories.join(", ")));
              metaLine.appendChild(s);
            }
            if (Array.isArray(r.observers) && r.observers.length > 0) {
              const s = document.createElement("span");
              s.appendChild(node("span", "", "observers: "));
              s.appendChild(node("b", "", r.observers.join(", ")));
              metaLine.appendChild(s);
            }
            if (Array.isArray(r.witnesses) && r.witnesses.length > 0) {
              const s = document.createElement("span");
              s.appendChild(node("span", "", "disclosed to: "));
              s.appendChild(node("b", "", r.witnesses.join(", ")));
              metaLine.appendChild(s);
            }
            if (metaLine.childNodes.length > 0) dtd.appendChild(metaLine);
            dtd.appendChild(makeCodeBlockWithCopy(JSON.stringify(r.fields || {}, null, 2), "Copy payload JSON", "payload-code-box"));
            dtr.appendChild(dtd);
            tb.appendChild(dtr);
          }
        });
        tbl.appendChild(tb);
        scroll.appendChild(tbl);
        card.appendChild(scroll);
        body.appendChild(card);
      });
    } else {
      /* Procedural Transaction Flow — exact VS Code Daml Studio Transaction View! */
      (scen.transactions || []).forEach((tx, idx) => {
        const card = node("div", "tx-step-card");
        const head = node("div", "tx-step-head");
        const hLeft = node("div", "tx-step-left");
        hLeft.appendChild(node("span", "tx-step-id", tx.txId || ("TX #" + idx)));
        hLeft.appendChild(node("span", "mono muted", tx.kind || "submit"));
        hLeft.appendChild(buildPartyPills(tx.actAs || []));
        if (tx.sourceLoc) hLeft.appendChild(node("span", "tx-step-loc", "@ " + tx.sourceLoc));
        head.appendChild(hLeft);

        const hRight = node("div", "tx-step-right");
        if (tx.ledgerTime) hRight.appendChild(node("span", "tx-step-loc", tx.ledgerTime));
        const isExpectedFail = tx.status === "EXPECTED_FAIL";
        const isHardFail = tx.status === "FAIL";
        hRight.appendChild(node("span", isHardFail ? "state-tag-err" : (isExpectedFail ? "state-tag-fail" : "state-tag-active"), tx.status || "OK"));
        head.appendChild(hRight);
        card.appendChild(head);

        const sBody = node("div", "tx-step-body");
        if (tx.failReason) {
          sBody.appendChild(node("div", "tx-fail-reason", tx.failReason));
        } else if (Array.isArray(tx.events) && tx.events.length > 0) {
          tx.events.forEach((ev) => sBody.appendChild(renderProceduralEventNode(ev)));
        } else if (tx.summary) {
          sBody.appendChild(node("div", "mono muted", tx.summary));
        }
        card.appendChild(sBody);
        body.appendChild(card);
      });

      if (Array.isArray(scen.logs) && scen.logs.length > 0) {
        const logSec = document.createElement("div");
        logSec.appendChild(node("div", "inspector-section-title", "Trace Log"));
        logSec.appendChild(makeCodeBlockWithCopy(scen.logs.join("\n"), "Copy trace logs"));
        body.appendChild(logSec);
      }

      const retSec = document.createElement("div");
      retSec.appendChild(node("div", "inspector-section-title", "Script Return Value"));
      retSec.appendChild(renderJsonBox(scen.returnValue || {}));
      body.appendChild(retSec);
    }
  }

  /* ── View 3: In-Memory Interactive Sandbox (Safe Create & Exercise!) ── */

  async function loadSandbox() {
    try {
      const env = await apiGet("/api/v1/lab/sandbox", true);
      if (env.data && Array.isArray(env.data.contracts) && env.data.contracts.length > 0) {
        state.sandbox = env.data;
      } else if (!state.sandbox.contracts || state.sandbox.contracts.length === 0) {
        state.sandbox = createDemoSandboxSeed();
      }
    } catch (_err) {
      if (!state.sandbox.contracts || state.sandbox.contracts.length === 0) {
        state.sandbox = createDemoSandboxSeed();
      }
    }
    syncSandboxUI();
  }

  function syncSandboxUI() {
    const activeCount = (state.sandbox.contracts || []).filter((c) => c.active).length;
    el("nav-sandbox-count").textContent = String(activeCount);

    const sel = el("sbx-party-filter");
    const prev = sel.value;
    clearEl(sel);
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All Parties";
    sel.appendChild(allOpt);
    (state.sandbox.parties || []).forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p;
      opt.textContent = shortParty(p);
      sel.appendChild(opt);
    });
    sel.value = prev || "";
    renderSandboxRows();
  }

  function renderSandboxRows() {
    const tbody = el("sbx-tbody");
    const empty = el("sbx-empty");
    clearEl(tbody);

    const kw = el("sbx-keyword-input").value.trim().toLowerCase();
    const viewParty = el("sbx-party-filter").value;
    const showArch = el("sbx-show-archived").checked;

    const rows = (state.sandbox.contracts || []).filter((c) => {
      if (!showArch && !c.active) return false;
      if (viewParty && !(c.witnessParties || []).includes(viewParty)) return false;
      if (kw && !JSON.stringify(c).toLowerCase().includes(kw)) return false;
      return true;
    });

    el("sbx-summary").textContent =
      rows.length + " contract(s) · sandbox offset " + (state.sandbox.offset || 0)
      + (viewParty ? " · viewing as " + shortParty(viewParty) : " · viewing all parties");

    if (rows.length === 0) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    rows.forEach((c, idx) => {
      const isSelected = state.selectedSbxContract && state.selectedSbxContract.contractId === c.contractId;
      const tr = document.createElement("tr");
      if (!c.active) tr.classList.add("row-archived");
      if (isSelected) tr.classList.add("selected");

      tr.addEventListener("click", () => {
        state.selectedSbxContract = c;
        renderSandboxRows();
        renderSandboxInspector(c);
      });

      tr.appendChild(node("td", "cell-rownum", idx + 1));
      const stTd = document.createElement("td");
      stTd.appendChild(
        node(
          "span",
          c.active ? "state-tag-active" : "state-tag-archived",
          c.active ? "active" : "archived (" + (c.archivedByChoice || "consumed") + ")"
        )
      );
      tr.appendChild(stTd);
      tr.appendChild(node("td", "mono" + (!c.active ? " row-strike" : ""), c.contractId));
      tr.appendChild(node("td", "mono", shortTemplate(c.templateId)));

      const sigTd = document.createElement("td");
      sigTd.appendChild(buildPartyPills(c.signatories));
      tr.appendChild(sigTd);

      const obsTd = document.createElement("td");
      obsTd.appendChild(buildPartyPills(c.observers));
      tr.appendChild(obsTd);

      tr.appendChild(node("td", "td-payload-preview json-preview", compactJsonPreview(c.createArgument)));
      tbody.appendChild(tr);
    });
  }

  function findTemplateSchema(templateId) {
    const short = shortTemplate(templateId);
    return state.knownTemplates.find((kt) => kt.shortKey === short) || null;
  }

  function renderSandboxInspector(c) {
    const drawer = el("sbx-drawer");
    const body = el("sbx-detail-body");
    drawer.classList.remove("hidden");
    el("sbx-cid-short").textContent = c.contractId;
    clearEl(body);

    const schema = findTemplateSchema(c.templateId);

    /* Connected Template Choices Section */
    const choiceList = (schema && Array.isArray(schema.choices)) ? schema.choices : [];
    body.appendChild(node("div", "inspector-section-title", "Choices (" + (c.active ? choiceList.length : 0) + ")"));
    if (!c.active) {
      body.appendChild(node("div", "muted", "Archived at offset " + c.archivedAtOffset + " (" + (c.archivedByChoice || "Archive") + ")"));
    } else if (choiceList.length > 0) {
      const clist = node("div", "choice-action-list");
      choiceList.forEach((ch) => {
        const row = node("div", "choice-action-row");
        const meta = node("div", "choice-action-meta");
        meta.appendChild(node("span", "mono", ch.name + " (" + (ch.consuming ? "consuming" : "non-consuming") + ")"));
        const ctrlParties = [];
        (ch.controllers || []).forEach((f) => {
          const partyVal = c.createArgument ? c.createArgument[f] : null;
          const label = partyVal ? shortParty(partyVal) : f;
          if (label && !ctrlParties.includes(label)) ctrlParties.push(label);
        });
        const ctrlHint = ctrlParties.join(", ");
        meta.appendChild(node("span", "muted mono", "controller: " + (ctrlHint || "signatory")));
        row.appendChild(meta);

        const exBtn = node("button", "studio-btn studio-btn-accent btn-xs", "Exercise");
        exBtn.type = "button";
        exBtn.addEventListener("click", () => {
          const defaultActAs = (ch.controllers || [])
            .map((f) => (c.createArgument ? c.createArgument[f] : null))
            .filter(Boolean);
          openSandboxModal({
            mode: "exercise",
            templateId: schema.templateId,
            contractId: c.contractId,
            choiceName: ch.name,
            consuming: ch.consuming,
            requiredHint: "Controller: " + (ctrlHint || "signatory"),
            preselectActAs: defaultActAs.length > 0 ? defaultActAs : c.signatories.slice(0, 1),
            fields: ch.argFields || [],
          });
        });
        row.appendChild(exBtn);
        clist.appendChild(row);
      });
      body.appendChild(clist);
    }

    /* Payload Table + Raw Payload JSON + Metadata */
    const arg = c.createArgument || {};
    body.appendChild(node("div", "inspector-section-title", "Payload (" + Object.keys(arg).length + ")"));
    body.appendChild(buildPayloadTable(arg));

    const rawSec = document.createElement("div");
    rawSec.appendChild(node("div", "inspector-section-title", "Payload JSON"));
    rawSec.appendChild(makeCodeBlockWithCopy(JSON.stringify(arg, null, 2), "Copy payload JSON", "payload-code-box"));
    body.appendChild(rawSec);

    body.appendChild(node("div", "inspector-section-title", "Metadata"));
    const mtbl = node("table", "inspector-kv-table");
    const mtb = document.createElement("tbody");
    const addMRow = (k, valNode) => {
      const r = node("tr", "kv-grid-row");
      r.appendChild(node("td", "ik-key", k));
      const vtd = node("td", "ik-val");
      vtd.appendChild(valNode);
      r.appendChild(vtd);
      mtb.appendChild(r);
    };
    addMRow("status", node("span", "mono", c.active ? "active" : "archived"));
    addMRow("contract_id", makeCopyCell(c.contractId, c.contractId, true, "Copy Contract ID", true));
    addMRow("template", makeCopyCell(c.templateId, c.templateId, true, "Copy Template ID", true));
    addMRow("offset", node("span", "mono", String(c.createdAtOffset ?? "—")));
    addMRow("signatories", buildPartyPills(c.signatories || []));
    addMRow("observers", buildPartyPills(c.observers || []));
    mtbl.appendChild(mtb);
    body.appendChild(mtbl);
  }

  /* ── View 5: Live Updates Master-Detail Grid ────────────────────────── */

  function stopSse() {
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    el("sse-dot").className = "status-dot dot-idle";
    el("nav-sse-dot").className = "status-dot dot-idle";
    el("sse-status-text").textContent = "Disconnected";
  }

  function startSse(fromOffset) {
    stopSse();
    if (!state.party) return;
    const params = new URLSearchParams({ party: state.party });
    if (fromOffset !== undefined && fromOffset !== null) params.set("from", String(fromOffset));
    const es = new EventSource("/api/v1/updates/stream?" + params.toString());
    state.sseSource = es;

    es.addEventListener("ready", (ev) => {
      el("sse-dot").className = "status-dot dot-ok";
      el("nav-sse-dot").className = "status-dot dot-ok";
      el("sse-status-text").textContent = state.ssePaused ? "Paused" : "Live";
      try {
        const info = JSON.parse(ev.data);
        if (info.snippets && state.view === "updates") setSnippets(info.snippets);
      } catch (_e) {}
    });

    es.addEventListener("heartbeat", (ev) => {
      try {
        const info = JSON.parse(ev.data);
        el("sse-heartbeat").textContent = new Date(info.ts || Date.now()).toLocaleTimeString();
      } catch (_e) {}
    });

    es.addEventListener("update", (ev) => {
      try {
        const item = JSON.parse(ev.data);
        if (item.offset && item.offset > state.ledgerEnd) {
          state.ledgerEnd = item.offset;
          el("ctx-ledger-end").textContent = String(state.ledgerEnd);
        }
        if (state.ssePaused) {
          state.pausedUpdates.unshift(item);
          el("sse-status-text").textContent = "Paused (" + state.pausedUpdates.length + ")";
        } else {
          const key = (item.offset || 0) + ":" + (item.updateId || "");
          if (!state.updates.some((u) => ((u.offset || 0) + ":" + (u.updateId || "")) === key)) {
            state.updates.unshift(item);
            if (state.updates.length > 200) state.updates.length = 200;
            renderUpdatesGrid();
          }
        }
      } catch (_e) {}
    });

    es.addEventListener("error", () => {
      el("sse-dot").className = "status-dot dot-warn";
      el("nav-sse-dot").className = "status-dot dot-warn";
      el("sse-status-text").textContent = "Reconnecting…";
    });
  }

  async function loadUpdatesHistory() {
    if (!state.party) return;
    const qs = new URLSearchParams({
      party: state.party,
      begin: el("updates-begin-input").value.trim() || "0",
      limit: el("updates-limit-select").value || "50",
    }).toString();
    try {
      const env = await apiGet("/api/v1/updates?" + qs);
      const d = env.data || {};
      state.updates = Array.isArray(d.updates) ? d.updates.slice().reverse() : [];
      if (state.updates.length > 0 && state.expandedUpdateKeys.size === 0) {
        const u0 = state.updates[0];
        state.expandedUpdateKeys.add((u0.offset || 0) + ":" + (u0.updateId || ""));
      }
      renderUpdatesGrid();
    } catch (_err) {}
  }

  function summarizeTree(tree) {
    if (!Array.isArray(tree) || tree.length === 0) return "—";
    return tree.map((n) => {
      const base = (n.kind || "Event") + (n.choice ? ":" + n.choice : "");
      return base + (n.templateId ? " (" + shortTemplate(n.templateId) + ")" : "");
    }).join(", ");
  }

  function renderUpdatesGrid() {
    const tbody = el("updates-tbody");
    const empty = el("updates-empty");
    const q = el("updates-filter-input").value.trim().toLowerCase();
    clearEl(tbody);

    const rows = state.updates.filter((u) => !q || JSON.stringify(u).toLowerCase().includes(q));
    el("updates-summary").textContent = rows.length + " transaction(s)";
    if (rows.length === 0) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    rows.forEach((upd) => {
      const key = (upd.offset || 0) + ":" + (upd.updateId || "");
      const expanded = state.expandedUpdateKeys.has(key);

      const tr = document.createElement("tr");
      if (expanded) tr.classList.add("selected");
      tr.addEventListener("click", () => {
        if (expanded) state.expandedUpdateKeys.delete(key);
        else state.expandedUpdateKeys.add(key);
        renderUpdatesGrid();
      });

      tr.appendChild(node("td", "cell-rownum", expanded ? "▾" : "▸"));
      tr.appendChild(node("td", "mono", String(upd.offset ?? "—")));
      tr.appendChild(node("td", "", upd.kind || "Transaction"));
      tr.appendChild(node("td", "mono muted", upd.commandId || "—"));
      const tdUid = document.createElement("td");
      tdUid.appendChild(makeCopyCell(shortId(upd.updateId, 7), upd.updateId, true, "Copy Update ID"));
      tr.appendChild(tdUid);
      tr.appendChild(node("td", "mono muted", summarizeTree(upd.eventTree)));
      tbody.appendChild(tr);

      if (expanded) {
        const dtr = node("tr", "tx-detail-row");
        const dtd = document.createElement("td");
        dtd.colSpan = 6;
        const headBar = node("div", "event-tree-line");
        headBar.appendChild(node("span", "mono muted", "update_id: " + (upd.updateId || "—")));
        if (upd.commandId) headBar.appendChild(node("span", "mono muted", "· command_id: " + upd.commandId));
        headBar.appendChild(createCopyIconButton(() => JSON.stringify(upd, null, 2), "Copy full transaction JSON"));
        dtd.appendChild(headBar);
        (upd.eventTree || []).forEach((evNode) => dtd.appendChild(renderEventTreeNode(evNode)));
        dtr.appendChild(dtd);
        tbody.appendChild(dtr);
      }
    });
  }

  function renderEventTreeNode(evNode) {
    const wrap = node("div", "event-tree-node");
    const line = node("div", "event-tree-line");
    line.appendChild(node("span", evNode.kind === "Created" ? "kind-tag kind-tag-accent" : "kind-tag", evNode.kind || "Event"));
    if (evNode.choice) line.appendChild(node("span", "mono", evNode.choice + (evNode.consuming ? " (consuming)" : " (non-consuming)")));
    if (evNode.templateId) line.appendChild(node("span", "mono muted", shortTemplate(evNode.templateId)));
    if (evNode.contractId) line.appendChild(makeCopyCell(shortId(evNode.contractId, 7), evNode.contractId, true, "Copy Contract ID"));
    if (Array.isArray(evNode.witnessParties) && evNode.witnessParties.length > 0) {
      line.appendChild(buildPartyPills(evNode.witnessParties));
    }
    wrap.appendChild(line);
    if (evNode.createArgument) wrap.appendChild(renderJsonBox(evNode.createArgument));
    if (evNode.choiceArgument) wrap.appendChild(renderJsonBox(evNode.choiceArgument));
    (evNode.children || []).forEach((ch) => wrap.appendChild(renderEventTreeNode(ch)));
    return wrap;
  }

  /* ── View 6: Packages & Schema Studio ───────────────────────────────── */

  async function loadPackages() {
    try {
      const env = await apiGet("/api/v1/packages", state.view !== "packages");
      const d = env.data || {};
      const pkgs = Array.isArray(d.packages) ? d.packages.slice() : [];
      pkgs.sort((a, b) => {
        const aTpl = (typeof a.templateCount === "number" && a.templateCount > 0) ? 1 : 0;
        const bTpl = (typeof b.templateCount === "number" && b.templateCount > 0) ? 1 : 0;
        if (bTpl !== aTpl) return bTpl - aTpl;
        return (a.packageName || a.packageId || "").localeCompare(b.packageName || b.packageId || "");
      });
      state.packages = pkgs;
      el("nav-pkg-count").textContent = String(state.packages.length);
      el("pkg-summary").textContent = state.packages.length + " vetted package(s)";
      renderPackageList();

      if (!state.selectedPackageId && state.packages.length > 0) {
        await selectPackage(state.packages[0].packageId);
      }

      for (const p of state.packages) {
        if (!state.packageDetails[p.packageId]) {
          try {
            const det = await apiGet("/api/v1/packages/" + encodeURIComponent(p.packageId) + "/inspect", true);
            state.packageDetails[p.packageId] = det.data || {};
          } catch (_e) {}
        }
      }
      rebuildKnownTemplates();
      renderPackageList();
      if (state.selectedPackageId) {
        renderPackageSchema(state.selectedPackageId);
      }
    } catch (_err) {
      rebuildKnownTemplates();
    }
  }

  function rebuildKnownTemplates() {
    const out = [];
    const seen = new Set();
    Object.keys(state.packageDetails).forEach((pkgId) => {
      const d = state.packageDetails[pkgId];
      const pkg = (d && d.package) || {};
      (pkg.modules || []).forEach((m) => {
        (m.templates || []).forEach((t) => {
          const flds = t.fields || [];
          const shortKey = m.name + ":" + t.name;
          seen.add(shortKey);
          const demoMatch = DEMO_TEMPLATES.find((dt) => dt.shortKey === shortKey);
          out.push({
            templateId: "#" + (pkg.name || pkgId) + ":" + m.name + ":" + t.name,
            shortKey: shortKey,
            shortName: shortKey,
            signatoryFields: (t.signatoryFields && t.signatoryFields.length > 0) ? t.signatoryFields : (demoMatch ? demoMatch.signatoryFields : []),
            observerFields: t.observerFields || (demoMatch ? demoMatch.observerFields : []),
            fields: flds,
            choices: (t.choices && t.choices.some((c) => c.controllers)) ? t.choices : (demoMatch ? demoMatch.choices : (t.choices || [])),
          });
        });
      });
    });
    DEMO_TEMPLATES.forEach((dt) => {
      if (!seen.has(dt.shortKey)) out.push(dt);
    });
    state.knownTemplates = out;
  }

  function renderPackageList() {
    const list = el("pkg-list");
    const empty = el("pkg-empty");
    const q = el("pkg-filter-input").value.trim().toLowerCase();
    clearEl(list);

    const filtered = state.packages.filter((p) => {
      if (!q) return true;
      return (p.packageName || "").toLowerCase().includes(q) || (p.packageId || "").toLowerCase().includes(q);
    });
    empty.classList.toggle("hidden", filtered.length > 0);

    filtered.forEach((p) => {
      const btn = node("button", "pkg-row-btn" + (p.packageId === state.selectedPackageId ? " selected" : ""));
      btn.type = "button";
      btn.addEventListener("click", () => {
        selectPackage(p.packageId);
      });
      const top = node("div", "pkg-row-title");
      top.appendChild(node("span", "pkg-row-sub", (p.packageName || shortId(p.packageId, 7)) + (p.packageVersion ? " " + p.packageVersion : "")));
      if (p.vetted) top.appendChild(node("span", "muted mono", "vetted"));
      btn.appendChild(top);
      const subRow = node("div", "pkg-row-meta");
      subRow.appendChild(node("span", "mono muted pkg-row-sub", shortId(p.packageId, 11)));
      const detPkg = (state.packageDetails[p.packageId] && state.packageDetails[p.packageId].package) || null;
      const tplCount = detPkg
        ? (detPkg.modules || []).reduce((acc, m) => acc + ((m.templates || []).length), 0)
        : (typeof p.templateCount === "number" ? p.templateCount : null);
      if (tplCount !== null && tplCount > 0) {
        subRow.appendChild(node("span", "pkg-mini-pill", tplCount + " tpl"));
      }
      btn.appendChild(subRow);
      list.appendChild(btn);
    });
  }

  async function selectPackage(pkgId) {
    state.selectedPackageId = pkgId;
    renderPackageList();
    renderPackageSchema(pkgId);
    if (!state.packageDetails[pkgId]) {
      try {
        const det = await apiGet("/api/v1/packages/" + encodeURIComponent(pkgId) + "/inspect", true);
        state.packageDetails[pkgId] = det.data || {};
        rebuildKnownTemplates();
        if (state.selectedPackageId === pkgId) {
          renderPackageList();
          renderPackageSchema(pkgId);
        }
      } catch (_e) {}
    }
  }

  function renderPackageSchema(pkgId) {
    const pane = el("pkg-detail-body");
    clearEl(pane);
    const listEntry = state.packages.find((p) => p.packageId === pkgId) || {};
    const d = state.packageDetails[pkgId] || {};
    const pkg = d.package || {};
    const mods = Array.isArray(pkg.modules) ? pkg.modules : [];
    const totalTemplates = mods.reduce((acc, m) => acc + ((m.templates || []).length), 0);
    const totalInterfaces = mods.reduce((acc, m) => acc + ((m.interfaces || []).length), 0);

    const rawDeps = Array.isArray(pkg.dependencies) ? pkg.dependencies : [];
    const depMetaById = {};
    (Array.isArray(d.dependencies) ? d.dependencies : []).forEach((dep) => {
      if (dep && dep.packageId) depMetaById[dep.packageId] = dep;
    });
    state.packages.forEach((p) => {
      if (p && p.packageId && !depMetaById[p.packageId]) {
        depMetaById[p.packageId] = {
          packageId: p.packageId,
          name: p.packageName || null,
          version: p.packageVersion || null,
          lfVersion: p.lfVersion || null,
        };
      }
    });

    /* 1. Package Overview Card */
    const overviewCard = node("div", "schema-card");
    const ovHead = node("div", "schema-card-head");
    const pkgTitle = (pkg.name || listEntry.packageName || shortId(pkgId, 8))
      + ((pkg.version || listEntry.packageVersion) ? " " + (pkg.version || listEntry.packageVersion) : "");
    ovHead.appendChild(node("span", "th-cell", pkgTitle));
    const ovBadges = node("div", "pkg-head-badges");
    if (pkg.isMain) ovBadges.appendChild(node("span", "kind-tag kind-tag-accent", "main"));
    const lfVer = pkg.lfVersion || listEntry.lfVersion || "";
    if (lfVer && lfVer !== "unknown") ovBadges.appendChild(node("span", "kind-tag", "LF " + lfVer));
    ovBadges.appendChild(node("span", "kind-tag", listEntry.vetted ? "vetted" : "unvetted"));
    ovHead.appendChild(ovBadges);
    overviewCard.appendChild(ovHead);

    const pkgHead = node("table", "inspector-kv-table pkg-overview-table");
    const pkgTb = document.createElement("tbody");
    const addKv = (key, valNodeOrText) => {
      const tr = node("tr", "kv-grid-row");
      tr.appendChild(node("td", "ik-key", key));
      const td = node("td", "ik-val");
      if (typeof valNodeOrText === "string") td.textContent = valNodeOrText;
      else td.appendChild(valNodeOrText);
      tr.appendChild(td);
      pkgTb.appendChild(tr);
    };

    addKv("package_id", makeCopyCell(pkgId, pkgId, true, "Copy Package ID", true));

    const vetParts = [listEntry.vetted ? "vetted" : "unvetted"];
    if (listEntry.validFromInclusive) vetParts.push("from " + listEntry.validFromInclusive);
    if (listEntry.validUntilExclusive) vetParts.push("until " + listEntry.validUntilExclusive);
    addKv("vetting", node("span", "mono", vetParts.join(" · ")));

    const sourceLabel = d.source === "local-dar"
      ? ("local-dar" + (d.darPath ? " · " + d.darPath : ""))
      : (d.source || (listEntry.hasLocalDar ? "local-dar" : "participant"));
    addKv("source", node("span", "mono", sourceLabel));

    const contentsSummary = state.packageDetails[pkgId]
      ? (mods.length + " module(s) · " + totalTemplates + " template(s) · " + totalInterfaces + " interface(s) · " + rawDeps.length + " dependenc" + (rawDeps.length === 1 ? "y" : "ies"))
      : "Loading package details…";
    addKv("contents", node("span", "mono", contentsSummary));

    if (d.decodeWarning) {
      addKv("warning", node("span", "mono muted", String(d.decodeWarning)));
    }

    pkgHead.appendChild(pkgTb);
    overviewCard.appendChild(pkgHead);
    pane.appendChild(overviewCard);

    /* 2. Template Cards */
    mods.forEach((m) => {
      (m.templates || []).forEach((t) => {
        const fullRef = "#" + (pkg.name || pkgId) + ":" + m.name + ":" + t.name;
        const flds = t.fields || [];
        const card = node("div", "schema-card");
        const head = node("div", "schema-card-head");
        const titleWrap = node("div", "pkg-head-badges");
        titleWrap.appendChild(node("span", "th-cell", m.name + ":" + t.name));
        if (t.keyType) titleWrap.appendChild(node("span", "kind-tag", "key: " + t.keyType));
        if (Array.isArray(t.implements) && t.implements.length > 0) {
          titleWrap.appendChild(node("span", "kind-tag", "implements: " + t.implements.join(", ")));
        }
        head.appendChild(titleWrap);

        const tryBtn = node("button", "studio-btn studio-btn-accent btn-xs", "Test in Sandbox");
        tryBtn.type = "button";
        tryBtn.addEventListener("click", () => {
          switchView("sandbox");
          openSandboxModal({
            mode: "create",
            allowTemplateSwitch: false,
            templateId: fullRef,
            signatoryFields: t.signatoryFields || [],
            fields: flds,
          });
        });
        head.appendChild(tryBtn);
        card.appendChild(head);

        if (flds.length > 0) {
          const sigSet = new Set(t.signatoryFields || []);
          const obsSet = new Set(t.observerFields || []);
          const ftbl = node("table", "data-grid schema-table");
          const fthead = document.createElement("thead");
          const fhr = document.createElement("tr");
          fhr.appendChild(node("th", "col-rownum", "#"));
          fhr.appendChild(node("th", "", "field"));
          fhr.appendChild(node("th", "", "type"));
          fhr.appendChild(node("th", "", "role"));
          fthead.appendChild(fhr);
          ftbl.appendChild(fthead);

          const ftb = document.createElement("tbody");
          flds.forEach((f, i) => {
            const r = document.createElement("tr");
            r.appendChild(node("td", "cell-rownum", i + 1));
            r.appendChild(node("td", "mono", f.name));
            r.appendChild(node("td", "mono muted", f.type));
            const roleTxt = sigSet.has(f.name) ? "signatory" : (obsSet.has(f.name) ? "observer" : "—");
            r.appendChild(node("td", "mono muted", roleTxt));
            ftb.appendChild(r);
          });
          ftbl.appendChild(ftb);
          card.appendChild(ftbl);
        }

        if (Array.isArray(t.choices) && t.choices.length > 0) {
          card.appendChild(node("div", "schema-subhead", "Choices (" + t.choices.length + ")"));
          const ctbl = node("table", "data-grid schema-table");
          const cthead = document.createElement("thead");
          const chr = document.createElement("tr");
          chr.appendChild(node("th", "mono", "choice"));
          chr.appendChild(node("th", "mono", "mode"));
          chr.appendChild(node("th", "mono", "controller"));
          chr.appendChild(node("th", "mono", "arguments"));
          chr.appendChild(node("th", "mono", "return"));
          cthead.appendChild(chr);
          ctbl.appendChild(cthead);

          const ctb = document.createElement("tbody");
          t.choices.forEach((ch) => {
            const r = document.createElement("tr");
            r.appendChild(node("td", "mono", ch.name));
            r.appendChild(node("td", "mono muted", ch.consuming ? "consuming" : "non-consuming"));
            const ctrlTxt = (ch.controllers && ch.controllers.length > 0) ? ch.controllers.join(", ") : "—";
            r.appendChild(node("td", "mono muted", ctrlTxt));
            const argSummary = (ch.argFields && ch.argFields.length > 0)
              ? ch.argFields.map((af) => af.name + ": " + af.type).join(", ")
              : (ch.argType || "Unit");
            r.appendChild(node("td", "mono", argSummary));
            r.appendChild(node("td", "mono muted", ch.retType || "Unit"));
            ctb.appendChild(r);
          });
          ctbl.appendChild(ctb);
          card.appendChild(ctbl);
        }

        pane.appendChild(card);
      });
    });

    /* 3. Interface Cards */
    mods.forEach((m) => {
      (m.interfaces || []).forEach((iface) => {
        const card = node("div", "schema-card");
        const head = node("div", "schema-card-head");
        const titleWrap = node("div", "pkg-head-badges");
        titleWrap.appendChild(node("span", "th-cell", m.name + ":" + iface.name));
        titleWrap.appendChild(node("span", "kind-tag", "interface"));
        if (iface.viewType) titleWrap.appendChild(node("span", "kind-tag", "view: " + iface.viewType));
        head.appendChild(titleWrap);
        card.appendChild(head);

        if (Array.isArray(iface.requires) && iface.requires.length > 0) {
          card.appendChild(node("div", "schema-foot-note mono", "requires: " + iface.requires.join(", ")));
        }

        if (Array.isArray(iface.choices) && iface.choices.length > 0) {
          const ctbl = node("table", "data-grid schema-table");
          const cthead = document.createElement("thead");
          const chr = document.createElement("tr");
          chr.appendChild(node("th", "mono", "choice"));
          chr.appendChild(node("th", "mono", "mode"));
          chr.appendChild(node("th", "mono", "argument"));
          chr.appendChild(node("th", "mono", "return"));
          cthead.appendChild(chr);
          ctbl.appendChild(cthead);

          const ctb = document.createElement("tbody");
          iface.choices.forEach((ch) => {
            const r = document.createElement("tr");
            r.appendChild(node("td", "mono", ch.name));
            r.appendChild(node("td", "mono muted", ch.consuming ? "consuming" : "non-consuming"));
            r.appendChild(node("td", "mono", ch.argType || "Unit"));
            r.appendChild(node("td", "mono muted", ch.retType || "Unit"));
            ctb.appendChild(r);
          });
          ctbl.appendChild(ctb);
          card.appendChild(ctbl);
        }

        pane.appendChild(card);
      });
    });

    /* 4. Modules Table (especially informative for stdlib/library/prim packages) */
    if (mods.length > 0) {
      const modCard = node("div", "schema-card");
      const modHead = node("div", "schema-card-head");
      modHead.appendChild(node("span", "th-cell", "Modules (" + mods.length + ")"));
      modCard.appendChild(modHead);

      const mtbl = node("table", "data-grid schema-table");
      const mthead = document.createElement("thead");
      const mhr = document.createElement("tr");
      mhr.appendChild(node("th", "col-rownum", "#"));
      mhr.appendChild(node("th", "", "module"));
      mhr.appendChild(node("th", "", "templates"));
      mhr.appendChild(node("th", "", "interfaces"));
      mthead.appendChild(mhr);
      mtbl.appendChild(mthead);

      const mtb = document.createElement("tbody");
      mods.forEach((m, i) => {
        const r = document.createElement("tr");
        r.appendChild(node("td", "cell-rownum", i + 1));
        r.appendChild(node("td", "mono", m.name || "(unnamed)"));
        const tCount = (m.templates || []).length;
        const iCount = (m.interfaces || []).length;
        r.appendChild(node("td", "mono muted", tCount > 0 ? String(tCount) : "—"));
        r.appendChild(node("td", "mono muted", iCount > 0 ? String(iCount) : "—"));
        mtb.appendChild(r);
      });
      mtbl.appendChild(mtb);
      modCard.appendChild(mtbl);

      if (totalTemplates === 0 && totalInterfaces === 0) {
        modCard.appendChild(node(
          "div",
          "schema-foot-note",
          "Library / primitive package — defines Daml types, functions, or exceptions without contract templates."
        ));
      }
      pane.appendChild(modCard);
    }

    /* 5. Dependencies Table (clickable navigation to sibling packages) */
    if (rawDeps.length > 0) {
      const depCard = node("div", "schema-card");
      const depHead = node("div", "schema-card-head");
      depHead.appendChild(node("span", "th-cell", "Dependencies (" + rawDeps.length + ")"));
      depCard.appendChild(depHead);

      const dtbl = node("table", "data-grid schema-table");
      const dthead = document.createElement("thead");
      const dhr = document.createElement("tr");
      dhr.appendChild(node("th", "col-rownum", "#"));
      dhr.appendChild(node("th", "", "package"));
      dhr.appendChild(node("th", "", "lf"));
      dhr.appendChild(node("th", "", "package_id"));
      dthead.appendChild(dhr);
      dtbl.appendChild(dthead);

      const dtb = document.createElement("tbody");
      rawDeps.forEach((depId, i) => {
        const meta = depMetaById[depId] || {};
        const label = meta.name
          ? (meta.name + (meta.version ? " " + meta.version : ""))
          : shortId(depId, 8);
        const r = document.createElement("tr");
        r.appendChild(node("td", "cell-rownum", i + 1));
        const nameTd = document.createElement("td");
        const inList = state.packages.some((p) => p.packageId === depId);
        if (inList) {
          const linkBtn = node("button", "pkg-link-btn mono", label);
          linkBtn.type = "button";
          linkBtn.addEventListener("click", () => selectPackage(depId));
          nameTd.appendChild(linkBtn);
        } else {
          nameTd.appendChild(node("span", "mono", label));
        }
        r.appendChild(nameTd);
        r.appendChild(node("td", "mono muted", meta.lfVersion || "—"));
        const idTd = document.createElement("td");
        idTd.appendChild(makeCopyCell(shortId(depId, 11), depId, true, "Copy Package ID"));
        r.appendChild(idTd);
        dtb.appendChild(r);
      });
      dtbl.appendChild(dtb);
      depCard.appendChild(dtbl);
      pane.appendChild(depCard);
    }
  }

  /* ── Sandbox Command Modal (Party Dropdowns, Multi-ActAs, Auth Auto-Fix!) ─ */

  function defaultForType(typeStr, fieldName) {
    const p0 = (state.sandbox.parties && state.sandbox.parties[0]) || state.party || "";
    const p1 = (state.sandbox.parties && state.sandbox.parties[1]) || p0;
    if (typeStr === "Party") {
      if (fieldName === "owner" || fieldName === "investor" || fieldName === "newOwner" || fieldName === "newInvestor") return p1;
      return p0;
    }
    if (typeStr && (typeStr.includes("Decimal") || typeStr.includes("Numeric"))) return "100000.00";
    if (typeStr === "Int64") return "365";
    if (typeStr === "Date") return "2027-11-01";
    if (typeStr === "Bool") return "false";
    if (fieldName === "isin") return "KR7005930003";
    if (fieldName === "currency" || fieldName === "assetSymbol") return "USD";
    return "sample";
  }

  function openSandboxModal(ctx) {
    el("modal-auth-error").classList.add("hidden");
    state.missingAuthParties = [];

    const pickerWrap = el("modal-tpl-picker-wrap");
    const tplSelect = el("modal-tpl-select");

    if (ctx.mode === "create" && ctx.allowTemplateSwitch && state.knownTemplates.length > 0) {
      pickerWrap.classList.remove("hidden");
      clearEl(tplSelect);
      state.knownTemplates.forEach((kt, idx) => {
        const opt = document.createElement("option");
        opt.value = String(idx);
        opt.textContent = kt.shortName;
        tplSelect.appendChild(opt);
      });
      const first = state.knownTemplates[0];
      ctx.templateId = first.templateId;
      ctx.fields = first.fields;
      ctx.signatoryFields = first.signatoryFields;
      tplSelect.onchange = () => {
        const sel = state.knownTemplates[Number(tplSelect.value)] || state.knownTemplates[0];
        state.modalContext.templateId = sel.templateId;
        state.modalContext.fields = sel.fields;
        state.modalContext.signatoryFields = sel.signatoryFields;
        el("modal-auth-error").classList.add("hidden");
        renderSandboxModalForm();
      };
      enhanceSelects(pickerWrap);
    } else {
      pickerWrap.classList.add("hidden");
    }

    state.modalContext = ctx;
    renderSandboxModalForm();
    el("test-modal-backdrop").classList.remove("hidden");
  }

  function renderSandboxModalForm() {
    const ctx = state.modalContext;
    if (!ctx) return;

    el("test-modal-title").textContent = ctx.mode === "create" ? "Create Contract" : ("Exercise " + ctx.choiceName);
    el("test-modal-subtitle").textContent = shortTemplate(ctx.templateId) + (ctx.contractId ? " · " + ctx.contractId : "");

    /* Multi-checkbox ActAs party bar */
    const actBox = el("modal-actas-list");
    clearEl(actBox);
    const sbxParties = state.sandbox.parties || [];
    const preselected = ctx.preselectActAs || (sbxParties[0] ? [sbxParties[0]] : []);
    ctx.actCheckboxes = [];

    sbxParties.forEach((p) => {
      const lbl = node("label", "col-check-item");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = p;
      cb.checked = preselected.includes(p);
      lbl.appendChild(cb);
      lbl.appendChild(node("span", "mono", shortParty(p)));
      actBox.appendChild(lbl);
      ctx.actCheckboxes.push(cb);
    });

    /* Smart Typed Field Table */
    const flds = ctx.fields || [];
    const fieldsWrap = el("modal-fields-wrap");
    const tbody = el("test-modal-fields");
    clearEl(tbody);
    ctx.inputs = [];

    if (flds.length === 0) {
      fieldsWrap.classList.add("hidden");
      return;
    }
    fieldsWrap.classList.remove("hidden");

    flds.forEach((f) => {
      const r = document.createElement("tr");
      r.appendChild(node("td", "mono", f.name));
      r.appendChild(node("td", "mono muted", f.type || "Text"));
      const td = document.createElement("td");

      let ctrl;
      if (f.type === "Party") {
        ctrl = node("select", "studio-select select-xs select-block");
        const defVal = defaultForType("Party", f.name);
        sbxParties.forEach((p) => {
          const o = document.createElement("option");
          o.value = p;
          o.textContent = shortParty(p);
          o.title = p;
          ctrl.appendChild(o);
        });
        ctrl.value = defVal;
      } else if (f.type === "Bool") {
        ctrl = node("select", "studio-select select-xs select-block");
        ["false", "true"].forEach((bv) => {
          const o = document.createElement("option");
          o.value = bv;
          o.textContent = bv;
          ctrl.appendChild(o);
        });
      } else {
        ctrl = node("input", "form-cell-input");
        ctrl.type = "text";
        ctrl.value = defaultForType(f.type, f.name);
      }

      ctrl.dataset.key = f.name;
      ctrl.dataset.damlType = f.type || "Text";
      td.appendChild(ctrl);
      r.appendChild(td);
      tbody.appendChild(r);
      enhanceSelects(td);
      ctx.inputs.push(ctrl);
    });
  }

  function runLocalSandboxFallback(ctx, actAs, args) {
    const schema = findTemplateSchema(ctx.templateId);
    if (ctx.mode === "create") {
      const reqSigs = [];
      const obs = [];
      if (schema) {
        (schema.signatoryFields || []).forEach((sf) => {
          if (args[sf] && !reqSigs.includes(args[sf])) reqSigs.push(args[sf]);
        });
        (schema.observerFields || []).forEach((of) => {
          if (args[of] && !reqSigs.includes(args[of]) && !obs.includes(args[of])) obs.push(args[of]);
        });
      }
      const missing = reqSigs.filter((p) => !actAs.includes(p));
      if (missing.length > 0) {
        return {
          ok: false,
          missingParties: missing,
          error: "DAML_AUTHORIZATION_ERROR: missing signatory authorization from " + missing.map(shortParty).join(", "),
        };
      }
      state.sandbox.offset = (state.sandbox.offset || 0) + 1;
      const off = state.sandbox.offset;
      const cid = "sbx-" + String(off).padStart(4, "0");
      const sigs = reqSigs.length > 0 ? reqSigs : actAs.slice();
      state.sandbox.contracts.unshift({
        contractId: cid,
        templateId: ctx.templateId,
        active: true,
        createdAtOffset: off,
        archivedAtOffset: null,
        archivedByChoice: null,
        signatories: sigs,
        observers: obs,
        witnessParties: sigs.concat(obs.filter((p) => !sigs.includes(p))),
        createArgument: args,
      });
      return { ok: true, contractId: cid, offset: off, data: state.sandbox };
    }

    const target = state.sandbox.contracts.find((c) => c.contractId === ctx.contractId && c.active);
    if (!target) return { ok: false, error: "Active contract not found" };
    const chDef = schema && (schema.choices || []).find((ch) => ch.name === ctx.choiceName);
    const reqCtrl = [];
    if (chDef && chDef.controllers) {
      chDef.controllers.forEach((cf) => {
        const pv = target.createArgument && target.createArgument[cf];
        if (pv && !reqCtrl.includes(pv)) reqCtrl.push(pv);
      });
    }
    const missingCtrl = reqCtrl.filter((p) => !actAs.includes(p));
    if (missingCtrl.length > 0) {
      return {
        ok: false,
        missingParties: missingCtrl,
        error: "DAML_AUTHORIZATION_ERROR: missing controller authorization from " + missingCtrl.map(shortParty).join(", "),
      };
    }
    state.sandbox.offset = (state.sandbox.offset || 0) + 1;
    const off = state.sandbox.offset;
    const consuming = chDef ? Boolean(chDef.consuming) : true;
    if (consuming) {
      target.active = false;
      target.archivedAtOffset = off;
      target.archivedByChoice = ctx.choiceName;
    }
    return { ok: true, offset: off, data: state.sandbox };
  }

  async function executeSandboxModal() {
    const ctx = state.modalContext;
    if (!ctx) return;

    const actAs = (ctx.actCheckboxes || []).filter((cb) => cb.checked).map((cb) => cb.value);
    const args = {};
    (ctx.inputs || []).forEach((inp) => {
      args[inp.dataset.key] = inp.dataset.damlType === "Bool" ? (inp.value === "true") : inp.value;
    });

    let out = null;
    let statusOk = false;
    try {
      const res = await fetch("/api/v1/lab/sandbox/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: ctx.mode,
          actAs: actAs,
          templateId: ctx.templateId,
          contractId: ctx.contractId,
          choiceName: ctx.choiceName,
          arguments: args,
          choiceArgument: args,
        }),
      });
      if (res.status !== 404 && res.status !== 405) {
        out = await res.json().catch(() => ({}));
        statusOk = res.ok;
      }
    } catch (_e) {}

    if (!out) {
      out = runLocalSandboxFallback(ctx, actAs, args);
      statusOk = Boolean(out.ok);
    }

    if (!statusOk) {
      const errCard = el("modal-auth-error");
      el("modal-auth-error-msg").textContent = out.error || "Execution failed";
      state.missingAuthParties = Array.isArray(out.missingParties) ? out.missingParties : [];
      const fixBtn = el("btn-modal-autofix");
      if (state.missingAuthParties.length > 0) {
        const names = state.missingAuthParties.map(shortParty).join(", ");
        fixBtn.textContent = "Add " + names + " & Retry";
        fixBtn.classList.remove("hidden");
      } else {
        fixBtn.classList.add("hidden");
      }
      errCard.classList.remove("hidden");
      return;
    }

    state.sandbox = out.data || state.sandbox;
    el("test-modal-backdrop").classList.add("hidden");
    syncSandboxUI();
    if (ctx.mode === "exercise" && state.selectedSbxContract) {
      const updated = state.sandbox.contracts.find((c) => c.contractId === state.selectedSbxContract.contractId);
      if (updated) renderSandboxInspector(updated);
    }
    showToast(ctx.mode === "create"
      ? ("Sandbox contract " + out.contractId + " created")
      : ("Choice " + ctx.choiceName + " executed at sandbox offset " + out.offset));
  }

  /* ── Navigation & Events ────────────────────────────────────────────── */

  const VIEW_META = {
    acs: { title: "Live Contracts", lab: false, chip: "Read-Only" },
    updates: { title: "Live Updates", lab: false, chip: "Read-Only" },
    nodes: { title: "Nodes", lab: false, chip: "Read-Only" },
    packages: { title: "Packages & DARs", lab: false, chip: "Read-Only" },
    scenarios: { title: "Scenarios", lab: true, chip: "In-Memory" },
    sandbox: { title: "Sandbox", lab: true, chip: "In-Memory" },
  };

  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-row").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".studio-view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === "view-" + viewName);
    });
    renderSidebarTemplates();

    const meta = VIEW_META[viewName] || { title: viewName, lab: false, chip: "Read-Only" };
    el("crumb-view").textContent = (viewName === "acs" && state.sidebarTemplate) ? state.sidebarTemplate : meta.title;
    el("topbar-mode-chip").textContent = meta.chip;

    if (viewName === "nodes") loadHealthAndNodes();
    if (viewName === "acs") loadAcs();
    if (viewName === "scenarios") loadScenarios();
    if (viewName === "sandbox") loadSandbox();
    if (viewName === "updates") {
      loadUpdatesHistory();
      startSse(state.ledgerEnd);
    } else {
      stopSse();
    }
    if (viewName === "packages") loadPackages();
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    el("theme-label").textContent = theme === "dark" ? "Light Mode" : "Dark Mode";
    try { localStorage.setItem("canton_rs_ui_theme", theme); } catch (_e) {}
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem("canton_rs_ui_theme"); } catch (_e) {}
    if (saved === "light" || saved === "dark") applyTheme(saved);
    else {
      const dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      applyTheme(dark ? "dark" : "light");
    }
  }

  function toggleSnippets(force) {
    const dock = el("snippet-dock");
    const btn = el("btn-snippet-toggle");
    const open = force !== undefined ? force : dock.classList.contains("hidden");
    dock.classList.toggle("hidden", !open);
    btn.classList.toggle("active", open);
    btn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function bindEvents() {
    document.querySelectorAll(".nav-row").forEach((b) => {
      b.addEventListener("click", () => {
        if (b.dataset.view === "acs") {
          state.sidebarTemplate = "";
          renderSidebarTemplates();
        }
        switchView(b.dataset.view);
      });
    });

    /* Welcome Status Modal */
    el("btn-open-welcome").addEventListener("click", () => openWelcomeModal(true));
    el("btn-welcome-close").addEventListener("click", closeWelcomeModal);
    el("btn-welcome-start").addEventListener("click", closeWelcomeModal);
    el("welcome-modal-backdrop").addEventListener("click", (ev) => {
      if (ev.target === el("welcome-modal-backdrop")) closeWelcomeModal();
    });

    /* Live ACS controls */
    el("party-select").addEventListener("change", (ev) => {
      state.party = ev.target.value;
      state.selectedContract = null;
      el("contract-drawer").classList.add("hidden");
      loadAcs();
      if (state.view === "updates") {
        loadUpdatesHistory();
        startSse(state.ledgerEnd);
      }
    });
    el("acs-keyword-input").addEventListener("input", applyClientFiltersAndRender);
    el("acs-limit-select").addEventListener("change", loadAcs);
    el("btn-acs-query").addEventListener("click", loadAcs);

    el("btn-filter-open").addEventListener("click", (ev) => {
      ev.stopPropagation();
      el("columns-popover").classList.add("hidden");
      el("filter-popover").classList.toggle("hidden");
    });
    el("btn-filter-cancel").addEventListener("click", () => el("filter-popover").classList.add("hidden"));
    el("btn-filter-x").addEventListener("click", () => el("filter-popover").classList.add("hidden"));
    el("btn-filter-apply").addEventListener("click", () => {
      const val = el("filter-val-input").value.trim();
      if (!val) return;
      state.filters.push({ col: el("filter-col-select").value, op: el("filter-op-select").value, val: val });
      el("filter-val-input").value = "";
      el("filter-popover").classList.add("hidden");
      applyClientFiltersAndRender();
    });
    el("btn-filters-clear").addEventListener("click", () => {
      state.filters = [];
      state.sidebarTemplate = "";
      el("crumb-view").textContent = "Live Contracts";
      renderSidebarTemplates();
      applyClientFiltersAndRender();
    });
    el("btn-columns-open").addEventListener("click", (ev) => {
      ev.stopPropagation();
      el("filter-popover").classList.add("hidden");
      el("columns-popover").classList.toggle("hidden");
    });
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".popover-anchor")) {
        el("filter-popover").classList.add("hidden");
        el("columns-popover").classList.add("hidden");
      }
    });

    el("itab-fields").addEventListener("click", () => switchInspectorTab("fields"));
    el("itab-privacy").addEventListener("click", () => switchInspectorTab("privacy"));
    el("itab-api").addEventListener("click", () => switchInspectorTab("api"));
    el("btn-close-drawer").addEventListener("click", () => {
      state.selectedContract = null;
      el("contract-drawer").classList.add("hidden");
      renderAcsRows();
    });

    /* Scenarios controls */
    el("scen-filter-input").addEventListener("input", renderScenarioList);
    el("scen-show-archived").addEventListener("change", renderActiveScenario);
    el("btn-run-scenario").addEventListener("click", runSelectedScenario);
    el("btn-run-all-scenarios").addEventListener("click", runAllScenarios);
    document.querySelectorAll(".scen-mode-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.scenarioSubTab = b.dataset.scenTab;
        document.querySelectorAll(".scen-mode-btn").forEach((x) => x.classList.toggle("active", x === b));
        renderActiveScenario();
      });
    });

    /* Sandbox controls */
    el("sbx-keyword-input").addEventListener("input", renderSandboxRows);
    el("sbx-party-filter").addEventListener("change", renderSandboxRows);
    el("sbx-show-archived").addEventListener("change", renderSandboxRows);
    el("btn-close-sbx-drawer").addEventListener("click", () => {
      state.selectedSbxContract = null;
      el("sbx-drawer").classList.add("hidden");
      renderSandboxRows();
    });
    el("btn-sbx-reset").addEventListener("click", async () => {
      try {
        const res = await fetch("/api/v1/lab/sandbox/reset", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (res.ok) {
          const out = await res.json();
          if (out.ok) state.sandbox = out.data;
        } else {
          state.sandbox = createDemoSandboxSeed();
        }
      } catch (_e) {
        state.sandbox = createDemoSandboxSeed();
      }
      state.selectedSbxContract = null;
      el("sbx-drawer").classList.add("hidden");
      syncSandboxUI();
      showToast("Sandbox reset to initial seed state");
    });
    el("btn-sbx-create").addEventListener("click", () => {
      openSandboxModal({
        mode: "create",
        allowTemplateSwitch: true,
        templateId: "",
        fields: [],
      });
    });

    /* Sandbox Add Party Modal */
    el("btn-sbx-add-party").addEventListener("click", () => {
      el("sbx-new-party-input").value = "";
      el("party-modal-backdrop").classList.remove("hidden");
      el("sbx-new-party-input").focus();
    });
    el("btn-party-modal-close").addEventListener("click", () => el("party-modal-backdrop").classList.add("hidden"));
    el("btn-party-cancel").addEventListener("click", () => el("party-modal-backdrop").classList.add("hidden"));
    el("btn-party-confirm").addEventListener("click", async () => {
      const hint = el("sbx-new-party-input").value.trim();
      if (!hint) return;
      try {
        const res = await fetch("/api/v1/lab/sandbox/party", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ hint: hint }),
        });
        if (res.ok) {
          const out = await res.json();
          if (out.ok) state.sandbox = out.data;
        } else {
          const full = hint + "::1220sbx" + String(state.sandbox.parties.length + 1).padStart(58, "0");
          state.sandbox.parties.push(full);
        }
      } catch (_e) {
        const full = hint + "::1220sbx" + String(state.sandbox.parties.length + 1).padStart(58, "0");
        state.sandbox.parties.push(full);
      }
      el("party-modal-backdrop").classList.add("hidden");
      syncSandboxUI();
      showToast("Allocated sandbox party " + hint);
    });

    /* Sandbox Command Modal + 1-Click Missing Signatory Auto-Fix! */
    el("btn-modal-close").addEventListener("click", () => el("test-modal-backdrop").classList.add("hidden"));
    el("btn-modal-cancel").addEventListener("click", () => el("test-modal-backdrop").classList.add("hidden"));
    el("btn-modal-run").addEventListener("click", executeSandboxModal);
    el("btn-modal-autofix").addEventListener("click", () => {
      const ctx = state.modalContext;
      if (!ctx || !ctx.actCheckboxes) return;
      ctx.actCheckboxes.forEach((cb) => {
        if (state.missingAuthParties.includes(cb.value)) cb.checked = true;
      });
      el("modal-auth-error").classList.add("hidden");
      executeSandboxModal();
    });

    /* Nodes, Updates, Packages, Snippets, Theme */
    el("btn-refresh").addEventListener("click", () => {
      loadHealthAndNodes();
      loadParties();
    });
    el("updates-filter-input").addEventListener("input", renderUpdatesGrid);
    el("btn-updates-load").addEventListener("click", loadUpdatesHistory);
    el("btn-sse-toggle").addEventListener("click", () => {
      state.ssePaused = !state.ssePaused;
      el("btn-sse-toggle").textContent = state.ssePaused ? "Resume" : "Pause";
      if (!state.ssePaused && state.pausedUpdates.length > 0) {
        state.updates = state.pausedUpdates.concat(state.updates).slice(0, 200);
        state.pausedUpdates = [];
        renderUpdatesGrid();
      }
    });
    el("btn-sse-reconnect").addEventListener("click", () => startSse(state.ledgerEnd));
    el("btn-updates-clear").addEventListener("click", () => {
      state.updates = [];
      state.pausedUpdates = [];
      renderUpdatesGrid();
    });
    el("pkg-filter-input").addEventListener("input", renderPackageList);
    el("btn-pkg-reload").addEventListener("click", loadPackages);

    el("btn-snippet-toggle").addEventListener("click", () => toggleSnippets());
    el("btn-snippet-close").addEventListener("click", () => toggleSnippets(false));
    document.querySelectorAll("[data-open-snippet]").forEach((btn) => {
      btn.addEventListener("click", () => toggleSnippets(true));
    });
    document.querySelectorAll(".snippet-seg").forEach((b) => {
      b.addEventListener("click", () => {
        state.snippetTab = b.dataset.snippetTab;
        document.querySelectorAll(".snippet-seg").forEach((x) => x.classList.toggle("active", x === b));
        renderSnippetCode();
      });
    });
    el("btn-snippet-copy").addEventListener("click", (ev) => {
      copyText(el("snippet-code-text").textContent, ev.currentTarget);
    });
    el("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "light";
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (!el("welcome-modal-backdrop").classList.contains("hidden")) closeWelcomeModal();
        else if (!el("test-modal-backdrop").classList.contains("hidden")) el("test-modal-backdrop").classList.add("hidden");
        else if (!el("party-modal-backdrop").classList.contains("hidden")) el("party-modal-backdrop").classList.add("hidden");
        else if (!el("filter-popover").classList.contains("hidden")) el("filter-popover").classList.add("hidden");
        else if (!el("columns-popover").classList.contains("hidden")) el("columns-popover").classList.add("hidden");
        else if (!el("contract-drawer").classList.contains("hidden")) el("btn-close-drawer").click();
        else if (!el("sbx-drawer").classList.contains("hidden")) el("btn-close-sbx-drawer").click();
        else if (!el("snippet-dock").classList.contains("hidden")) toggleSnippets(false);
      }
    });
  }

  async function init() {
    initTheme();
    enhanceSelects();
    renderColumnsChecklist();
    renderAcsHeader();
    bindEvents();
    await loadHealthAndNodes();
    await loadParties();
    await Promise.all([loadAcs(), loadPackages(), loadScenarios(), loadSandbox()]);
    openWelcomeModal(false);
  }

  init();
})();
