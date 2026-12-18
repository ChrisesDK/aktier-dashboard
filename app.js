/* Aktier dashboard - decrypts data.enc.json in the browser and renders it. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const KEY_STORE = "aktier.key.v1";
  const TZ = "Europe/Copenhagen";
  const state = { enc: null, key: null, data: null, range: 0, hidden: new Set(), feedLimit: 25 };

  /* ---------------- formatting ---------------- */
  const nf0 = new Intl.NumberFormat("da-DK", { maximumFractionDigits: 0 });
  const nf1 = new Intl.NumberFormat("da-DK", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const nf2 = new Intl.NumberFormat("da-DK", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const MINUS = "−";
  const kr = (v) => `${nf0.format(Math.round(v))} kr`;
  const sKr = (v) => `${v >= 0 ? "+" : MINUS}${kr(Math.abs(v))}`;
  const pct = (v, signed = true) => `${signed ? (v >= 0 ? "+" : MINUS) : ""}${nf1.format(Math.abs(v * 100))} %`;
  const cls = (v) => (v > 0.0049 ? "pos" : v < -0.0049 ? "neg" : "");
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const dmy = (iso) => { const [y, m, d] = iso.slice(0, 10).split("-").map(Number); return `${d} ${MONTHS[m - 1]} ${y}`; };
  const dm = (iso) => { const [, m, d] = iso.slice(0, 10).split("-").map(Number); return `${d} ${MONTHS[m - 1]}`; };
  const hm = (iso) => iso.slice(11, 16);
  const nf01 = new Intl.NumberFormat("da-DK", { maximumFractionDigits: 1 });
  const compact = (v) => (Math.abs(v) >= 1e6 ? `${nf1.format(v / 1e6)} mio.` : Math.abs(v) >= 1e3 ? `${nf01.format(v / 1e3)}k` : nf0.format(v));

  /* ---------------- Copenhagen time ---------------- */
  const cphFmt = new Intl.DateTimeFormat("en-GB", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  function cphParts(date) {
    const p = Object.fromEntries(cphFmt.formatToParts(date).map((x) => [x.type, x.value]));
    return { y: +p.year, mo: +p.month, d: +p.day, h: +p.hour % 24, mi: +p.minute, s: +p.second };
  }
  // Copenhagen wall-clock time -> real instant (handles summer/winter time)
  function cphToDate(y, mo, d, h, mi) {
    let guess = Date.UTC(y, mo - 1, d, h, mi);
    for (let i = 0; i < 2; i++) {
      const p = cphParts(new Date(guess));
      const asUtc = Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi);
      guess += Date.UTC(y, mo - 1, d, h, mi) - asUtc;
    }
    return new Date(guess);
  }
  const isoToDate = (iso) => { const [a, b = "00:00"] = iso.split(/[ T]/); const [y, m, d] = a.split("-").map(Number); const [h, mi] = b.split(":").map(Number); return cphToDate(y, m, d, h, mi); };
  function relDay(date) {
    const a = cphParts(date), b = cphParts(new Date());
    const da = Date.UTC(a.y, a.mo - 1, a.d), db = Date.UTC(b.y, b.mo - 1, b.d);
    const diff = Math.round((da - db) / 864e5);
    if (diff === 0) return "today";
    if (diff === 1) return "tomorrow";
    if (diff === -1) return "yesterday";
    return `${DOW[new Date(da).getUTCDay()]} ${a.d} ${MONTHS[a.mo - 1]}`;
  }

  /* ---------------- crypto ---------------- */
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const toB64 = (u8) => btoa(String.fromCharCode(...u8));
  async function deriveKey(password, enc) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64(enc.salt), iterations: enc.iter }, base, 256);
    return new Uint8Array(bits);
  }
  async function decrypt(rawKey, enc) {
    const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(enc.iv) }, key, b64(enc.ct));
    return JSON.parse(new TextDecoder().decode(pt));
  }
  async function fetchEnc() {
    const r = await fetch(`data.enc.json?t=${Date.now()}`, { cache: "no-store" });
    if (!r.ok) throw new Error(`Could not load data (${r.status})`);
    return r.json();
  }
  const storedKey = () => localStorage.getItem(KEY_STORE) || sessionStorage.getItem(KEY_STORE);

  /* ---------------- boot / login ---------------- */
  async function boot() {
    try {
      state.enc = await fetchEnc();
    } catch (e) {
      $("boot").hidden = true;
      showLogin(e.message);
      return;
    }
    const k = storedKey();
    if (k) {
      try {
        state.key = b64(k);
        state.data = await decrypt(state.key, state.enc);
        $("boot").hidden = true;
        showApp();
        return;
      } catch { localStorage.removeItem(KEY_STORE); sessionStorage.removeItem(KEY_STORE); }
    }
    $("boot").hidden = true;
    showLogin();
  }

  function showLogin(msg = "") {
    $("app").hidden = true;
    $("login").hidden = false;
    $("login-error").textContent = msg;
    setTimeout(() => $("pw").focus(), 50);
  }

  $("pw-toggle").addEventListener("click", () => {
    const pw = $("pw"); const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    $("pw-toggle").textContent = show ? "Hide" : "Show";
    $("pw-toggle").setAttribute("aria-label", show ? "Hide password" : "Show password");
  });

  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("unlock"), err = $("login-error");
    btn.disabled = true; btn.querySelector(".btn-label").textContent = "Unlocking…"; err.textContent = "";
    try {
      if (!state.enc) state.enc = await fetchEnc();
      const key = await deriveKey($("pw").value, state.enc);
      state.data = await decrypt(key, state.enc);
      state.key = key;
      ($("remember").checked ? localStorage : sessionStorage).setItem(KEY_STORE, toB64(key));
      $("pw").value = "";
      showApp();
    } catch (e) {
      err.textContent = e.name === "OperationError" ? "Wrong password." : e.message;
      const card = $("login-form"); card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake");
      $("pw").select();
    } finally {
      btn.disabled = false; btn.querySelector(".btn-label").textContent = "Unlock";
    }
  });

  $("lock").addEventListener("click", () => {
    localStorage.removeItem(KEY_STORE); sessionStorage.removeItem(KEY_STORE);
    state.key = null; state.data = null;
    showLogin();
  });

  async function refresh(manual) {
    if (!state.key) return;
    const btn = $("refresh");
    if (manual) btn.classList.add("spin");
    try {
      state.enc = await fetchEnc();
      state.data = await decrypt(state.key, state.enc);
      render();
    } catch (e) {
      if (e.name === "OperationError") { $("lock").click(); showLogin("The password has changed - please log in again."); }
    } finally {
      setTimeout(() => btn.classList.remove("spin"), 400);
    }
  }
  $("refresh").addEventListener("click", () => refresh(true));
  setInterval(() => { if (document.visibilityState === "visible") refresh(false); }, 5 * 60 * 1000);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && state.key) refresh(false); });

  function showApp() {
    $("login").hidden = true;
    $("app").hidden = false;
    render();
  }

  /* ---------------- render ---------------- */
  function render() {
    const D = state.data;
    renderStatus(D);
    renderHero(D);
    renderChart();
    renderSeriesTable(D);
    renderHoldings(D);
    renderFeed(D);
    renderHow(D);
    renderFooter(D);
  }

  function renderStatus(D) {
    const last = isoToDate(D.last_run);
    const hours = (Date.now() - last) / 36e5;
    const weekend = [0, 6].includes(new Date().getDay());
    const stale = hours > (weekend ? 72 : 26);
    $("status-pill").querySelector(".dot").classList.toggle("stale", stale);
    const short = window.matchMedia("(max-width: 420px)").matches;
    const when = `${relDay(last)} ${hm(D.last_run)}`;
    $("status-text").textContent = short ? when.replace(/^./, (c) => c.toUpperCase()) : `Last run ${when}`;
    $("status-pill").title = stale ? "The last run is older than expected - check GitHub Actions." : "Simulation is running on schedule.";
  }

  function renderHero(D) {
    const S = D.summary;
    $("hero-value").textContent = kr(S.total);
    const ht = $("hero-today");
    ht.className = `chip ${cls(S.day_change)}`;
    ht.textContent = `${sKr(S.day_change)} today`;
    $("st-deposits").textContent = kr(S.deposits);
    const gain = S.total - S.deposits;
    $("st-gain").innerHTML = `<span class="${cls(gain)}">${sKr(gain)} (${pct(S.deposits ? gain / S.deposits : 0)})</span>`;
    const tax = Math.max(0, S.total - S.after_tax);
    $("hero-note").textContent = tax >= 1
      ? `If you took it all out today, you would keep ${kr(S.after_tax)} after tax.`
      : `Since ${dmy(D.start_date)}. Simulated money, real prices.`;
  }

  /* ---------------- chart ---------------- */
  const SERIES = [
    { k: "dep", label: "Deposited", color: "var(--series-d)", dash: "5 4", width: 1.5 },
    { k: "t", label: "Worth", color: "var(--series-s)", width: 2.25, area: true },
  ];
  function visibleSeries() {
    const all = state.data.series;
    if (!state.range) return all;
    const last = new Date(all[all.length - 1].d);
    const from = new Date(last - state.range * 864e5).toISOString().slice(0, 10);
    const out = all.filter((p) => p.d >= from);
    return out.length > 1 ? out : all.slice(-2);
  }
  function niceStep(span, n) {
    const raw = span / n, mag = 10 ** Math.floor(Math.log10(raw));
    return [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  }

  function renderChart() {
    const svg = $("chart-svg"), box = $("chart");
    const W = box.clientWidth, H = box.clientHeight;
    if (!W) return;
    const pts = visibleSeries();
    const keys = SERIES.filter((s) => !state.hidden.has(s.k));
    const vals = pts.flatMap((p) => keys.map((s) => p[s.k]));
    if (!vals.length) vals.push(...pts.map((p) => p.t));
    let lo = Math.min(...vals), hi = Math.max(...vals);
    const pad = (hi - lo) * 0.08 || hi * 0.05 || 1;
    lo -= pad; hi += pad;
    const step = niceStep(hi - lo, W < 500 ? 4 : 5);
    lo = Math.floor(lo / step) * step; hi = Math.ceil(hi / step) * step;
    const L = W < 500 ? 44 : 60, R = 10, T = 8, B = 24;
    const n = pts.length;
    const X = (i) => L + (n < 2 ? (W - L - R) / 2 : (i * (W - L - R)) / (n - 1));
    const Y = (v) => T + ((hi - v) * (H - T - B)) / (hi - lo);
    let out = `<svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">`;
    out += `<defs><linearGradient id="g-s" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--series-s)" stop-opacity=".16"/><stop offset="1" stop-color="var(--series-s)" stop-opacity="0"/></linearGradient></defs>`;
    for (let v = lo; v <= hi + step / 2; v += step) {
      out += `<line x1="${L}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)" stroke-width="1"/>`;
      out += `<text x="${L - 8}" y="${Y(v) + 4}" text-anchor="end" font-size="11" fill="var(--text-3)">${compact(v)}</text>`;
    }
    const shortRange = (new Date(pts[n - 1].d) - new Date(pts[0].d)) / 864e5 <= 75;
    const ticks = [];
    if (shortRange) {
      const nl = Math.min(W < 500 ? 4 : 6, n);
      for (let j = 0; j < nl; j++) ticks.push(Math.round((j * (n - 1)) / Math.max(1, nl - 1)));
    } else {
      for (let i = 1; i < n; i++) if (pts[i].d.slice(0, 7) !== pts[i - 1].d.slice(0, 7)) ticks.push(i);
    }
    const minGap = W < 500 ? 44 : 56;
    let lastX = -1e9;
    for (const i of ticks) {
      const x = X(i);
      if (x - lastX < minGap || x > W - R - 14) continue;
      lastX = x;
      const [y, m, d] = pts[i].d.split("-").map(Number);
      const label = shortRange ? `${d} ${MONTHS[m - 1]}` : m === 1 ? `Jan '${String(y).slice(2)}` : MONTHS[m - 1];
      out += `<text x="${x}" y="${H - 6}" text-anchor="middle" font-size="11" fill="var(--text-3)">${label}</text>`;
    }
    for (const s of SERIES) {
      if (state.hidden.has(s.k)) continue;
      const d = pts.map((p, i) => `${i ? "L" : "M"}${X(i).toFixed(1)},${Y(p[s.k]).toFixed(1)}`).join("");
      if (s.area) out += `<path d="${d}L${X(n - 1)},${H - B}L${X(0)},${H - B}Z" fill="url(#g-s)"/>`;
      out += `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="${s.width}" stroke-linejoin="round" stroke-linecap="round"${s.dash ? ` stroke-dasharray="${s.dash}"` : ""}/>`;
    }
    for (const s of SERIES) {
      if (state.hidden.has(s.k) || s.dash) continue;
      out += `<circle cx="${X(n - 1)}" cy="${Y(pts[n - 1][s.k])}" r="4" fill="${s.color}" stroke="var(--surface)" stroke-width="2"/>`;
    }
    out += `<g id="cross" visibility="hidden"><line id="cross-l" y1="${T}" y2="${H - B}" stroke="var(--text-3)" stroke-width="1"/>`;
    for (const s of SERIES) out += `<circle id="cross-${s.k}" r="4.5" fill="${s.color}" stroke="var(--surface)" stroke-width="2"/>`;
    out += `</g></svg>`;
    svg.outerHTML = out.replace("<svg ", '<svg id="chart-svg" role="img" aria-label="Portfolio value over time" ');

    const tip = $("tip");
    const el = $("chart-svg");
    const move = (ev) => {
      const r = el.getBoundingClientRect();
      const x = ev.clientX - r.left;
      let i = n < 2 ? 0 : Math.round(((x - L) * (n - 1)) / (W - L - R));
      i = Math.max(0, Math.min(n - 1, i));
      const p = pts[i];
      $("cross").setAttribute("visibility", "visible");
      $("cross-l").setAttribute("x1", X(i)); $("cross-l").setAttribute("x2", X(i));
      for (const s of SERIES) {
        const c = $(`cross-${s.k}`);
        c.setAttribute("visibility", state.hidden.has(s.k) ? "hidden" : "visible");
        c.setAttribute("cx", X(i)); c.setAttribute("cy", Y(p[s.k]));
      }
      const row = (label, color, v, dash) => `<div class="row"><span><i class="sw" style="background:${dash ? "transparent;border-top:2px dashed " + color : color};${dash ? "height:0" : ""}"></i>${label}</span><span>${kr(v)}</span></div>`;
      tip.innerHTML = `<b>${dmy(p.d)}</b>` +
        row("Worth", "var(--series-s)", p.t) +
        row("Paid in", "var(--series-d)", p.dep, true) +
        `<div class="row"><span>Gain or loss</span><span class="${cls(p.t - p.dep)}">${sKr(p.t - p.dep)}</span></div>`;
      tip.hidden = false;
      const tw = tip.offsetWidth;
      const left = X(i) + 14 + tw > W ? X(i) - tw - 14 : X(i) + 14;
      tip.style.left = `${Math.max(0, left)}px`;
    };
    const leave = () => { tip.hidden = true; $("cross")?.setAttribute("visibility", "hidden"); };
    el.addEventListener("pointermove", move);
    el.addEventListener("pointerdown", move);
    el.addEventListener("pointerleave", leave);
    el.addEventListener("pointercancel", leave);
  }

  $("range").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    state.range = +b.dataset.range;
    for (const x of $("range").children) x.setAttribute("aria-selected", String(x === b));
    renderChart();
  });
  new ResizeObserver(() => state.data && renderChart()).observe($("chart"));

  function renderSeriesTable(D) {
    const rows = [...D.series].reverse().map((p) => `<tr><td>${dmy(p.d)}</td><td class="n">${kr(p.t)}</td><td class="n">${kr(p.dep)}</td></tr>`).join("");
    $("series-table").innerHTML = `<thead><tr><th>Date</th><th class="n">Worth</th><th class="n">Paid in</th></tr></thead><tbody>${rows}</tbody>`;
  }

  /* ---------------- holdings ---------------- */
  function renderHoldings(D) {
    const P = [...D.positions].sort((a, b) => b.value_dkk - a.value_dkk);
    const items = P.map((p, idx) => {
      const plPct = p.cost_dkk ? p.pl_dkk / p.cost_dkk : 0;
      return `<li class="holding">
        <button aria-expanded="false" aria-controls="hd-${idx}">
          <span class="h-name">${esc(p.name)}</span><span class="h-val">${kr(p.value_dkk)}</span>
          <span class="h-meta">${nf01.format(p.shares)} shares</span>
          <span class="h-pl ${cls(p.pl_dkk)}">${sKr(p.pl_dkk)} (${pct(plPct)})</span>
        </button>
        <dl class="h-detail" id="hd-${idx}" hidden>
          <div><dt>You paid, incl. fees</dt><dd>${kr(p.cost_dkk)}</dd></div>
          <div><dt>Price per share now</dt><dd>${nf2.format(p.price_local)} ${p.currency}</dd></div>
          <div><dt>First bought</dt><dd>${dmy(p.opened)}</dd></div>
        </dl></li>`;
    });
    if (D.summary.cash >= 1) items.push(`<li class="holding"><button tabindex="-1" aria-expanded="false">
        <span class="h-name">Cash</span><span class="h-val">${kr(D.summary.cash)}</span>
        <span class="h-meta">Not enough for one more share yet - used next month</span><span></span></button></li>`);
    $("holdings").innerHTML = items.length ? items.join("") : `<li class="empty">Nothing yet.</li>`;
  }
  $("holdings").addEventListener("click", (e) => {
    const b = e.target.closest(".holding > button"); if (!b || !b.getAttribute("aria-controls")) return;
    const open = b.getAttribute("aria-expanded") === "true";
    b.setAttribute("aria-expanded", String(!open));
    $(b.getAttribute("aria-controls")).hidden = open;
  });

  /* ---------------- activity ---------------- */
  function feedItems(D) {
    const items = [];
    for (const t of D.trades) {
      items.push({ type: "trade", date: t.date, ico: t.side === "BUY" ? "BUY" : "SELL", icoCls: t.side === "BUY" ? "f-buy" : "f-sell",
        title: `${t.side === "BUY" ? "Bought" : "Sold"} ${esc(t.name)}`,
        amt: `${t.side === "BUY" ? MINUS : "+"}${kr(t.value_dkk)}`,
        sub: `${dmy(t.date)} · ${nf01.format(t.shares)} shares · fee ${kr(t.fees_dkk)}` });
    }
    for (const f of D.cashflows) {
      if (f.kind === "tax") {
        items.push({ type: "tax", date: `${f.date} 00:00:00`, ico: "TAX", icoCls: "f-sell",
          title: "Tax paid", amt: `${MINUS}${kr(Math.abs(f.amount_dkk))}`, sub: `${dmy(f.date)} · ${esc(f.note)}` });
        continue;
      }
      const dep = f.kind === "deposit";
      items.push({ type: f.kind, date: `${f.date} 00:00:00`, ico: dep ? "+" : "DIV", icoCls: dep ? "f-dep" : "f-div",
        title: dep ? (f.note === "initial deposit" ? "You paid in (start)" : "You paid in (monthly)") : `Dividend · ${esc((f.note || "").split(":")[0])}`,
        amt: `+${kr(f.amount_dkk)}`, sub: `${dmy(f.date)}${dep ? "" : ` · ${esc(f.note)}`}` });
    }
    return items.sort((a, b) => (a.date < b.date ? 1 : -1));
  }
  function renderFeed(D) {
    const all = feedItems(D);
    const shown = all.slice(0, state.feedLimit);
    $("feed").innerHTML = shown.length ? shown.map((x) => `<li><span class="f-ico ${x.icoCls}">${x.ico}</span><span class="f-title">${x.title}</span><span class="f-amt">${x.amt}</span><span class="f-sub">${x.sub}</span></li>`).join("")
      : `<li class="empty" style="display:block">Nothing here yet.</li>`;
    $("feed-more").hidden = all.length <= state.feedLimit;
  }
  $("feed-more").addEventListener("click", () => { state.feedLimit += 25; renderFeed(state.data); });

  function renderHow(D) {
    const S = D.schedule;
    $("how").innerHTML = `
      <p style="margin:0">This is what would have happened if you had opened an aktiesparekonto at Nordnet on ${dmy(D.start_date)}, paid in ${kr(S.initial_deposit)}, and then ${kr(S.monthly_deposit)} on the 1st of every month.</p>
      <p style="margin:0">All the money buys one fund: <b>${esc((D.positions[0] || {}).name || "a world index fund")}</b>. It owns small pieces of about 1.500 large companies in 23 countries, so no single company can sink it.</p>
      <p style="margin:0">It is never sold. The value will go up and down, sometimes by a lot, for years at a time. That is normal; the plan is to keep buying anyway.</p>
      <p style="margin:0">Real prices, Nordnet's real fees and the 17 % yearly tax on gains are all included. Only the money is pretend.</p>`;
  }
  function renderFooter(D) {
    $("foot").innerHTML = `Simulated money - not investment advice. Updated ${dmy(D.generated_at)} ${D.generated_at.slice(11, 16)}.`;
  }

  boot();
})();
