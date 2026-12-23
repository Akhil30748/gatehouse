// The explainer page. Everything here is presentation; the real work is on the lab page.
(() => {
  "use strict";
  const $ = (selector, root = document) => root.querySelector(selector);
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function h(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs)) {
      if (name === "class") node.className = value;
      else if (name === "text") node.textContent = value;
      else node.setAttribute(name, value);
    }
    for (const child of children) node.append(child);
    return node;
  }

  // ---- the opening. The visitor is treated the way the system treats every request: a pass is
  // written for them, really signed with a key made in their own browser, really verified, and
  // only then does the gate lift. Nothing here is decoration; the signature on screen is genuine.
  async function opening() {
    const forced = new URLSearchParams(location.search).has("opening");
    if (calm || (!forced && sessionStorage.getItem("gh-opened"))) return;
    sessionStorage.setItem("gh-opened", "1");

    const grille = h("div", { class: "grille" });
    for (let i = 0; i < 15; i++) grille.append(h("i"));
    [...grille.children].forEach((bar, i) => bar.style.setProperty("--i", i));
    grille.append(h("b"), h("b"), h("b"));

    const now = new Date();
    const number = [...crypto.getRandomValues(new Uint8Array(4))].map((n) => n.toString(16).padStart(2, "0")).join("").toUpperCase();
    const fields = [
      ["holder", "visitor"],
      ["request", "GET " + location.pathname],
      ["scope", "site:read"],
      ["issued", now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) + " · valid for this visit"],
      ["signed by", "a key made in your browser · ES256"],
    ];
    const list = h("dl");
    const cells = [];
    for (const [term, value] of fields) {
      const dt = h("dt", { text: term });
      const dd = h("dd", { text: value });
      list.append(dt, dd);
      cells.push([dt, dd]);
    }
    const sigTerm = h("dt", { text: "signature" });
    const sigValue = h("dd", { class: "sig" });
    list.append(sigTerm, sigValue);
    const stamp = h("span", { class: "stamp", text: "Allowed" });
    const pass = h("div", { class: "entry-pass" },
      h("header", {}, h("span", { text: "Gatehouse · visitor pass" }), h("span", { text: "No. " + number })), list, h("i", { class: "entry-scan" }), stamp);
    const status = h("p", { class: "entry-status" });
    const overlay = h("div", { class: "entry", "aria-hidden": "true" }, h("div", { class: "entry-back" }), h("div", { class: "entry-lift" }, grille, pass, status));
    const skip = h("button", { class: "opening-skip", type: "button", text: "Skip" });
    document.body.append(overlay, skip);
    document.documentElement.classList.add("is-opening");

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      overlay.classList.add("lift");
      skip.remove();
      document.documentElement.classList.remove("is-opening");
      removeEventListener("keydown", finish);
      setTimeout(() => overlay.remove(), 1200);
    };
    skip.addEventListener("click", finish);
    addEventListener("keydown", finish);
    const say = (text, strong) => status.replaceChildren(text, strong ? h("b", { text: strong }) : "");
    const pause = async (ms) => { if (!done) await wait(ms); };

    // The real work: make a key, sign the pass, then check the signature the way the gateway would.
    let signature = number + number + number;
    let valid = true;
    try {
      const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      const body = new TextEncoder().encode(JSON.stringify({ no: number, fields }));
      const raw = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, body);
      valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, keys.publicKey, raw, body);
      signature = btoa(String.fromCharCode(...new Uint8Array(raw))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    } catch { /* an old browser still gets the sequence, with a placeholder signature */ }

    await pause(520);
    pass.classList.add("in");
    say("A request has arrived. ", "Writing a pass");
    await pause(380);
    for (const [dt, dd] of cells) {
      dt.classList.add("on");
      dd.classList.add("on");
      await pause(170);
    }
    say("Signing it with ", "a key made in your browser");
    sigTerm.classList.add("on");
    sigValue.classList.add("on");
    for (let i = 0; i <= signature.length && !done; i += 4) {
      sigValue.textContent = signature.slice(0, i);
      await wait(22);
    }
    sigValue.textContent = signature;
    say("At the gate. ", "Checking the signature");
    pass.classList.add("scan");
    await pause(820);
    stamp.classList.add("thump");
    if (!valid) { stamp.classList.add("stop"); stamp.textContent = "Denied"; }
    pass.classList.add("hit");
    say("Signature valid. ", "The gate is lifting");
    await pause(900);
    finish();
  }

  // ---- reveal on scroll
  function reveal() {
    const items = document.querySelectorAll(".rise");
    if (calm || !("IntersectionObserver" in window)) {
      items.forEach((item) => item.classList.add("seen"));
      return;
    }
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("seen");
          observer.unobserve(entry.target);
        }
      }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    items.forEach((item) => observer.observe(item));
  }

  // ---- the checkpoint in the hero. Each case is one the gateway really answers this way.
  const CASES = [
    { line: "GET /api/notes", a: "token + key proof", b: "scope: notes:read", ok: true, stamp: "200 allowed", why: "Signature, expiry, scope and proof all check out. Passed to the service." },
    { line: "GET /api/notes", a: "no token", b: "", ok: false, stamp: "401 no token", why: "Nobody gets past the gate without a pass." },
    { line: "POST /api/notes", a: "token + key proof", b: "scope: notes:read", ok: false, stamp: "403 scope", why: "A real token, but it was never granted notes:write." },
    { line: "GET /api/notes", a: "stolen token", b: "the thief has no key", ok: false, stamp: "401 no proof", why: "The token is tied to a key that never left the real app." },
    { line: "GET /api/admin/stats", a: "token edited: +admin", b: "signature unchanged", ok: false, stamp: "401 signature", why: "Change one character and the signature stops matching." },
    { line: "DELETE /api/notes/7", a: "token + key proof", b: "scope: notes:write", ok: true, stamp: "204 allowed", why: "The right scope for this route. Passed to the service." },
    { line: "GET /api/notes", a: "captured request", b: "sent a second time", ok: false, stamp: "401 replay", why: "Each proof works once. A recording of a request is worthless." },
    { line: "GET /api/notes", a: "request 41 this second", b: "same caller", ok: false, stamp: "429 slow down", why: "One caller cannot crowd out everyone else." },
  ];

  async function checkpoint() {
    const card = $("#req");
    const verdict = $("#verdict");
    const reason = $("#reason");
    if (!card) return;
    const [line, a, b] = [card.children[0], card.children[1], card.children[2]];
    const tally = { all: 0, go: 0, stop: 0 };
    let visible = true;
    new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; }).observe(card.parentElement);

    for (let i = 0; ; i = (i + 1) % CASES.length) {
      while (!visible || document.hidden) await wait(400);
      const item = CASES[i];
      line.textContent = item.line;
      a.textContent = item.a;
      b.textContent = item.b;
      verdict.hidden = true;
      reason.textContent = "";
      card.className = "req";
      await wait(60);
      card.classList.add("arrive");
      await wait(calm ? 200 : 800);
      card.classList.add("inspect");
      await wait(calm ? 200 : 1100);
      verdict.textContent = item.stamp;
      verdict.className = "stamp thump" + (item.ok ? "" : " stop");
      verdict.hidden = false;
      reason.textContent = item.why;
      tally.all++;
      tally[item.ok ? "go" : "stop"]++;
      $("#t-all").textContent = tally.all;
      $("#t-go").textContent = tally.go;
      $("#t-stop").textContent = tally.stop;
      await wait(500);
      card.classList.remove("inspect");
      card.classList.add(item.ok ? "pass" : "bounce");
      await wait(calm ? 1500 : 2400);
    }
  }

  // ---- the journey: one sign-in, step by step
  const STEPS = [
    { title: "The app sends you away to sign in", from: "app", to: "auth", chip: "challenge", secret: false, on: ["you", "app", "auth"],
      text: "The app does not ask for your password. It sends your browser to the authorization server, along with the hash of a secret it just made up.",
      tech: "GET /oauth2/authorize + code_challenge (PKCE)",
      note: ["The app keeps the secret itself.", " Only its hash travels, so reading this request tells an attacker nothing useful."] },
    { title: "You sign in, at one place only", from: "you", to: "auth", chip: "password", secret: true, on: ["you", "auth"],
      text: "You type your password into the authorization server's own page. That page runs no scripts, and the app is not part of this step at all.",
      tech: "POST /oauth2/login",
      note: ["The app never sees this.", " It is the main reason the two jobs are separated."] },
    { title: "You are asked what the app may do", from: "auth", to: "you", chip: "allow?", secret: false, on: ["you", "auth"],
      text: "The server lists exactly what the app asked for. You allow it or you deny it. Anything not on the list is not granted.",
      tech: "consent for the requested scopes",
      note: ["A scope is a named permission.", " The token will carry the approved list and nothing more."] },
    { title: "A one-time code goes back to the app", from: "auth", to: "app", chip: "code", secret: false, on: ["app", "auth"],
      text: "Your browser is sent back to the app with a short code in the address. The code lasts sixty seconds and works once.",
      tech: "302 to redirect_uri?code=…&state=…",
      note: ["The code alone is not enough.", " It travels through the browser, where it could be seen, so it is useless without the next step."] },
    { title: "The app proves it started this sign-in", from: "app", to: "auth", chip: "code + secret + key proof", secret: true, on: ["app", "auth"],
      text: "The app sends the code, the secret whose hash it sent in step one, and a proof signed with its private key. All three must match.",
      tech: "POST /oauth2/token + code_verifier + DPoP",
      note: ["This is PKCE and DPoP working together.", " Someone who stole the code has neither the secret nor the key."] },
    { title: "Tokens come back, tied to the app's key", from: "auth", to: "app", chip: "tokens", secret: true, on: ["app", "auth"],
      text: "The server answers with an access token good for five minutes and a refresh token to get the next one. Both are bound to the app's key.",
      tech: "access_token, refresh_token, token_type: DPoP",
      note: ["The access token is signed.", " Anyone can read it; nobody can change it."] },
    { title: "The app calls the API, through the gateway", from: "app", to: "gate", chip: "token + proof", secret: false, on: ["app", "gate"],
      text: "Every request carries the token and a fresh proof for that exact method and address. The gateway is the only door there is.",
      tech: "Authorization: DPoP <token> + DPoP: <proof>",
      note: ["Signature, issuer, audience, expiry, proof, scope, role, rate.", " Eight checks, and a failure at any one stops the request."] },
    { title: "Only then does the service see it", from: "gate", to: "api", chip: "verified request", secret: false, on: ["gate", "api"],
      text: "A request that passes is forwarded. The service still checks the token itself, and decides whose data to return from the token, not from anything the caller typed.",
      tech: "proxied with X-Request-Id",
      note: ["Refused requests never reach the service.", " The gateway answers them itself and says why."] },
    { title: "Five minutes later, a quiet renewal", from: "app", to: "auth", chip: "refresh token", secret: true, on: ["app", "auth"],
      text: "The access token expires. The app swaps its refresh token for a new pair, and the old refresh token stops working for good.",
      tech: "grant_type=refresh_token, rotated",
      note: ["If an old refresh token ever comes back, someone has a copy.", " The server ends the whole sign-in at once."] },
  ];

  function journey() {
    const list = $("#steps");
    const nodes = $("#nodes");
    const chip = $("#chip");
    const note = $("#note");
    if (!list) return;
    let current = -1;
    let auto = !calm;
    let timer = null;
    let inView = false;

    const buttons = STEPS.map((step, index) => {
      const button = h("button", { type: "button", role: "tab", "aria-selected": "false" },
        h("div", {}, h("b", { text: step.title }), h("span", {}, step.text + " ", h("i", { text: step.tech }))));
      button.addEventListener("click", () => { stopAuto(); show(index); });
      list.append(button);
      return button;
    });

    function centre(name) {
      const icon = nodes.querySelector(`[data-node="${name}"] i`).getBoundingClientRect();
      const box = nodes.getBoundingClientRect();
      return { x: icon.left - box.left + icon.width / 2, y: icon.top - box.top + icon.height / 2 };
    }

    function show(index) {
      current = (index + STEPS.length) % STEPS.length;
      const step = STEPS[current];
      buttons.forEach((button, i) => {
        button.classList.toggle("on", i === current);
        button.setAttribute("aria-selected", String(i === current));
      });
      nodes.querySelectorAll(".node").forEach((node) => node.classList.toggle("on", step.on.includes(node.dataset.node)));
      note.replaceChildren(h("b", { text: step.note[0] }), document.createTextNode(step.note[1]));
      const from = centre(step.from);
      const to = centre(step.to);
      chip.style.transition = "none";
      chip.style.left = from.x + "px";
      chip.style.top = from.y - 44 + "px";
      chip.textContent = step.chip;
      chip.classList.toggle("secret", step.secret);
      void chip.offsetWidth;
      chip.style.transition = "";
      chip.style.left = to.x + "px";
      chip.style.top = to.y - 44 + "px";
    }

    function schedule() {
      clearInterval(timer);
      if (auto && inView) timer = setInterval(() => { if (!document.hidden) show(current + 1); }, 4200);
    }
    function stopAuto() {
      auto = false;
      $("#auto").textContent = "Play";
      $("#auto").setAttribute("aria-pressed", "false");
      schedule();
    }
    $("#prev").addEventListener("click", () => { stopAuto(); show(current - 1); });
    $("#next").addEventListener("click", () => { stopAuto(); show(current + 1); });
    $("#auto").addEventListener("click", () => {
      if (auto) { stopAuto(); return; }
      auto = true;
      $("#auto").textContent = "Pause";
      $("#auto").setAttribute("aria-pressed", "true");
      show(current + 1);
      schedule();
    });
    if (calm) { $("#auto").textContent = "Play"; $("#auto").setAttribute("aria-pressed", "false"); }
    new IntersectionObserver(([entry]) => { inView = entry.isIntersecting; schedule(); }, { threshold: 0.25 }).observe($("#map"));
    addEventListener("resize", () => show(current));
    document.fonts.ready.then(() => show(0));
    show(0);
  }

  // ---- what it stops
  const STOPS = [
    ["No token at all", "A request arrives with nothing to show.", "401 no token", "stop"],
    ["An edited token", "The attacker opens a real token and adds the admin scope.", "401 signature", "stop"],
    ["An unsigned token", "A forged token that claims it needs no signature (\"alg: none\").", "401 algorithm", "stop"],
    ["A stolen token", "A real token copied from a log, sent by someone without the app's key.", "401 no proof", "stop"],
    ["A stolen token and a forged proof", "The thief signs a proof with their own key instead.", "401 wrong key", "stop"],
    ["A replayed request", "A valid request is recorded on the network and sent again.", "401 replay", "stop"],
    ["A scope that was never granted", "A real token for reading is used to write.", "403 scope", "stop"],
    ["A reused refresh token", "A copy of an already-used refresh token is presented.", "sign-in ended", "stop"],
    ["A flood of requests", "One caller sends far more than its share.", "429 slow down", "wait"],
    ["A service that keeps failing", "The notes service starts returning errors on every call.", "503 fast, then retry", "wait"],
  ];

  function stops() {
    const box = $("#cases");
    if (!box) return;
    STOPS.forEach(([title, what, stamp, kind], index) => {
      box.append(h("article", { class: "case rise" },
        h("span", { class: "n", text: String(index + 1).padStart(2, "0") }),
        h("h3", { text: title }),
        h("p", { text: what }),
        h("span", { class: "stamp " + kind, text: stamp })));
    });
  }

  // ---- numbers that count up when they come into view
  function counters() {
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        observer.unobserve(entry.target);
        const target = Number(entry.target.dataset.count);
        if (calm || target === 0) { entry.target.textContent = target; continue; }
        const started = performance.now();
        const tick = (now) => {
          const t = Math.min(1, (now - started) / 1100);
          entry.target.textContent = Math.round(target * (1 - Math.pow(1 - t, 3)));
          if (t < 1) requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      }
    }, { threshold: 0.5 });
    document.querySelectorAll("[data-count]").forEach((node) => observer.observe(node));
  }

  // ---- navigation
  function navigation() {
    const menu = $(".menu");
    const nav = $("#nav");
    menu.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      menu.setAttribute("aria-expanded", String(open));
    });
    nav.addEventListener("click", () => { nav.classList.remove("open"); menu.setAttribute("aria-expanded", "false"); });
    const links = [...nav.querySelectorAll("a")];
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) links.forEach((link) => link.classList.toggle("here", link.hash === "#" + entry.target.id));
      }
    }, { rootMargin: "-45% 0px -50% 0px" });
    links.forEach((link) => { const section = $(link.hash); if (section) observer.observe(section); });
  }

  opening().catch(() => { document.querySelector(".entry")?.remove(); document.querySelector(".opening-skip")?.remove(); document.documentElement.classList.remove("is-opening"); });
  stops();
  reveal();
  navigation();
  journey();
  counters();
  checkpoint();
})();
