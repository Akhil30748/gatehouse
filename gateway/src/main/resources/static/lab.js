// The lab is a real OAuth client that runs in this page. It holds a private key the page itself
// cannot read out, signs a proof for every request, and shows each request and answer as sent.
(() => {
  "use strict";
  const ORIGIN = location.origin;
  const CLIENT = "lab-spa";
  const REDIRECT = ORIGIN + "/lab.html";
  const encoder = new TextEncoder();
  const $ = (selector, root = document) => root.querySelector(selector);
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  /** Everything the app knows. Tokens live here, in memory, and nowhere else. */
  const S = { me: null, access: null, refresh: null, id: null, code: null, verifier: null, breakerSeconds: 8 };

  function h(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs)) {
      if (value === false || value == null) continue;
      if (name === "class") node.className = value;
      else if (name === "text") node.textContent = value;
      else node.setAttribute(name, value === true ? "" : value);
    }
    for (const child of children) if (child != null) node.append(child);
    return node;
  }

  // ---- encoding and cryptography, using the browser's own WebCrypto
  const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const b64uJson = (value) => b64u(encoder.encode(JSON.stringify(value)));
  const random = (bytes) => b64u(crypto.getRandomValues(new Uint8Array(bytes)));
  const sha256 = async (text) => b64u(await crypto.subtle.digest("SHA-256", encoder.encode(text)));
  function readPart(part) {
    const padded = part.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (part.length % 4)) % 4);
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(padded), (c) => c.charCodeAt(0))));
  }

  /** A key pair whose private half is not extractable: scripts can ask it to sign, but cannot copy it. */
  const newKeys = () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);

  async function identityOf(keys) {
    const jwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
    const pub = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
    const thumbprint = await sha256(`{"crv":"P-256","kty":"EC","x":"${pub.x}","y":"${pub.y}"}`);
    return { keys, pub, thumbprint };
  }

  function keyStore(mode, action) {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open("gatehouse-lab", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("keys");
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction("keys", mode);
        const request = action(tx.objectStore("keys"));
        tx.oncomplete = () => { open.result.close(); resolve(request.result); };
        tx.onerror = () => reject(tx.error);
      };
    });
  }

  /** The key survives the trip to the sign-in page and back because IndexedDB can hold key objects. */
  async function ensureIdentity() {
    if (S.me) return S.me;
    let keys = await keyStore("readonly", (store) => store.get("dpop")).catch(() => null);
    if (!keys) {
      keys = await newKeys();
      await keyStore("readwrite", (store) => store.put(keys, "dpop")).catch(() => null);
    }
    S.me = await identityOf(keys);
    return S.me;
  }

  /** A DPoP proof: a tiny signed statement that says "I hold the key, and I am making this request now". */
  async function proof(identity, method, url, token) {
    const header = { typ: "dpop+jwt", alg: "ES256", jwk: identity.pub };
    const claims = { jti: random(16), htm: method, htu: url, iat: Math.floor(Date.now() / 1000) };
    if (token) claims.ath = await sha256(token);
    const input = b64uJson(header) + "." + b64uJson(claims);
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, identity.keys.privateKey, encoder.encode(input));
    return input + "." + b64u(signature);
  }

  // ---- sending requests and showing them
  // Long unbroken strings are tokens, keys and proofs. Sentences are left alone.
  const shorten = (text) => (typeof text === "string" && text.length > 64 && !/\s/.test(text) ? text.slice(0, 26) + "…" + text.slice(-8) : text);
  function tidy(value) {
    if (Array.isArray(value)) return value.map(tidy);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, tidy(v)]));
    return shorten(value);
  }

  async function send({ method = "GET", path, headers = {}, form, json, label = "" }) {
    const init = { method, headers: { ...headers }, redirect: "manual", cache: "no-store" };
    let body = "";
    if (form) {
      init.headers["Content-Type"] = "application/x-www-form-urlencoded";
      init.body = new URLSearchParams(form).toString();
      body = Object.entries(form).map(([name, value]) => `${name}=${shorten(value)}`).join("\n");
    } else if (json) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(json);
      body = JSON.stringify(json, null, 2);
    }
    const started = performance.now();
    const response = await fetch(path, init);
    const text = await response.text();
    let data = null;
    try { data = JSON.parse(text); } catch { /* not JSON */ }
    const shown = {};
    for (const name of ["www-authenticate", "retry-after", "x-request-id"]) {
      if (response.headers.has(name)) shown[name] = response.headers.get(name);
    }
    return { method, path, label, sent: init.headers, body, status: response.status, headers: shown, data, text, ms: Math.round(performance.now() - started) };
  }

  function codeClass(status) {
    return status < 400 ? "" : status === 429 || status === 503 ? "slow" : "bad";
  }

  function card(record, open = true) {
    const sent = h("pre");
    for (const [name, value] of Object.entries(record.sent)) sent.append(h("i", { text: name + ": " }), shorten(value) + "\n");
    if (!Object.keys(record.sent).length) sent.append(h("em", { text: "(no headers)\n" }));
    if (record.body) sent.append("\n" + record.body);
    const back = h("pre");
    for (const [name, value] of Object.entries(record.headers)) back.append(h("i", { text: name + ": " }), value + "\n");
    back.append((Object.keys(record.headers).length ? "\n" : "") + (record.data ? JSON.stringify(tidy(record.data), null, 2) : record.text.slice(0, 400) || "(empty body)"));
    return h("details", { class: "x", open },
      h("summary", {},
        h("span", { class: "verb", text: record.method }),
        h("span", { class: "path", text: record.path }),
        h("span", { class: "label", text: record.label }),
        h("span", { class: "code " + codeClass(record.status), text: `${record.status} · ${record.ms} ms` })),
      h("div", { class: "body" },
        h("div", {}, h("h4", { text: "Sent" }), sent),
        h("div", {}, h("h4", { text: "Came back" }), back)));
  }

  function verdict(out, kind, stamp, title, text) {
    out.append(h("div", { class: "verdict-line" },
      h("span", { class: `stamp thump ${kind === "go" ? "" : kind}`, text: stamp }),
      h("p", {}, h("b", { text: title }), text)));
  }

  /** Shows the answer next to what the lab expected, in plain words. */
  function judge(out, record, expected, title, text) {
    out.append(card(record));
    if (record.status === expected) {
      const reason = record.data && (record.data.reason || record.data.error);
      verdict(out, expected < 400 ? "go" : expected === 429 || expected === 503 ? "wait" : "stop",
        `${record.status} ${expected < 400 ? "allowed" : "denied"}`, title, text + (reason && expected >= 400 ? ` (reason: ${reason})` : ""));
    } else {
      verdict(out, "wait", String(record.status), "Not the answer this lab expected",
        "The server answered " + record.status + ". Read the response above; it says why.");
    }
    return record.status === expected;
  }

  async function api(method, path, { json, label, token = S.access, identity = S.me, scheme = "DPoP", withProof = true, fixedProof } = {}) {
    const headers = {};
    if (token) headers.Authorization = scheme + " " + token;
    if (token && withProof) headers.DPoP = fixedProof || await proof(identity, method, ORIGIN + path.split("?")[0], token);
    return send({ method, path, headers, json, label });
  }

  async function tokenRequest(form, label, identity = S.me) {
    return send({ method: "POST", path: "/oauth2/token", headers: { DPoP: await proof(identity, "POST", ORIGIN + "/oauth2/token") },
      form: { client_id: CLIENT, ...form }, label });
  }

  function accept(record) {
    if (record.status !== 200) return false;
    S.access = record.data.access_token;
    if (record.data.refresh_token) S.refresh = record.data.refresh_token;
    if (record.data.id_token) S.id = record.data.id_token;
    paint();
    return true;
  }

  function forget() {
    S.access = S.refresh = S.id = S.code = S.verifier = null;
    $("#notes").replaceChildren();
    paint();
  }

  function signedOut(out) {
    if (S.access) return false;
    verdict(out, "wait", "sign in first", "There is no token yet", "Use step 1 to sign in, then come back to this button.");
    return true;
  }

  // ---- step 1: sign in
  async function startSignIn(scopes, askAgain) {
    await ensureIdentity();
    const verifier = random(48);
    const state = random(16);
    const nonce = random(16);
    // Kept only for the round trip. The verifier never leaves this browser until the code is swapped.
    sessionStorage.setItem("gh-lab", JSON.stringify({ verifier, state, nonce }));
    const query = new URLSearchParams({ response_type: "code", client_id: CLIENT, redirect_uri: REDIRECT, scope: scopes.join(" "),
      state, nonce, code_challenge: await sha256(verifier), code_challenge_method: "S256" });
    if (askAgain) query.set("prompt", "consent");
    location.assign("/oauth2/authorize?" + query);
  }

  async function finishSignIn() {
    const query = new URLSearchParams(location.search);
    if (!query.has("code") && !query.has("error")) return;
    // Take the code out of the address bar at once, so it is not left in history or copied by accident.
    history.replaceState(null, "", "lab.html#signin");
    const saved = JSON.parse(sessionStorage.getItem("gh-lab") || "null");
    sessionStorage.removeItem("gh-lab");
    const out = $("#out-signin");
    if (query.has("error")) {
      verdict(out, "stop", query.get("error"), "The sign-in did not finish", query.get("error_description") || "The authorization server sent back an error.");
      return;
    }
    if (!saved || saved.state !== query.get("state")) {
      verdict(out, "stop", "state mismatch", "This answer does not belong to a sign-in this page started",
        "The state value protects against a forged return link, so the code was thrown away.");
      return;
    }
    if (query.get("iss") !== ORIGIN) {
      verdict(out, "stop", "wrong issuer", "The answer came from a different server than the one asked", "The code was thrown away.");
      return;
    }
    await ensureIdentity();
    const record = await tokenRequest({ grant_type: "authorization_code", code: query.get("code"), redirect_uri: REDIRECT, code_verifier: saved.verifier },
      "swap the one-time code for tokens");
    out.append(card(record));
    if (!accept(record)) {
      verdict(out, "stop", String(record.status), "The code could not be swapped", (record.data && record.data.error_description) || "");
      return;
    }
    S.code = query.get("code");
    S.verifier = saved.verifier;
    if (S.id && readPart(S.id.split(".")[1]).nonce !== saved.nonce) {
      forget();
      verdict(out, "stop", "nonce mismatch", "The ID token does not belong to this sign-in", "The tokens were thrown away.");
      return;
    }
    verdict(out, "go", "signed in", "You came back with a one-time code, and the lab swapped it for tokens",
      "The request above carried the code, the PKCE secret whose hash was sent when you left, and a proof signed by this browser's key. "
      + "The access token is now bound to that key.");
    $("#signin").scrollIntoView({ block: "start" });
    readNotes(null);
  }

  async function signOut() {
    const out = $("#out-signin");
    out.replaceChildren();
    if (S.refresh) out.append(card(await send({ method: "POST", path: "/oauth2/revoke", form: { client_id: CLIENT, token: S.refresh }, label: "revoke this sign-in" }), false));
    out.append(card(await send({ method: "POST", path: "/oauth2/logout", label: "end the browser session" }), false));
    forget();
    verdict(out, "go", "signed out", "The browser session ended, and any sign-in this page held was revoked",
      "A revoked refresh token no longer works. An access token already issued stays valid on ordinary routes until it expires, at most five minutes; sensitive routes refuse it at once. The next sign-in will ask who you are again.");
  }

  // ---- step 2: the pass
  let ticking = null;
  function paint() {
    const who = $("#who");
    const signedIn = Boolean(S.access);
    who.classList.toggle("in", signedIn);
    $("#pass-empty").hidden = signedIn;
    $("#pass-view").hidden = !signedIn;
    clearInterval(ticking);
    if (!signedIn) {
      who.lastElementChild.textContent = "Not signed in";
      return;
    }
    const [headerPart, claimsPart, signaturePart] = S.access.split(".");
    const header = readPart(headerPart);
    const claims = readPart(claimsPart);
    const name = S.id ? readPart(S.id.split(".")[1]).name : null;
    who.lastElementChild.textContent = name || "Signed in";

    const left = h("b", { class: "left" });
    const bound = claims.cnf && S.me && claims.cnf.jkt === S.me.thumbprint;
    const rows = [
      ["sub", claims.sub, "Who this token is about. The notes service uses this, and only this, to decide whose notes to return."],
      ["scope", claims.scope || "(none)", "What you allowed the app to do. A route that needs something else answers 403."],
      ["roles", (claims.roles || []).join(", "), "What the account is. The admin route needs the admin role as well as the admin scope."],
      ["aud", claims.aud, "The API this token is for. Any other API refuses it."],
      ["iss", claims.iss, "Who issued it. The gateway accepts tokens from this issuer only."],
      ["exp", left, "After this the token is refused. Use \"Get a fresh token\" in step 3 to swap the refresh token for a new one."],
      ["cnf.jkt", claims.cnf ? claims.cnf.jkt : "(none)", bound
        ? "The fingerprint of the key held by this browser. It matches, so this browser can use the token. A copy of the token elsewhere cannot."
        : "The fingerprint of the key the token is bound to."],
      ["kid", header.kid, "Which of the server's published keys signed this token."],
      ["sid", claims.sid || "(none)", "The sign-in this token descends from. Revoking the sign-in ends every token that carries this id."],
    ];
    const list = $("#pass-fields");
    list.replaceChildren();
    for (const [term, value, meaning] of rows) {
      list.append(h("dt", { text: term }), h("dd", {}, typeof value === "string" ? value : value, h("small", { text: meaning })));
    }
    $("#raw-token").replaceChildren(h("span", { class: "p1", text: headerPart }), ".", h("span", { class: "p2", text: claimsPart }), ".",
      h("span", { class: "p3", text: signaturePart }));
    const tick = () => {
      const seconds = claims.exp - Math.floor(Date.now() / 1000);
      left.className = seconds > 0 ? "left" : "gone";
      left.textContent = seconds > 0 ? `valid for ${Math.floor(seconds / 60)} min ${String(seconds % 60).padStart(2, "0")} s more` : "expired";
    };
    tick();
    ticking = setInterval(tick, 1000);
  }

  // ---- step 3: use it
  function showNotes(notes) {
    const list = $("#notes");
    list.replaceChildren();
    for (const note of notes) {
      const remove = h("button", { type: "button", text: "Delete" });
      remove.addEventListener("click", () => run("#out-use", async (out) => {
        const record = await api("DELETE", "/api/notes/" + note.id, { label: "delete one of my notes" });
        judge(out, record, 204, "Deleted", "The token carries notes:write, so the gateway forwarded the request.");
        await readNotes(null);
      }));
      list.append(h("li", {}, h("span", { text: note.text }), remove));
    }
  }

  async function readNotes(out) {
    if (!S.access) return;
    const record = await api("GET", "/api/notes", { label: "read my notes" });
    if (record.status === 200) showNotes(record.data.notes);
    if (out) judge(out, record, 200, "The gateway let this through", "Signature, expiry, proof and the notes:read scope all checked out, so the notes service was called.");
  }

  const USES = [
    ["Read my notes", (out) => readNotes(out)],
    ["Who am I?", async (out) => {
      const record = await api("GET", "/oauth2/userinfo", { label: "ask the authorization server who signed in" });
      judge(out, record, 200, "The authorization server answered", "This endpoint is protected by the same token and proof. It returns your name only because the profile scope was granted.");
    }],
    ["Get a fresh token", async (out) => {
      const record = await tokenRequest({ grant_type: "refresh_token", refresh_token: S.refresh }, "swap the refresh token for a new pair");
      out.append(card(record));
      if (accept(record)) {
        verdict(out, "go", "rotated", "A new access token and a new refresh token",
          "The refresh token you just used is now dead. Each one works exactly once, which is what lets the server notice a stolen copy.");
      } else {
        verdict(out, "stop", String(record.status), "The refresh was refused", (record.data && record.data.error_description) || "");
      }
    }],
    ["Admin: usage numbers", async (out) => {
      const record = await api("GET", "/api/admin/stats", { label: "a route that needs the admin scope and role" });
      if (record.status === 200) {
        judge(out, record, 200, "Allowed, after one extra check", "This route is marked sensitive, so the gateway also asked the authorization server whether the token had been revoked.");
      } else {
        judge(out, record, 403, "A real token, and still no", "The token is valid, but it was not granted what this route needs. Sign in as Site Admin with the admin box ticked to see it pass.");
      }
    }],
    ["Admin: rotate the signing key", async (out) => {
      const record = await api("POST", "/oauth2/admin/keys/rotate", { label: "retire the signing key and promote the standby" });
      if (record.status !== 200) {
        judge(out, record, 403, "Only an administrator can do this", "Sign in as Site Admin with the admin box ticked.");
        return;
      }
      out.append(card(record));
      const still = await api("GET", "/api/notes", { label: "the token signed by the retired key" });
      out.append(card(still, false));
      verdict(out, still.status === 200 ? "go" : "stop", "key rotated", "A new key now signs tokens, and your old token still works",
        "The retired public key stays published until the last token it signed has expired. The new key was already published as a standby, so the gateway knew it in advance.");
    }],
  ];

  // ---- step 4: break it
  const ATTACKS = [
    { title: "Send no token", text: "Ask for the notes with nothing to show.", run: async (out) => {
      judge(out, await send({ path: "/api/notes", label: "no Authorization header" }), 401, "Stopped at the gate",
        "Nothing reaches a protected route without a token. The notes service was never called.");
    } },
    { title: "Edit the token", text: "Open the real token and add the admin scope.", signedIn: true, run: async (out) => {
      const parts = S.access.split(".");
      const claims = readPart(parts[1]);
      claims.scope = (claims.scope + " admin").trim();
      claims.roles = ["admin"];
      const forged = parts[0] + "." + b64uJson(claims) + "." + parts[2];
      judge(out, await api("GET", "/api/admin/stats", { token: forged, label: "claims edited, signature left as it was" }), 401, "The signature no longer matches",
        "A token can be read by anyone but changed by no one. The signature covers every character, and only the authorization server can make a new one.");
    } },
    { title: "Forge an unsigned token", text: "Claim the token needs no signature at all.", signedIn: true, run: async (out) => {
      const forged = b64uJson({ alg: "none", typ: "at+jwt" }) + "." + S.access.split(".")[1] + ".";
      judge(out, await api("GET", "/api/notes", { token: forged, scheme: "Bearer", withProof: false, label: "header says alg: none" }), 401, "Unsigned tokens are refused",
        "This is a classic attack on token libraries. The gateway never lets the token choose how it is checked: ES256 or nothing.");
    } },
    { title: "Steal the token", text: "Use the real token from somewhere that lacks the key.", signedIn: true, run: async (out) => {
      judge(out, await api("GET", "/api/notes", { scheme: "Bearer", withProof: false, label: "the real token, with no proof" }), 401, "A copied token is not enough",
        "This token is bound to a key. Without a proof signed by that key, the gateway refuses it, even though the token itself is completely genuine.");
    } },
    { title: "Steal it and forge a proof", text: "Sign the proof with the thief's own key.", signedIn: true, run: async (out) => {
      const thief = await identityOf(await newKeys());
      judge(out, await api("GET", "/api/notes", { identity: thief, label: "real token, proof signed by a different key" }), 401, "A valid proof from the wrong key",
        "The thief's proof is well-formed and correctly signed. But the token names the fingerprint of the real app's key, and the two do not match.");
    } },
    { title: "Replay a captured request", text: "Record a valid request and send it again.", signedIn: true, run: async (out) => {
      const captured = await proof(S.me, "GET", ORIGIN + "/api/notes", S.access);
      out.append(card(await api("GET", "/api/notes", { fixedProof: captured, label: "the original request" }), false));
      judge(out, await api("GET", "/api/notes", { fixedProof: captured, label: "the same bytes, sent again" }), 401, "Each proof works once",
        "The first request passed. The gateway remembered the proof's id, so an exact copy of the request was refused a moment later.");
    } },
    { title: "Use a scope you were not given", text: "Try a route the token was not granted.", signedIn: true, run: async (out) => {
      const scopes = (readPart(S.access.split(".")[1]).scope || "").split(" ");
      if (!scopes.includes("notes:write")) {
        judge(out, await api("POST", "/api/notes", { json: { text: "this should not be saved" }, label: "writing with a read-only token" }), 403, "Valid token, wrong permission",
          "401 means \"I do not know who you are\". 403 means \"I know exactly who you are, and the answer is no\". The request never reached the service.");
      } else if (!scopes.includes("admin")) {
        judge(out, await api("GET", "/api/admin/stats", { label: "an admin route with an ordinary token" }), 403, "Valid token, wrong permission",
          "401 means \"I do not know who you are\". 403 means \"I know exactly who you are, and the answer is no\". The request never reached the service.");
      } else {
        verdict(out, "wait", "nothing to try", "This token has every scope", "Sign in again with some boxes unticked, then press this button.");
      }
    } },
    { title: "Sneak past with a path trick", text: "Reach the admin route by way of the notes route.", signedIn: true, run: async (out) => {
      judge(out, await api("GET", "/api/notes/..%2fadmin/stats", { label: "an encoded slash and a dot-dot segment" }), 400, "Ambiguous paths are not forwarded",
        "If the gateway chose the rule from one reading of this path and the service acted on another, the rule would be bypassed. So the gateway refuses any path that can be read two ways.");
    } },
    { title: "Flood the gateway", text: "Send forty requests at once.", signedIn: true, run: async (out) => {
      const strip = h("div", { class: "strip" });
      out.append(strip);
      const records = await Promise.all(Array.from({ length: 40 }, async () => {
        const record = await api("GET", "/api/notes");
        strip.append(h("i", { class: record.status === 200 ? "ok" : "slow", text: String(record.status) }));
        return record;
      }));
      const refused = records.filter((record) => record.status === 429);
      if (refused.length) out.append(card({ ...refused[0], label: "one of the refused requests" }, false));
      verdict(out, refused.length ? "wait" : "go", refused.length ? "429 slow down" : "all passed",
        `${records.length - refused.length} let through, ${refused.length} refused`,
        "Each caller has a bucket of 20 requests that refills at 5 a second. A short burst is fine; a flood is refused with a Retry-After header, and other callers are not affected.");
    } },
    { title: "Break the service behind it", text: "Make the notes service fail, and watch the circuit open. Takes about 12 seconds.", signedIn: true, run: async (out) => {
      out.append(card(await api("POST", "/api/control/unstable", { json: { broken: true }, label: "tell the service to start failing" }), false));
      const strip = h("div", { class: "strip" });
      out.append(strip);
      let reached = 0;
      let last = null;
      for (let i = 0; i < 8; i++) {
        last = await api("GET", "/api/unstable", { label: "request " + (i + 1) });
        if (last.status === 500) reached++;
        strip.append(h("i", { class: last.status === 503 ? "slow" : last.status === 500 ? "no" : "ok", text: String(last.status) }));
        await wait(180);
      }
      out.append(card({ ...last, label: "answered by the gateway itself" }, false));
      verdict(out, "wait", "circuit open", `${reached} requests reached the failing service, then the gateway stopped calling it`,
        "The red answers came from the service. The amber ones came from the gateway in a few milliseconds, without touching the service, which gives it room to recover.");
      await api("POST", "/api/control/unstable", { json: { broken: false }, label: "repair the service" });
      const bar = h("i");
      out.append(h("p", { class: "tip", text: `The service is repaired. The gateway waits ${S.breakerSeconds} seconds before it lets one trial request through.` }), h("div", { class: "progress" }, bar));
      await wait(50);
      bar.style.transitionDuration = S.breakerSeconds + "s";
      bar.style.width = "100%";
      await wait(S.breakerSeconds * 1000 + 300);
      const trial = await api("GET", "/api/unstable", { label: "the trial request" });
      judge(out, trial, 200, "The trial succeeded and the circuit closed", "Traffic flows again, with no person involved at any point.");
    } },
    { title: "Reuse an old refresh token", text: "Present a refresh token that was already used. This ends your sign-in.", signedIn: true, run: async (out) => {
      const copy = S.refresh;
      const first = await tokenRequest({ grant_type: "refresh_token", refresh_token: copy }, "the real app refreshes normally");
      out.append(card(first, false));
      accept(first);
      const reuse = await tokenRequest({ grant_type: "refresh_token", refresh_token: copy }, "a thief presents the old copy");
      out.append(card(reuse));
      const newest = await tokenRequest({ grant_type: "refresh_token", refresh_token: S.refresh }, "the real app tries its newest token");
      out.append(card(newest, false));
      forget();
      verdict(out, "stop", "sign-in ended", "The server saw a used refresh token and ended everything",
        "A used token coming back means two parties hold copies, and the server cannot know which is the thief. So it revokes the whole sign-in: the old copy fails and so does the newest token. Sign in again to continue.");
    } },
    { title: "Replay the authorization code", text: "Use the one-time code a second time. This ends your sign-in.", signedIn: true, run: async (out) => {
      if (!S.code) {
        verdict(out, "wait", "no code kept", "This page no longer has the code", "Sign in again, then press this button before reloading the page.");
        return;
      }
      const replay = await tokenRequest({ grant_type: "authorization_code", code: S.code, redirect_uri: REDIRECT, code_verifier: S.verifier }, "the same code, a second time");
      out.append(card(replay));
      const after = await tokenRequest({ grant_type: "refresh_token", refresh_token: S.refresh }, "the tokens issued the first time");
      out.append(card(after, false));
      forget();
      verdict(out, "stop", "sign-in ended", "A code works once. A second use revokes what the first one issued",
        "If a code is seen twice, someone other than the real app may have it. The server refuses the second use and cancels the tokens from the first, as the specification recommends.");
    } },
  ];

  // ---- running things
  let busy = false;
  async function run(selector, action, button) {
    if (busy) return;
    busy = true;
    const out = $(selector);
    out.replaceChildren();
    if (button) button.disabled = true;
    try {
      await ensureIdentity();
      await action(out);
    } catch (error) {
      verdict(out, "stop", "error", "The request could not be sent", String(error.message || error));
    } finally {
      busy = false;
      if (button) button.disabled = false;
      loadRules();
      out.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function buildControls() {
    for (const [label, action] of USES) {
      const button = h("button", { class: "button small plain", type: "button", text: label });
      button.addEventListener("click", () => run("#out-use", async (out) => { if (!signedOut(out)) await action(out); }, button));
      $("#use-actions").append(button);
    }
    for (const attack of ATTACKS) {
      const button = h("button", { class: "attack", type: "button" }, h("b", { text: attack.title }), h("em", { text: "Fire" }), h("span", { text: attack.text }));
      button.addEventListener("click", () => run("#out-break", async (out) => {
        if (attack.signedIn && signedOut(out)) return;
        await attack.run(out);
        button.classList.add("done");
        button.querySelector("em").textContent = "Fired";
      }, button));
      $("#attacks").append(button);
    }
    $("#signin-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const form = new FormData(event.target);
      startSignIn(["openid", ...form.getAll("scope")], form.has("prompt"));
    });
    $("#signout").addEventListener("click", () => { if (!busy) signOut(); });
    $("#note-form").addEventListener("submit", (event) => {
      event.preventDefault();
      const input = $("#note-text");
      run("#out-use", async (out) => {
        if (signedOut(out)) return;
        const record = await api("POST", "/api/notes", { json: { text: input.value || "Written through the gateway" }, label: "save a note" });
        if (record.status === 201) {
          judge(out, record, 201, "Saved", "The token carries notes:write, so the gateway forwarded the request and the service stored the note under your id.");
          input.value = "";
          await readNotes(null);
        } else {
          judge(out, record, 403, "A real token, and still no", "This token was not granted notes:write, so the gateway stopped the request before the service saw it.");
        }
      });
    });
    const menu = $(".menu");
    menu.addEventListener("click", () => menu.setAttribute("aria-expanded", String($("#nav").classList.toggle("open"))));
  }

  // ---- the gateway's own view
  const OUTCOMES = {
    allowed: "allowed", no_token: "no token", bad_signature: "signature does not match", bad_algorithm: "unsigned or wrong algorithm",
    wrong_type: "not an access token", dpop_missing: "no key proof", dpop_wrong_key: "proof from another key", dpop_replayed: "proof already used",
    dpop_wrong_request: "proof for another request", dpop_wrong_token: "proof for another token", dpop_stale: "proof too old",
    insufficient_scope: "scope not granted", insufficient_role: "role not held", rate_limited: "too fast", circuit_open: "circuit open",
    service_error: "the service failed", bad_path: "ambiguous path", revoked: "revoked", expired: "expired", no_route: "no such route",
  };

  function feedRow(decision) {
    const kind = decision.status < 400 ? "" : decision.status === 429 || decision.status === 503 ? "slow" : "no";
    const where = decision.reachedService ? "reached the service" : "stopped at the gate";
    return h("li", { class: kind }, h("b", { text: String(decision.status) }),
      h("div", {}, h("span", { text: `${decision.method} ${decision.path}` }),
        h("small", { text: `${OUTCOMES[decision.outcome] || decision.outcome.replace(/_/g, " ")} · ${where} · ${decision.millis} ms` })));
  }

  function addToFeed(decision) {
    const feed = $("#feed");
    const quiet = $(".quiet", feed);
    if (quiet) quiet.remove();
    feed.prepend(feedRow(decision));
    while (feed.children.length > 40) feed.lastElementChild.remove();
  }

  async function loadRules() {
    try {
      const status = await (await fetch("/gateway/status", { cache: "no-store" })).json();
      S.breakerSeconds = status.breaker.open_seconds;
      const list = $("#rules");
      list.replaceChildren();
      for (const route of status.routes) {
        const needs = route.access === "public" ? "anyone" : [...route.scopes.map((s) => "scope " + s), ...route.roles.map((r) => "role " + r),
          route.introspect ? "live revocation check" : null].filter(Boolean).join(" + ") || "any valid token";
        list.append(h("li", {}, h("b", { text: `${route.methods.join(" ") || "ANY"} ${route.path}` }), h("em", { class: route.circuit, text: route.circuit.replace("_", " ") }),
          h("small", { text: needs })));
      }
      return status;
    } catch {
      return null;
    }
  }

  async function watchGateway() {
    const status = await loadRules();
    if (!status) {
      $("#live").lastChild.textContent = "feed off";
      $(".quiet").textContent = "The live feed is available only when the gateway runs in lab mode.";
      return;
    }
    [...status.recent].reverse().forEach(addToFeed);
    const events = new EventSource("/gateway/events");
    events.onopen = () => { $("#live").classList.add("on"); $("#live").lastChild.textContent = "live"; };
    events.onerror = () => { $("#live").classList.remove("on"); $("#live").lastChild.textContent = "reconnecting"; };
    events.addEventListener("decision", (event) => addToFeed(JSON.parse(event.data)));
    $("#reload-rules").addEventListener("click", loadRules);
  }

  async function checkOrigin() {
    try {
      const metadata = await (await fetch("/.well-known/oauth-authorization-server")).json();
      if (metadata.issuer !== ORIGIN) {
        const warning = $("#origin-warning");
        warning.hidden = false;
        warning.textContent = `This server calls itself ${metadata.issuer}, but the page was opened at ${ORIGIN}. Open ${metadata.issuer}/lab.html instead, or sign-in and proofs will be refused.`;
      }
    } catch { /* the warning is only a convenience */ }
  }

  async function showMade() {
    const me = await ensureIdentity();
    const box = $("#made");
    box.hidden = false;
    box.replaceChildren(
      h("span", {}, h("b", { text: "This browser's key  " }), me.thumbprint),
      h("small", { text: "A P-256 key pair made by your browser. The private half is marked non-extractable, so even this page's own code cannot read it out. It can only ask the browser to sign with it. The value above is the public half's fingerprint, and it is what your token will be bound to." }));
  }

  buildControls();
  paint();
  checkOrigin();
  watchGateway();
  showMade().then(finishSignIn).catch((error) => verdict($("#out-signin"), "stop", "error", "The lab could not start", String(error.message || error)));
})();
