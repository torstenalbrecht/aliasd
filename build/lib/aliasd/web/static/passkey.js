// Passkey (WebAuthn) registration and login for aliasd. No inline scripts (CSP).
(() => {
  const b64uToBuf = (s) => {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const post = async (url, csrf, body) => {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: body ? JSON.stringify(body) : "{}",
      credentials: "same-origin",
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
    return data;
  };
  const MSG = {
    de: { cancelled: "Abgebrochen oder Zeit abgelaufen.", unsupported: "Dieser Browser unterstützt keine Passkeys." },
    en: { cancelled: "Cancelled or timed out.", unsupported: "This browser does not support passkeys." },
  };
  const T = MSG[document.documentElement.lang] || MSG.de;
  const showError = (err) => {
    const el = document.getElementById("passkey-error");
    if (!el) return alert(err.message || err);
    el.textContent = err.name === "NotAllowedError" ? T.cancelled : (err.message || String(err));
    el.className = "flash error";
    el.hidden = false;
  };

  async function register(btn) {
    const opts = await post("/me/passkeys/options", btn.dataset.csrf);
    opts.challenge = b64uToBuf(opts.challenge);
    opts.user.id = b64uToBuf(opts.user.id);
    (opts.excludeCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r = cred.response;
    await post("/me/passkeys", btn.dataset.csrf, {
      name: (document.getElementById("passkey-name") || {}).value || "Passkey",
      credential: {
        id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
        response: {
          clientDataJSON: bufToB64u(r.clientDataJSON),
          attestationObject: bufToB64u(r.attestationObject),
          transports: r.getTransports ? r.getTransports() : [],
        },
        clientExtensionResults: cred.getClientExtensionResults(),
        authenticatorAttachment: cred.authenticatorAttachment,
      },
    });
    location.href = "/me";
  }

  async function login(btn) {
    const opts = await post("/login/passkey/options", btn.dataset.csrf);
    opts.challenge = b64uToBuf(opts.challenge);
    (opts.allowCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
    const cred = await navigator.credentials.get({ publicKey: opts });
    const r = cred.response;
    const res = await post("/login/passkey", btn.dataset.csrf, {
      credential: {
        id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
        response: {
          clientDataJSON: bufToB64u(r.clientDataJSON),
          authenticatorData: bufToB64u(r.authenticatorData),
          signature: bufToB64u(r.signature),
          userHandle: r.userHandle ? bufToB64u(r.userHandle) : null,
        },
        clientExtensionResults: cred.getClientExtensionResults(),
        authenticatorAttachment: cred.authenticatorAttachment,
      },
    });
    location.href = res.redirect || "/";
  }

  document.addEventListener("click", (e) => {
    const add = e.target.closest("#passkey-add");
    const go = e.target.closest("#passkey-login");
    if (!add && !go) return;
    if (!window.PublicKeyCredential) return showError(new Error(T.unsupported));
    (add ? register(add) : login(go)).catch(showError);
  });
})();
