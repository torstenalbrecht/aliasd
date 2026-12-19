// Shared code for popup, options page and background (ES module, no build step).
// Works in Firefox and Chrome: both offer promise-based APIs under `chrome`,
// Firefox additionally under `browser`.

export const ext = globalThis.browser ?? globalThis.chrome;

export const t = (key, ...subs) => ext.i18n.getMessage(key, subs.map(String)) || key;

/** Fill elements carrying data-i18n / data-i18n-placeholder / data-i18n-title. */
export function localize(root = document) {
  document.documentElement.lang = ext.i18n.getUILanguage().slice(0, 2);
  for (const el of root.querySelectorAll("[data-i18n]")) el.textContent = t(el.dataset.i18n);
  for (const el of root.querySelectorAll("[data-i18n-placeholder]")) el.placeholder = t(el.dataset.i18nPlaceholder);
  for (const el of root.querySelectorAll("[data-i18n-title]")) el.title = t(el.dataset.i18nTitle);
}

// --- settings ------------------------------------------------------------------------
// The API key stays in storage.local (never synced to the browser account).

const DEFAULTS = { server: "", apiKey: "", domain: "", autoFill: true };

export async function getSettings() {
  return { ...DEFAULTS, ...(await ext.storage.local.get(Object.keys(DEFAULTS))) };
}

export async function saveSettings(values) {
  await ext.storage.local.set(values);
}

export function normalizeServer(value) {
  let v = (value || "").trim();
  if (!v) return "";
  if (!/^https?:\/\//i.test(v)) v = "https://" + v;
  const u = new URL(v);
  if (u.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) {
    throw new Error(t("errHttps"));
  }
  return u.origin;
}

// --- websites ---------------------------------------------------------------------------

/** Host of a page the extension can make an alias for, or null (about:, chrome://, files, ...). */
export function siteHost(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.hostname.replace(/^www\./, "") || null;
  } catch {
    return null;
  }
}

// --- API ---------------------------------------------------------------------------------

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export async function api(path, { method = "GET", body, settings } = {}) {
  const s = settings ?? (await getSettings());
  if (!s.server || !s.apiKey) throw new ApiError(t("errNotConfigured"), 0);
  let res;
  try {
    res = await fetch(s.server + "/api" + path, {
      method,
      headers: {
        Authorization: "Bearer " + s.apiKey,
        Accept: "application/json",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(t("errNetwork", s.server), 0);
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* Cloudflare Access login page etc. */
  }
  if (!res.ok || data === null) {
    if (res.status === 401) throw new ApiError(t("errUnauthorized"), 401);
    if (res.status === 403) throw new ApiError(t("errForbidden"), 403);
    const detail = data && (typeof data.detail === "string" ? data.detail : data.message);
    throw new ApiError(detail || t("errHttp", res.status), res.status);
  }
  return data;
}

export const listForSite = (host, settings) =>
  api("/v1/aliases?site=" + encodeURIComponent(host), { settings }).then((r) => r.data);

export const domainOptions = (settings) => api("/v1/domain-options", { settings });

export const createAlias = (host, domain, note, settings) =>
  api("/v1/aliases", {
    method: "POST",
    settings,
    body: { site: host, domain: domain || undefined, description: note || t("defaultNote", host) },
  }).then((r) => r.data);

export const whoami = (settings) => api("/user_info", { settings });

// --- filling the page ---------------------------------------------------------------------

/**
 * Runs inside the page (scripting.executeScript): puts the address into the focused
 * field, or the first visible e-mail field. Uses the native value setter and fires
 * input/change, so React/Vue forms notice. Returns true if something was filled.
 */
export function fillAddressInPage(address) {
  const usable = (el) =>
    el && el.tagName === "INPUT" && !el.disabled && !el.readOnly &&
    ["email", "text", ""].includes((el.getAttribute("type") || "").toLowerCase());
  let el = document.activeElement;
  while (el && el.shadowRoot && el.shadowRoot.activeElement) el = el.shadowRoot.activeElement;
  if (!usable(el)) {
    el = [...document.querySelectorAll('input[type="email"], input[autocomplete="email"], input[name*="mail" i]')]
      .find((x) => usable(x) && x.offsetParent !== null);
  }
  if (!el) return false;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  el.focus();
  setter.call(el, address);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

export async function fillInTab(tabId, address, frameId) {
  const target = frameId != null ? { tabId, frameIds: [frameId] } : { tabId };
  const [res] = await ext.scripting.executeScript({ target, func: fillAddressInPage, args: [address] });
  return Boolean(res && res.result);
}
