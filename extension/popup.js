import {
  ext, t, localize, getSettings, saveSettings, siteHost,
  listForSite, domainOptions, createAlias, fillInTab,
} from "./lib.js";

const $ = (id) => document.getElementById(id);
let tab, host, settings;

function showError(err) {
  $("error").textContent = err?.message || String(err);
  $("error").hidden = false;
}

async function copy(text) {
  await navigator.clipboard.writeText(text);
}

async function fill(address) {
  try {
    return await fillInTab(tab.id, address);
  } catch {
    return false; // page that does not allow scripts (store pages, PDF viewer, ...)
  }
}

function aliasItem(a) {
  const li = document.createElement("li");
  if (!a.active) li.className = "off";
  const code = document.createElement("code");
  code.textContent = a.email;
  code.title = a.description || "";
  const fillBtn = document.createElement("button");
  fillBtn.textContent = t("fillShort");
  fillBtn.addEventListener("click", async () => {
    if (await fill(a.email)) window.close();
    else { await copy(a.email); fillBtn.textContent = t("copiedShort"); }
  });
  const copyBtn = document.createElement("button");
  copyBtn.textContent = t("copyShort");
  copyBtn.addEventListener("click", async () => { await copy(a.email); copyBtn.textContent = t("copiedShort"); });
  li.append(code, fillBtn, copyBtn);
  return li;
}

async function loadExisting() {
  const aliases = await listForSite(host, settings);
  if (!aliases.length) return;
  $("existing-title").textContent = t("existing", aliases.length);
  $("existing-list").replaceChildren(...aliases.map(aliasItem));
  $("existing").hidden = false;
}

async function loadDomains() {
  const r = await domainOptions(settings);
  const sel = $("domain");
  sel.replaceChildren(...r.data.map((d) => new Option(d, d)));
  sel.value = r.data.includes(settings.domain) ? settings.domain : (r.defaultAliasDomain || r.data[0] || "");
  if (!r.data.length) throw new Error(t("errNoDomain"));
}

async function onCreate(ev) {
  ev.preventDefault();
  $("error").hidden = true;
  const button = $("create-button");
  button.disabled = true;
  try {
    const domain = $("domain").value;
    const alias = await createAlias(host, domain, $("note").value.trim(), settings);
    await saveSettings({ domain });
    $("result-address").textContent = alias.email;
    $("result").hidden = false;
    $("create").hidden = true;
    await copy(alias.email).catch(() => {});
    let status = t("copied");
    if (settings.autoFill && (await fill(alias.email))) status = t("filledAndCopied");
    $("result-status").textContent = status;
    $("fill").onclick = async () => {
      $("result-status").textContent = (await fill(alias.email)) ? t("filled") : t("noField");
    };
    $("copy").onclick = async () => { await copy(alias.email); $("result-status").textContent = t("copied"); };
    loadExisting().catch(() => {});
  } catch (err) {
    showError(err);
  } finally {
    button.disabled = false;
  }
}

async function main() {
  localize();
  const openOptions = (e) => { e?.preventDefault(); ext.runtime.openOptionsPage(); window.close(); };
  $("open-options").addEventListener("click", openOptions);
  $("setup-button").addEventListener("click", openOptions);

  settings = await getSettings();
  if (!settings.server || !settings.apiKey) {
    $("setup").hidden = false;
    return;
  }
  // ?tab=<id> lets the end-to-end test open the popup as a normal page
  const forced = new URLSearchParams(location.search).get("tab");
  [tab] = forced
    ? [await ext.tabs.get(Number(forced))]
    : await ext.tabs.query({ active: true, currentWindow: true });
  host = tab && siteHost(tab.url);
  if (!host) {
    $("no-site").hidden = false;
    return;
  }
  $("site").textContent = host;
  $("main").hidden = false;
  $("create").addEventListener("submit", onCreate);
  try {
    await Promise.all([loadDomains(), loadExisting()]);
    $("note").focus();
  } catch (err) {
    showError(err);
  }
}

main().catch(showError);
