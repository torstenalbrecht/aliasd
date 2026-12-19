// Context menu on input fields: "New alias for this site" creates an alias for the
// page and puts it into the field that was right-clicked.
import { ext, t, getSettings, siteHost, createAlias, fillInTab } from "./lib.js";

const MENU_ID = "aliasd-new-alias";

async function setupMenu() {
  await ext.contextMenus.removeAll();
  ext.contextMenus.create({
    id: MENU_ID,
    title: t("menuNewAlias"),
    contexts: ["editable"],
    documentUrlPatterns: ["http://*/*", "https://*/*"],
  });
}

ext.runtime.onInstalled.addListener(async (details) => {
  setupMenu();
  if (details.reason === "install") {
    const s = await getSettings();
    if (!s.server || !s.apiKey) ext.runtime.openOptionsPage();
  }
});
ext.runtime.onStartup?.addListener(setupMenu);

ext.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID || !tab) return;
  const host = siteHost(info.frameUrl || info.pageUrl || tab.url);
  if (!host) return;
  try {
    const settings = await getSettings();
    const alias = await createAlias(host, settings.domain, "", settings);
    const filled = await fillInTab(tab.id, alias.email, info.frameId).catch(() => false);
    if (!filled) await notify(tab.id, info.frameId, t("menuCreatedNotFilled", alias.email));
  } catch (err) {
    await notify(tab.id, info.frameId, t("menuFailed", err.message || String(err)));
  }
});

// Feedback without the "notifications" permission: a short alert in the page.
async function notify(tabId, frameId, text) {
  const target = frameId != null ? { tabId, frameIds: [frameId] } : { tabId };
  await ext.scripting.executeScript({ target, func: (msg) => alert(msg), args: [text] }).catch(() => {});
}
