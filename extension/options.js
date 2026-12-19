import { t, localize, getSettings, saveSettings, normalizeServer, whoami, domainOptions } from "./lib.js";

const $ = (id) => document.getElementById(id);

async function main() {
  localize();
  const s = await getSettings();
  $("server").value = s.server;
  $("apikey").value = s.apiKey;
  $("autofill").checked = s.autoFill;

  $("form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("ok").hidden = $("error").hidden = true;
    try {
      const values = {
        server: normalizeServer($("server").value),
        apiKey: $("apikey").value.trim(),
        autoFill: $("autofill").checked,
      };
      $("server").value = values.server;
      const me = await whoami(values);
      const domains = await domainOptions(values);
      await saveSettings(values);
      $("ok").textContent = t("connected", me.email, domains.data.join(", ") || "–");
      $("ok").hidden = false;
    } catch (err) {
      $("error").textContent = err.message || String(err);
      $("error").hidden = false;
    }
  });
}

main();
