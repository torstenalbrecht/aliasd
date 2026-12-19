# Browser extension (Firefox and Chrome)

`extension/` contains a WebExtension (Manifest V3) that creates an alias for the website in
the current tab with one click – the same idea as the SimpleLogin and addy.io extensions, but
for your own aliasd server.

- **Popup** (toolbar icon or <kbd>Alt</kbd>+<kbd>Shift</kbd>+<kbd>A</kbd>): shows the site,
  the alias domain and an optional note → "Create alias". The new address is copied to the
  clipboard and filled into the focused e-mail field (or the first e-mail field of the page).
  Aliases already created for this site are listed below with "Fill" and "Copy".
- **Context menu** on input fields: "aliasd: Insert a new alias for this site" creates an
  alias and puts it straight into the field.
- The alias gets the site (`site`), so it follows your alias pattern
  (e.g. `{site}.{random5}` → `cewe.hd6sm@…`) and shows up in the web UI with the website.
- English and German, following the browser language.

## Set up

1. Web UI → **API keys** → create a key with the permission **"Browser extension (create +
   read)"**. That key can create and list aliases, but not change or delete them.
   CLI: `aliasd api-key you@example.com --name Firefox --preset extension`
2. Install the extension (below). Its settings page opens on first install: server
   (`https://alias.example.com`) and the API key → "Save and test".
3. Behind Cloudflare Access, `/api/*` needs a bypass policy (the same one Bitwarden needs).

The API key is kept in `storage.local` of that browser profile only (not synced). The
extension talks to nothing but your server; it needs no access to websites except the tab you
click it on (`activeTab`).

## Permissions

| Permission | Why |
|---|---|
| `activeTab` | read the address of the current tab and fill the field – only after you click the icon, the shortcut or the menu |
| `scripting` | put the address into the field |
| `contextMenus` | the entry on input fields |
| `storage` | server address and API key |
| `clipboardWrite` | copy the new address |

No host permissions: the API answers with CORS headers, so the requests work without them.

## Install

Build the packages:

```bash
extension/build.sh        # → extension/dist/aliasd-firefox-<v>.zip, aliasd-chrome-<v>.zip
```

**Firefox**
- Try it: `about:debugging#/runtime/this-firefox` → "Load Temporary Add-on…" →
  `extension/manifest.json` (gone after a restart).
- Permanently: Firefox only installs signed add-ons. Sign it once as *unlisted* (self-hosted,
  not shown on addons.mozilla.org): create API credentials at
  addons.mozilla.org → Developer Hub → Manage API Keys, then
  `npx web-ext sign --channel=unlisted --source-dir extension --api-key … --api-secret …`.
  The resulting `.xpi` can be installed by dragging it into Firefox.
  Alternatively, Firefox Developer Edition/Nightly/ESR accept unsigned add-ons with
  `xpinstall.signatures.required = false`.

**Chrome / Edge / Brave**
- `chrome://extensions` → enable developer mode → "Load unpacked" → the `extension/` folder
  (or the unzipped Chrome package).
- For other people: Chrome Web Store (one-time developer fee) or Edge Add-ons (free).

Firefox 121+ and Chrome 121+ are supported.

## Development

```bash
node --test extension/tests/*.test.mjs                   # unit tests (site detection, API client)
pytest tests/test_web.py -k browser_extension # server side: ?site= filter, key permissions
```

Plain ES modules, no build step and no dependencies. The popup accepts `?tab=<id>` so
end-to-end tests can open it as a normal page.

API used: `GET /api/v1/aliases?site=<url or host>` (aliases created for that site, matched by
its site label, so `cewe.de` and `www.fotoservice.cewe.de` are the same site),
`GET /api/v1/domain-options`, `POST /api/v1/aliases {site, domain, description}`,
`GET /api/user_info`.
