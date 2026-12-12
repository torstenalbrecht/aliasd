"""Minimal Cloudflare API client (DNS records, zones, tunnel ingress)."""

import httpx

API = "https://api.cloudflare.com/client/v4"
MANAGED = "managed by aliasd"


class CloudflareError(RuntimeError):
    pass


class Cloudflare:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(
            base_url=API,
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
            transport=transport,
        )
        self._zones: dict[str, dict | None] = {}

    def _call(self, method: str, path: str, **kw):
        r = self.http.request(method, path, **kw)
        try:
            data = r.json()
        except ValueError:
            raise CloudflareError(f"{method} {path}: HTTP {r.status_code}")
        if not data.get("success", False):
            msgs = "; ".join(e.get("message", "") for e in data.get("errors", [])) or f"HTTP {r.status_code}"
            raise CloudflareError(f"{method} {path}: {msgs}")
        return data.get("result")

    # --- zones ------------------------------------------------------------------

    def zone_for(self, name: str) -> dict | None:
        """Find the zone a hostname belongs to (longest matching suffix)."""
        labels = name.lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate not in self._zones:
                res = self._call("GET", "/zones", params={"name": candidate})
                self._zones[candidate] = res[0] if res else None
            if self._zones[candidate]:
                return self._zones[candidate]
        return None

    # --- DNS records --------------------------------------------------------------

    def records(self, zone_id: str, name: str, rtype: str) -> list[dict]:
        return self._call("GET", f"/zones/{zone_id}/dns_records",
                          params={"name": name, "type": rtype, "per_page": 100})

    def create(self, zone_id: str, rec: dict) -> dict:
        return self._call("POST", f"/zones/{zone_id}/dns_records", json={**rec, "comment": MANAGED})

    def update(self, zone_id: str, rec_id: str, rec: dict) -> dict:
        return self._call("PUT", f"/zones/{zone_id}/dns_records/{rec_id}", json={**rec, "comment": MANAGED})

    def delete(self, zone_id: str, rec_id: str) -> None:
        self._call("DELETE", f"/zones/{zone_id}/dns_records/{rec_id}")

    # --- DNSSEC -------------------------------------------------------------------------

    def dnssec(self, zone_id: str) -> dict:
        return self._call("GET", f"/zones/{zone_id}/dnssec") or {}

    def enable_dnssec(self, zone_id: str) -> dict:
        return self._call("PATCH", f"/zones/{zone_id}/dnssec", json={"status": "active"}) or {}

    # --- tunnel ingress -------------------------------------------------------------

    def ensure_tunnel_hostnames(self, account_id: str, tunnel_id: str, hostnames: list[str], service: str) -> list[str]:
        """Add ingress rules for hostnames (before the catch-all). Returns added hostnames."""
        path = f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations"
        cfg = (self._call("GET", path) or {}).get("config") or {}
        ingress = list(cfg.get("ingress") or [{"service": "http_status:404"}])
        present = {r.get("hostname") for r in ingress}
        missing = [h for h in hostnames if h not in present]
        if not missing:
            return []
        catch_all = [r for r in ingress if not r.get("hostname")]
        rules = [r for r in ingress if r.get("hostname")]
        rules += [{"hostname": h, "service": service} for h in missing]
        cfg["ingress"] = rules + (catch_all or [{"service": "http_status:404"}])
        self._call("PUT", path, json={"config": cfg})
        return missing
