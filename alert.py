"""New-device notification formatter and webhook sender."""

import json
import urllib.request
from typing import Callable

from oui import is_randomized_mac, lookup_vendor, normalize_mac


class DeviceAlerter:
    def __init__(
        self,
        webhook_url: str | None = None,
        sink: Callable[[str], None] = print,
    ) -> None:
        self.webhook_url = webhook_url
        self.sink = sink
        self.history: list[str] = []

    def notify_new_device(self, mac: str, ip: str = "") -> str:
        norm = normalize_mac(mac)
        vendor = lookup_vendor(norm)
        rand_tag = " [RANDOMIZED MAC]" if is_randomized_mac(norm) else ""
        ip_tag = f" at {ip}" if ip else ""
        msg = f"NEW DEVICE: {norm}{ip_tag} ({vendor}){rand_tag}"
        self.history.append(msg)
        self.sink(msg)

        if self.webhook_url:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps({"content": msg, "text": msg}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5).close()
        return msg
