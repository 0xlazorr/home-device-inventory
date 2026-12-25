"""New-device notification formatter and validated http(s) webhook sender."""

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from oui import is_randomized_mac, lookup_vendor, normalize_mac

logger = logging.getLogger(__name__)


def validate_webhook_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Webhook URL must use http:// or https:// with a valid host: {url!r}")
    return url


class DeviceAlerter:
    def __init__(
        self,
        webhook_url: str | None = None,
        sink: Callable[[str], None] = print,
    ) -> None:
        self.webhook_url = validate_webhook_url(webhook_url) if webhook_url is not None else None
        self.sink = sink
        self.history: list[str] = []
        self.failed_deliveries: int = 0

    def notify_new_device(self, mac: str, ip: str = "") -> str:
        norm = normalize_mac(mac)
        vendor = lookup_vendor(norm)
        rand_tag = " [RANDOMIZED MAC]" if is_randomized_mac(norm) else ""
        ip_tag = f" at {ip}" if ip else ""
        msg = f"NEW DEVICE: {norm}{ip_tag} ({vendor}){rand_tag}"
        self.history.append(msg)
        self.sink(msg)

        if self.webhook_url:
            validate_webhook_url(self.webhook_url)
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps({"content": msg, "text": msg}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    resp.read()
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                self.failed_deliveries += 1
                logger.warning("Webhook delivery failed (%s): %s", type(exc).__name__, exc)
        return msg
