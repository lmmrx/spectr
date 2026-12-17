"""Best-effort device type. Always returns a confidence and the reasons.

Signals (all observed, none intrusive):
  * hostname patterns (reverse DNS / controller name)
  * MAC vendor (only visible with raw-socket privileges on the same segment)
  * randomized (locally administered) MAC
  * "this IP was this computer's default gateway when the scan ran"
  * open ports, only when a port check was explicitly enabled

These are hints, not facts: confidence stays below 0.9 and an operator can set
the type by hand, which is never overwritten.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Order also used by the UI for grouping.
DEVICE_TYPES: dict[str, str] = {
    "router": "Router / gateway",
    "access_point": "Wireless access point",
    "switch": "Network switch",
    "network_equipment": "Network equipment",
    "nas": "Storage / server",
    "printer": "Printer",
    "camera": "Camera / video recorder",
    "tv_media": "TV / streaming / speaker",
    "game_console": "Game console",
    "iot": "Smart-home / IoT device",
    "computer": "Computer",
    "phone": "Phone or tablet",
    "client_device": "Personal device",
    "unknown": "Unknown",
}

# (type, regex on lower-case hostname, weight, description)
HOSTNAME_RULES: list[tuple[str, str, float, str]] = [
    ("phone", r"iphone|ipad|android|galaxy|pixel|redmi|xiaomi|oneplus|oppo|vivo|moto[- ]?[a-z0-9]|^sm-[a-z]\d|huawei-?p\d|nokia", 0.55, "phone/tablet name"),
    ("computer", r"^desktop-|^laptop-|macbook|imac|mac-?mini|mac-?pro|thinkpad|surface|-pc$|^pc-|^win-|workstation|ubuntu|fedora|debian", 0.55, "computer name"),
    ("tv_media", r"(^|[-_.])tv([-_.]|$)|webos|bravia|roku|chromecast|apple-?tv|fire-?tv|firestick|shield|sonos|googletv|smarttv|vizio|homepod", 0.55, "TV/streaming/speaker name"),
    ("printer", r"printer|^brn[0-9a-f]{6}|^npi[0-9a-f]{6}|epson|canon|^mfc-|laserjet|officejet|deskjet|xerox|kyocera|ricoh", 0.6, "printer name"),
    ("camera", r"(^|[-_.])(ip)?cam(era)?\d*([-_.]|$)|hikvision|dahua|reolink|(^|[-_.])[nd]vr([-_.]|\d|$)|axis-", 0.55, "camera/recorder name"),
    ("game_console", r"ps[345]|playstation|xbox|nintendo", 0.6, "game console name"),
    ("iot", r"^esp[-_]|espressif|tasmota|shelly|tuya|smart-?plug|sonoff|wled|nest|ring-|echo|alexa|(^|[-_.])hue([-_.]|$)|wemo|raspberrypi", 0.5, "smart-home device name"),
    ("nas", r"(^|[-_.])nas([-_.]|\d|$)|synology|diskstation|qnap|truenas|unraid|(^|[-_.])srv\d*([-_.]|$)|server", 0.5, "storage/server name"),
    ("router", r"router|gateway|fritz|(^|[-_.])gw\d*([-_.]|$)|openwrt|pfsense|opnsense|(^|[-_.])rtr\d*", 0.5, "router name"),
    ("access_point", r"(^|[-_.])ap\d*([-_.]|$)|(^|[-_.])ap-|accesspoint|unifi-?ap|^mr\d{2}", 0.45, "access point name"),
    ("switch", r"(^|[-_.])sw\d*([-_.]|$)|^switch|catalyst|^ms\d{3}", 0.45, "switch name"),
]

# (type, vendor substring, weight). Ambiguous makers get a weak "client_device" hint only.
VENDOR_RULES: list[tuple[str, tuple[str, ...], float]] = [
    ("network_equipment", ("cisco", "meraki", "aruba", "juniper", "ubiquiti", "netgear", "tp-link", "tplink", "ruckus",
                           "fortinet", "mikrotik", "routerboard", "zyxel", "d-link", "linksys", "avm", "draytek", "extreme networks"), 0.4),
    ("printer", ("brother", "seiko epson", "epson", "canon", "xerox", "lexmark", "kyocera", "ricoh", "konica", "zebra"), 0.45),
    ("camera", ("hikvision", "dahua", "axis communications", "reolink", "hanwha", "uniview", "amcrest", "vivotek"), 0.6),
    ("tv_media", ("roku", "sonos", "vizio", "tcl", "hisense", "universal electronics"), 0.5),
    ("game_console", ("nintendo", "sony interactive"), 0.6),
    ("iot", ("espressif", "tuya", "shelly", "itead", "nest labs", "signify", "philips lighting", "ring llc", "ecobee",
             "raspberry pi", "lifx", "wiz connected"), 0.5),
    ("phone", ("xiaomi", "oneplus", "oppo", "vivo mobile", "motorola mobility", "huawei device", "realme", "fairphone"), 0.4),
    ("computer", ("intel corporate", "dell", "lenovo", "asustek", "micro-star", "gigabyte", "framework computer"), 0.35),
    ("nas", ("synology", "qnap", "western digital"), 0.5),
    ("client_device", ("apple", "samsung", "google", "amazon", "microsoft", "sony", "lg electronics", "huawei", "hewlett packard", "hp inc"), 0.15),
]

PORT_RULES: list[tuple[str, set[int], float, str]] = [
    ("printer", {9100, 631, 515}, 0.35, "printing port open"),
    ("camera", {554}, 0.35, "RTSP video port open"),
    ("tv_media", {8008, 8009, 7000}, 0.3, "casting/AirPlay port open"),
    ("nas", {5000, 5001}, 0.25, "NAS admin port open"),
    ("computer", {3389, 445, 139}, 0.25, "Windows file-sharing/remote-desktop port open"),
]

_COMPILED = [(t, re.compile(rx), w, d) for t, rx, w, d in HOSTNAME_RULES]
# Whole-word matching: "tcl" must not match inside an unrelated vendor name.
_VENDOR_COMPILED = [
    (t, re.compile(r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, words)) + r")(?![a-z0-9])"), w)
    for t, words, w in VENDOR_RULES
]
MAX_CONFIDENCE = 0.9


@dataclass
class Classification:
    device_class: str
    confidence: float
    reason: str


def classify(
    vendor: str | None,
    hostname: str | None,
    mac_randomized: bool,
    open_ports: set[int],
    is_gateway: bool = False,
) -> Classification:
    v = (vendor or "").lower()
    h = (hostname or "").lower()
    signals: list[tuple[str, float, str]] = []

    if is_gateway:
        signals.append(("router", 0.8, "was this computer's default gateway during the scan"))
    if h:
        for t, rx, w, desc in _COMPILED:
            if rx.search(h):
                signals.append((t, w, f"hostname “{hostname}” looks like a {desc}"))
                break  # first (most specific) hostname rule only
    if v:
        for t, rx, w in _VENDOR_COMPILED:
            if rx.search(v):
                what = "makes several kinds of devices" if t == "client_device" else f"usually makes {DEVICE_TYPES[t].lower()}"
                signals.append((t, w, f"manufacturer {vendor} {what}"))
                break
    if mac_randomized:
        signals.append(("phone", 0.3, "uses a private (randomized) MAC address, typical of phones"))
    for t, ports, w, desc in PORT_RULES:
        hit = ports & open_ports
        if hit:
            signals.append((t, w, f"{desc} ({', '.join(map(str, sorted(hit)))})"))

    if not signals:
        return Classification("unknown", 0.0, "No identifying signals (no hostname or manufacturer visible).")

    # Network-equipment hints reinforce a more specific network type.
    network = {"router", "access_point", "switch", "network_equipment"}
    totals: dict[str, float] = {}
    reasons: dict[str, list[str]] = {}
    for t, w, why in signals:
        totals[t] = totals.get(t, 0.0) + w
        reasons.setdefault(t, []).append(why)
    if "network_equipment" in totals:
        for t in network - {"network_equipment"}:
            if t in totals:
                totals[t] += totals["network_equipment"] * 0.5
                reasons[t] += reasons["network_equipment"]
    # Weak "personal device" hint supports any specific personal type.
    if "client_device" in totals:
        for t in ("phone", "computer", "tv_media", "game_console", "iot"):
            if t in totals:
                totals[t] += totals["client_device"]
                reasons[t] += reasons["client_device"]

    best = max(totals, key=lambda t: (totals[t], t != "client_device"))
    return Classification(best, round(min(totals[best], MAX_CONFIDENCE), 2), "; ".join(reasons[best])[:300])
