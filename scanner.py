"""
Enumeration des reseaux WiFi visibles via netsh (Windows natif).
Fonctionne sans droits admin et sans hardware special.
"""

import subprocess
import re
from dataclasses import dataclass, field


@dataclass
class WifiNetwork:
    ssid: str
    bssid: str
    auth: str          # WPA2-Personal, WPA3, WEP, Open...
    encryption: str    # CCMP, TKIP, WEP, None
    signal: int        # 0-100 %
    channel: int
    radio: str         # 802.11n, 802.11ac, 802.11ax...
    index: int = 0     # ordre de decouverte


def _run_netsh() -> str:
    result = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout


def _normalize_auth(raw: str) -> str:
    """Uniformise les valeurs d'authentification FR/EN en valeur interne."""
    raw = raw.strip().lower()
    if "wpa3" in raw or "sae" in raw:
        return "WPA3"
    if "wpa2" in raw and ("personnel" in raw or "personal" in raw or "psk" in raw):
        return "WPA2-Personal"
    if "wpa2" in raw and ("entreprise" in raw or "enterprise" in raw):
        return "WPA2-Enterprise"
    if "wpa" in raw and ("personnel" in raw or "personal" in raw or "psk" in raw):
        return "WPA-Personal"
    if raw in ("wep",):
        return "WEP"
    if raw in ("ouvert", "open", "none", ""):
        return "Open"
    return raw.upper()


def _normalize_enc(raw: str) -> str:
    raw = raw.strip().upper()
    if "CCMP" in raw:
        return "CCMP (AES)"
    if "TKIP" in raw:
        return "TKIP"
    if "WEP" in raw:
        return "WEP"
    if raw in ("AUCUN", "NONE", ""):
        return "Aucun"
    return raw


def scan() -> list[WifiNetwork]:
    """
    Scanne les reseaux WiFi visibles et retourne la liste.
    Gere les sorties netsh en francais et en anglais.
    """
    output = _run_netsh()
    networks: list[WifiNetwork] = []

    # Patterns bilingues (FR / EN)
    RE_SSID    = re.compile(r"SSID\s+(\d+)\s*:\s*(.*)", re.IGNORECASE)
    RE_AUTH    = re.compile(r"(?:Authentification|Authentication)\s*:\s*(.*)", re.IGNORECASE)
    RE_ENC     = re.compile(r"(?:Chiffrement|Encryption)\s*:\s*(.*)", re.IGNORECASE)
    RE_BSSID   = re.compile(r"BSSID\s+\d+\s*:\s*([\w:]+)", re.IGNORECASE)
    RE_SIGNAL  = re.compile(r"Signal\s*:\s*(\d+)%", re.IGNORECASE)
    RE_CHANNEL = re.compile(r"(?:Canal|Channel)\s*:\s*(\d+)", re.IGNORECASE)
    RE_RADIO   = re.compile(r"(?:Type de radio|Radio type)\s*:\s*(.*)", re.IGNORECASE)

    current_ssid  = ""
    current_auth  = ""
    current_enc   = ""
    current_idx   = 0

    # Etat courant d'un BSSID
    bssid = ""
    signal  = 0
    channel = 0
    radio   = ""

    def flush_bssid():
        if bssid and current_ssid:
            networks.append(WifiNetwork(
                ssid=current_ssid,
                bssid=bssid,
                auth=_normalize_auth(current_auth),
                encryption=_normalize_enc(current_enc),
                signal=signal,
                channel=channel,
                radio=radio.strip(),
                index=current_idx,
            ))

    for line in output.splitlines():
        line = line.strip()

        m = RE_SSID.match(line)
        if m:
            flush_bssid()
            bssid = ""; signal = 0; channel = 0; radio = ""
            current_idx  = int(m.group(1))
            current_ssid = m.group(2).strip()
            continue

        m = RE_AUTH.match(line)
        if m:
            current_auth = m.group(1)
            continue

        m = RE_ENC.match(line)
        if m:
            current_enc = m.group(1)
            continue

        m = RE_BSSID.match(line)
        if m:
            flush_bssid()
            bssid = m.group(1).lower()
            signal = 0; channel = 0; radio = ""
            continue

        m = RE_SIGNAL.match(line)
        if m:
            signal = int(m.group(1))
            continue

        m = RE_CHANNEL.match(line)
        if m:
            channel = int(m.group(1))
            continue

        m = RE_RADIO.match(line)
        if m:
            radio = m.group(1)
            continue

    flush_bssid()
    return networks