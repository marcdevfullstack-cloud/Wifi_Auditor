"""
Extraction du 4-way handshake WPA2 depuis un fichier .cap / .pcap.
Necessite scapy (et Npcap sur Windows).

Structure du handshake WPA2 :
  Message 1 (AP -> STA) : contient ANonce, pas de MIC
  Message 2 (STA -> AP) : contient SNonce + MIC  <-- on utilise ces deux
  Message 3 (AP -> STA) : contient GTK chiffre
  Message 4 (STA -> AP) : confirmation
"""

import struct
from dataclasses import dataclass


@dataclass
class HandshakeData:
    ssid: str
    ap_mac: str      # "aa:bb:cc:dd:ee:ff"
    sta_mac: str
    anonce: bytes    # 32 bytes
    snonce: bytes    # 32 bytes
    mic: bytes       # 16 bytes
    eapol_frame: bytes  # message 2 avec MIC mis a zero (pour verif)


# Offsets dans le frame EAPOL brut (bytes(pkt[EAPOL]))
# byte 0    : version EAPOL
# byte 1    : type (0x03 = Key)
# bytes 2-3 : longueur
# byte 4    : key descriptor type (0xFE WPA ou 0x02 RSN)
# bytes 5-6 : key information
# bytes 7-8 : key length
# bytes 9-16: replay counter
# bytes 17-48: ANonce (32 bytes)
# bytes 49-56: Key IV
# bytes 57-64: Key RSC
# bytes 65-72: Reserved
# bytes 73-88: MIC (16 bytes)
# bytes 89-90: Key Data Length

EAPOL_TYPE_KEY        = 0x03
KEY_DESC_WPA          = 0xFE
KEY_DESC_RSN          = 0x02

KEY_INFO_ACK          = 0x0080
KEY_INFO_MIC          = 0x0100
KEY_INFO_SECURE       = 0x0200
KEY_INFO_INSTALL      = 0x0040


def _msg_number(key_info: int) -> int:
    ack     = bool(key_info & KEY_INFO_ACK)
    mic     = bool(key_info & KEY_INFO_MIC)
    secure  = bool(key_info & KEY_INFO_SECURE)
    install = bool(key_info & KEY_INFO_INSTALL)
    if ack and not mic and not secure:
        return 1
    if not ack and mic and not secure:
        return 2
    if ack and mic and install and secure:
        return 3
    if not ack and mic and secure:
        return 4
    return 0


def extract_handshakes(cap_file: str) -> list[HandshakeData]:
    """
    Lit un fichier .cap et retourne tous les handshakes WPA2 trouves.
    Requiert scapy + Npcap (Windows) ou libpcap (Linux/Mac).
    """
    try:
        from scapy.all import rdpcap, Dot11, Dot11Beacon, Dot11Elt, EAPOL
    except ImportError:
        raise ImportError(
            "scapy n'est pas installe. Lancez : pip install scapy\n"
            "Sur Windows, installez aussi Npcap depuis https://npcap.com"
        )

    try:
        packets = rdpcap(cap_file)
    except Exception as exc:
        raise ValueError(f"Impossible de lire '{cap_file}' : {exc}")

    # Construire la carte BSSID -> SSID depuis les balises Beacon
    ssid_map: dict[str, str] = {}
    for pkt in packets:
        try:
            if pkt.haslayer(Dot11Beacon):
                bssid = pkt[Dot11].addr3.lower()
                elt = pkt.getlayer(Dot11Elt)
                while elt:
                    if elt.ID == 0 and elt.info:
                        ssid = elt.info.decode("utf-8", errors="replace").strip()
                        if ssid:
                            ssid_map[bssid] = ssid
                        break
                    elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None
        except Exception:
            pass

    # Collecter les messages EAPOL par paire (AP, STA)
    pairs: dict[tuple, dict[int, dict]] = {}

    for pkt in packets:
        try:
            if not (pkt.haslayer("Dot11") and pkt.haslayer(EAPOL)):
                continue

            raw = bytes(pkt[EAPOL])
            if len(raw) < 99:
                continue
            if raw[1] != EAPOL_TYPE_KEY:
                continue
            if raw[4] not in (KEY_DESC_WPA, KEY_DESC_RSN):
                continue

            key_info = struct.unpack("!H", raw[5:7])[0]
            msg_num  = _msg_number(key_info)
            if msg_num == 0:
                continue

            d11 = pkt["Dot11"]
            if msg_num in (1, 3):   # AP -> STA
                ap_mac  = (d11.addr2 or "").lower()
                sta_mac = (d11.addr1 or "").lower()
            else:                    # STA -> AP
                sta_mac = (d11.addr2 or "").lower()
                ap_mac  = (d11.addr1 or "").lower()

            key = (ap_mac, sta_mac)
            if key not in pairs:
                pairs[key] = {}

            pairs[key][msg_num] = {
                "raw":    raw,
                "nonce":  raw[17:49],   # ANonce ou SNonce selon msg
                "mic":    raw[73:89],
            }
        except Exception:
            pass

    # Assembler les handshakes complets (msgs 1 + 2 minimum)
    handshakes: list[HandshakeData] = []
    for (ap_mac, sta_mac), msgs in pairs.items():
        if 1 not in msgs or 2 not in msgs:
            continue

        anonce = msgs[1]["nonce"]
        snonce = msgs[2]["nonce"]
        mic    = msgs[2]["mic"]

        # Frame EAPOL du msg 2 avec le champ MIC mis a zero
        eapol_zeroed = bytearray(msgs[2]["raw"])
        eapol_zeroed[73:89] = b"\x00" * 16

        ssid = ssid_map.get(ap_mac, f"<inconnu> ({ap_mac})")

        handshakes.append(HandshakeData(
            ssid=ssid,
            ap_mac=ap_mac,
            sta_mac=sta_mac,
            anonce=anonce,
            snonce=snonce,
            mic=mic,
            eapol_frame=bytes(eapol_zeroed),
        ))

    return handshakes