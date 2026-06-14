"""
WiFi Auditor - Outil d'audit de securite des reseaux sans fil.

Deux modes :
  scan   : Enumere et evalue la securite des reseaux WiFi visibles
  crack  : Teste un mot de passe WPA2 par attaque dictionnaire sur un .cap

Exemples :
  python main.py scan
  python main.py scan -v --auditeur "Jean Dupont" -o rapport_wifi.pdf
  python main.py crack -f capture.cap -w rockyou.txt
  python main.py crack -f capture.cap -w wordlists/common.txt --auditeur "Marie"
"""

import argparse
import sys
import time

from scanner  import scan
from auditor  import audit_all
from reporter import PDFReporter


BANNER = r"""
 __          ___ _____ _      _                  _ _ _
 \ \        / (_)  ___(_)    / \  _   _  __| (_) |_ ___  _ __
  \ \ /\ / /| | |_  | |    / _ \| | | |/ _` | | __/ _ \| '__|
   \ V  V / | |  _| | |   / ___ \ |_| | (_| | | || (_) | |
    \_/\_/  |_|_|   |_|  /_/   \_\__,_|\__,_|_|\__\___/|_|

 WiFi Auditor v1.0  -  Outil de securite interne
 Usage autorise uniquement sur les reseaux de votre entreprise.
"""


# ─────────────────────────────────────── MODE SCAN ──────────────────────────

def cmd_scan(args):
    print("[*] Scan des reseaux WiFi en cours...")
    networks = scan()

    if not networks:
        print("[!] Aucun reseau detecte. Verifiez que le WiFi est active.")
        return 0

    print(f"[+] {len(networks)} reseau(x) detecte(s).\n")
    audits = audit_all(networks)

    # Affichage console
    for audit in audits:
        net    = audit.network
        niveau = audit.niveau_global
        marker = {"CRITIQUE": "[!!!]", "ELEVE": "[!]", "MOYEN": "[~]",
                  "OK": "[OK]", "INFO": "[i]"}.get(niveau, "[?]")
        print(f"{marker} {net.ssid or '<cache>':<30}  {net.bssid}  "
              f"{net.auth:<18}  Signal:{net.signal}%  [{niveau}]")
        if args.verbose:
            for finding in audit.findings:
                print(f"       -> {finding.titre}")
        print()

    # Rapport PDF
    if not args.no_report:
        try:
            r = PDFReporter(args.output)
            path = r.generate_audit(audits, auditeur=args.auditeur)
            print(f"[+] Rapport PDF genere : {path}")
        except Exception as exc:
            print(f"[x] Erreur PDF : {exc}")

    critiques = sum(1 for a in audits if a.niveau_global == "CRITIQUE")
    return 1 if critiques > 0 else 0


# ─────────────────────────────────────── MODE CRACK ─────────────────────────

def cmd_crack(args):
    from cap_parser import extract_handshakes
    from cracker    import crack, load_wordlist

    print(f"[*] Lecture du fichier : {args.file}")
    try:
        handshakes = extract_handshakes(args.file)
    except Exception as exc:
        print(f"[x] {exc}")
        return 2

    if not handshakes:
        print("[!] Aucun handshake WPA2 complet trouve dans ce fichier.")
        print("    Verifiez que la capture contient les messages 1 et 2 du 4-way handshake.")
        return 1

    print(f"[+] {len(handshakes)} handshake(s) trouves.")

    # Charger la wordlist une fois
    try:
        words_count = len(load_wordlist(args.wordlist))
        print(f"[*] Wordlist : {words_count} mots charges depuis {args.wordlist}\n")
    except Exception as exc:
        print(f"[x] Impossible de lire la wordlist : {exc}")
        return 2

    results = []
    for hs in handshakes:
        print(f"[*] Attaque sur : {hs.ssid}  (AP {hs.ap_mac})")

        last_update = time.time()
        def progress(attempts, total, word):
            nonlocal last_update
            now = time.time()
            if now - last_update >= 3.0:
                pct = attempts / total * 100
                print(f"    {attempts:>8,} / {total:,}  ({pct:.1f}%)  dernier : {word[:30]}")
                last_update = now

        result = crack(hs, args.wordlist, progress_cb=progress)
        results.append(result)

        if result.found:
            print(f"\n[!!!] MOT DE PASSE TROUVE : {result.password}")
            print(f"      {result.attempts:,} tentatives en {result.duration:.1f}s "
                  f"({result.speed:.0f} mots/s)\n")
        else:
            print(f"\n[-] Non trouve. {result.attempts:,} mots testes en "
                  f"{result.duration:.1f}s ({result.speed:.0f} mots/s)")
            print("    Essayez avec une wordlist plus grande (ex: rockyou.txt)\n")

    # Rapport PDF
    if not args.no_report:
        try:
            r = PDFReporter(args.output)
            path = r.generate_crack(results, auditeur=args.auditeur)
            print(f"[+] Rapport PDF genere : {path}")
        except Exception as exc:
            print(f"[x] Erreur PDF : {exc}")

    found_count = sum(1 for r in results if r.found)
    return 1 if found_count > 0 else 0


# ─────────────────────────────────────── CLI ────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        description="WiFi Auditor - Scanner et craqueur WPA2 pour audits internes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- scan ---
    p_scan = sub.add_parser("scan", help="Scanner et auditer les reseaux WiFi visibles")
    p_scan.add_argument("-o", "--output",    default="rapport_wifi_audit.pdf",
                        help="Fichier PDF de sortie (defaut: rapport_wifi_audit.pdf)")
    p_scan.add_argument("--auditeur",        default="", metavar="NOM",
                        help="Nom de l'auditeur pour le rapport")
    p_scan.add_argument("--no-report",       action="store_true",
                        help="Ne pas generer de rapport PDF")
    p_scan.add_argument("-v", "--verbose",   action="store_true",
                        help="Afficher le detail de chaque finding")

    # --- crack ---
    p_crack = sub.add_parser("crack", help="Cracker un mot de passe WPA2 via fichier .cap")
    p_crack.add_argument("-f", "--file",     required=True, metavar="FICHIER.cap",
                         help="Fichier de capture .cap / .pcap contenant le handshake")
    p_crack.add_argument("-w", "--wordlist", required=True, metavar="WORDLIST.txt",
                         help="Fichier wordlist (un mot de passe par ligne)")
    p_crack.add_argument("-o", "--output",   default="rapport_wifi_crack.pdf",
                         help="Fichier PDF de sortie (defaut: rapport_wifi_crack.pdf)")
    p_crack.add_argument("--auditeur",       default="", metavar="NOM",
                         help="Nom de l'auditeur pour le rapport")
    p_crack.add_argument("--no-report",      action="store_true",
                         help="Ne pas generer de rapport PDF")

    return parser


def main() -> int:
    print(BANNER)
    args = build_parser().parse_args()

    if args.command == "scan":
        return cmd_scan(args)
    elif args.command == "crack":
        return cmd_crack(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())