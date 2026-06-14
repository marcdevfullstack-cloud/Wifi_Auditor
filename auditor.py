"""
Evaluation de la securite de chaque reseau WiFi detecte.
Attribue un niveau de risque et des recommandations.
"""

import re
from dataclasses import dataclass, field
from scanner import WifiNetwork


# SSIDs par defaut des operateurs / routeurs — souvent avec mot de passe previsible
DEFAULT_SSID_PATTERNS = [
    # Operateurs francais
    r"^Livebox[-_]",
    r"^SFR[-_]",
    r"^BBOX[-_]",
    r"^Freebox[-_]",
    r"^Orange[-_]",
    r"^NordNet[-_]",
    r"^Bouygues[-_]",
    r"^RED[-_]WiFi",
    r"^numericable[-_]",
    r"^Bbox[-_]",
    # Marques de routeurs
    r"^TP[-_]?Link[-_]",
    r"^NETGEAR",
    r"^D[-_]?Link[-_]",
    r"^Linksys",
    r"^ASUS[-_]",
    r"^Huawei[-_]",
    r"^ZTE[-_]",
    r"^Xiaomi[-_]",
    r"^Tenda[-_]",
    r"^Archer[-_]",
    r"^dlink[-_]",
    r"^FRITZ!Box",
    r"^speedtouch",
    r"^Thomson",
    r"^AndroidAP",
    r"^iPhone",
    r"^Galaxy",
    r"^Redmi",
]

# Chiffrements consideres comme critiques
BROKEN_ENC = {"WEP", "Aucun", "None"}

# Chiffrements deprecies
DEPRECATED_AUTH = {"WPA-Personal"}

@dataclass
class Finding:
    titre: str
    description: str
    niveau: str           # CRITIQUE, ELEVE, MOYEN, FAIBLE, INFO
    recommandation: str


@dataclass
class NetworkAudit:
    network: WifiNetwork
    findings: list[Finding] = field(default_factory=list)
    score: int = 100      # 100 = securite maximale, diminue a chaque finding

    @property
    def niveau_global(self) -> str:
        niveaux = [f.niveau for f in self.findings]
        for n in ("CRITIQUE", "ELEVE", "MOYEN", "FAIBLE"):
            if n in niveaux:
                return n
        return "OK"


def _is_default_ssid(ssid: str) -> bool:
    for pattern in DEFAULT_SSID_PATTERNS:
        if re.match(pattern, ssid, re.IGNORECASE):
            return True
    return False


def audit_network(net: WifiNetwork) -> NetworkAudit:
    audit = NetworkAudit(network=net)

    # 1. Reseau ouvert (aucun chiffrement)
    if net.auth == "Open" or net.encryption in ("Aucun", "None", ""):
        audit.findings.append(Finding(
            titre="Reseau ouvert - aucun chiffrement",
            description=(
                f"Le reseau '{net.ssid}' ne requiert aucune authentification. "
                "Tout le trafic transite en clair et n'importe qui peut s'y connecter."
            ),
            niveau="CRITIQUE",
            recommandation=(
                "Activer WPA2-Personal au minimum (cle de 12+ caracteres), "
                "de preference WPA3 si le routeur le supporte."
            ),
        ))
        audit.score -= 60

    # 2. Chiffrement WEP (casse depuis 2001)
    elif net.encryption == "WEP" or net.auth == "WEP":
        audit.findings.append(Finding(
            titre="Chiffrement WEP - completement casse",
            description=(
                f"'{net.ssid}' utilise WEP, un protocole de chiffrement obsolete "
                "qui peut etre casse en quelques minutes avec des outils publics."
            ),
            niveau="CRITIQUE",
            recommandation=(
                "Remplacer immediatement par WPA2-AES (CCMP) ou WPA3. "
                "Mettre a jour le firmware du routeur ou le remplacer s'il ne supporte pas WPA2."
            ),
        ))
        audit.score -= 55

    # 3. WPA-Personal avec TKIP (deconseille)
    elif net.auth == "WPA-Personal":
        audit.findings.append(Finding(
            titre="WPA-TKIP deconseille",
            description=(
                f"'{net.ssid}' utilise WPA-TKIP, un protocole depasse et vulnerable "
                "a plusieurs attaques connues (TKIP MIC attack, Beck-Tews)."
            ),
            niveau="ELEVE",
            recommandation=(
                "Migrer vers WPA2-AES (CCMP) dans les parametres du routeur. "
                "TKIP ne doit plus etre utilise en 2024."
            ),
        ))
        audit.score -= 35

    # 4. WPA2 avec TKIP (mixte)
    elif net.auth == "WPA2-Personal" and "TKIP" in net.encryption:
        audit.findings.append(Finding(
            titre="WPA2 avec TKIP - configuration mixte risquee",
            description=(
                f"'{net.ssid}' est en WPA2 mais utilise TKIP au lieu de CCMP/AES. "
                "Ce mode mixte est vulnerable et reduit la securite au niveau WPA1."
            ),
            niveau="MOYEN",
            recommandation=(
                "Dans les parametres du routeur, forcer le chiffrement CCMP (AES) uniquement. "
                "Desactiver le mode mixte WPA/WPA2."
            ),
        ))
        audit.score -= 20

    # 5. Signal fort = facilement accessible depuis l'exterieur
    if net.signal >= 80 and net.auth not in ("WPA3",):
        audit.findings.append(Finding(
            titre="Signal tres fort - visible au-dela du perimetre",
            description=(
                f"Signal a {net.signal}% : le reseau '{net.ssid}' est probablement "
                "accessible depuis la voie publique ou les batiments voisins."
            ),
            niveau="INFO",
            recommandation=(
                "Reduire la puissance d'emission du routeur si possible. "
                "Placer le routeur au centre du batiment pour limiter la portee externe."
            ),
        ))
        audit.score -= 5

    # 6. SSID par defaut
    if _is_default_ssid(net.ssid):
        audit.findings.append(Finding(
            titre="SSID par defaut - mot de passe potentiellement previsible",
            description=(
                f"'{net.ssid}' correspond au format SSID par defaut d'un operateur "
                "ou constructeur. Ces reseaux ont souvent des mots de passe derivs "
                "du BSSID ou de la cle imprimee sur le routeur, deductibles par calcul."
            ),
            niveau="MOYEN",
            recommandation=(
                "Changer le SSID et le mot de passe par defaut. "
                "Utiliser un mot de passe aleatoire de 16+ caracteres."
            ),
        ))
        audit.score -= 15

    # 7. Aucun finding = reseau OK
    if not audit.findings:
        audit.findings.append(Finding(
            titre="Configuration acceptable",
            description=(
                f"'{net.ssid}' utilise {net.auth} avec chiffrement {net.encryption}. "
                "Aucune vulnerabilite majeure detectee par analyse passive."
            ),
            niveau="OK",
            recommandation=(
                "Verifier regulierement les mises a jour du firmware. "
                "Privilegier WPA3 si le materiel le permet."
            ),
        ))

    audit.score = max(0, audit.score)
    return audit


def audit_all(networks: list[WifiNetwork]) -> list[NetworkAudit]:
    return [audit_network(n) for n in networks]