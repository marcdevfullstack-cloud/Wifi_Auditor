"""
Generateur de rapports PDF en francais pour le WiFi Auditor.
Deux types de rapports : audit (scan) et craquage (crack).
"""

from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

DARK     = colors.HexColor("#0D1B2A")
ACCENT   = colors.HexColor("#1B4F72")
LIGHT_BG = colors.HexColor("#F0F4F8")
BORDER   = colors.HexColor("#C8D6E5")
CODE_BG  = colors.HexColor("#EAECEE")

NIVEAU_COLORS = {
    "CRITIQUE": colors.HexColor("#C0392B"),
    "ELEVE":    colors.HexColor("#E67E22"),
    "MOYEN":    colors.HexColor("#D4AC0D"),
    "FAIBLE":   colors.HexColor("#27AE60"),
    "INFO":     colors.HexColor("#2980B9"),
    "OK":       colors.HexColor("#1ABC9C"),
}

AUTH_NIVEAU = {
    "Open":          "CRITIQUE",
    "WEP":           "CRITIQUE",
    "WPA-Personal":  "ELEVE",
    "WPA2-Personal": "OK",
    "WPA2-Enterprise": "OK",
    "WPA3":          "OK",
}


class PDFReporter:
    def __init__(self, output_path: str):
        self.output_path = output_path
        self._styles = getSampleStyleSheet()

    # ---------------------------------------------------------------- public

    def generate_audit(self, audits: list, auditeur: str = "") -> str:
        doc = self._doc()
        story = []
        s = self._make_styles()

        story += self._header("Rapport d'Audit WiFi", "Analyse de securite des reseaux sans fil", s)
        story += self._scan_info(len(audits), auditeur, s)
        story.append(Spacer(1, 0.25 * inch))

        # Resume global
        story.append(Paragraph("Resume executif", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.08 * inch))

        critiques = sum(1 for a in audits if a.niveau_global == "CRITIQUE")
        eleves    = sum(1 for a in audits if a.niveau_global == "ELEVE")
        moyens    = sum(1 for a in audits if a.niveau_global == "MOYEN")
        ok        = sum(1 for a in audits if a.niveau_global == "OK")

        resume_txt = (
            f"<b>{len(audits)} reseaux WiFi</b> ont ete detectes et analyses. "
            f"{critiques} presentent un risque <b>CRITIQUE</b>, "
            f"{eleves} un risque <b>ELEVE</b>, "
            f"{moyens} un risque <b>MOYEN</b> et "
            f"{ok} sont correctement configures."
        )
        story.append(Paragraph(resume_txt, s["body"]))
        story.append(Spacer(1, 0.12 * inch))

        # Tableau recapitulatif
        recap = [["SSID", "BSSID", "Chiffrement", "Signal", "Niveau"]]
        for audit in sorted(audits, key=lambda a: (
            {"CRITIQUE": 0, "ELEVE": 1, "MOYEN": 2, "FAIBLE": 3, "OK": 4, "INFO": 5}
            .get(a.niveau_global, 9)
        )):
            niveau = audit.niveau_global
            recap.append([
                audit.network.ssid or "<cache>",
                audit.network.bssid,
                f"{audit.network.auth} / {audit.network.encryption}",
                f"{audit.network.signal}%",
                niveau,
            ])

        t = Table(recap, colWidths=[1.5*inch, 1.4*inch, 1.8*inch, 0.6*inch, 0.8*inch])
        style = [
            ("BACKGROUND",    (0, 0), (-1, 0), DARK),
            ("TEXTCOLOR",     (0, 0), (-1, 0), colors.white),
            ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("PADDING",       (0, 0), (-1, -1), 5),
            ("GRID",          (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]
        for i, row in enumerate(recap[1:], 1):
            niv = row[4]
            c = NIVEAU_COLORS.get(niv, colors.black)
            style += [
                ("TEXTCOLOR", (4, i), (4, i), c),
                ("FONTNAME",  (4, i), (4, i), "Helvetica-Bold"),
            ]
        t.setStyle(TableStyle(style))
        story.append(t)
        story.append(Spacer(1, 0.3 * inch))

        # Detail par reseau
        story.append(Paragraph("Detail par reseau", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.1 * inch))

        for audit in audits:
            niveau = audit.niveau_global
            c = NIVEAU_COLORS.get(niveau, colors.black)
            net = audit.network

            titre_s = ParagraphStyle(
                f"NT_{net.bssid}", parent=self._styles["Heading3"],
                fontSize=10, textColor=c, spaceBefore=10, spaceAfter=3,
            )
            ssid_display = net.ssid if net.ssid else "<SSID cache>"
            story.append(Paragraph(f"{ssid_display}  [{niveau}]", titre_s))

            info = [
                ["BSSID",       net.bssid],
                ["Canal",       str(net.channel) if net.channel else "?"],
                ["Standard",    net.radio or "?"],
                ["Auth",        net.auth],
                ["Chiffrement", net.encryption],
                ["Signal",      f"{net.signal}%"],
            ]
            it = Table(info, colWidths=[1.2*inch, 5.3*inch])
            it.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
                ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME",   (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE",   (0, 0), (-1, -1), 8),
                ("PADDING",    (0, 0), (-1, -1), 4),
                ("GRID",       (0, 0), (-1, -1), 0.4, BORDER),
            ]))
            story.append(it)
            story.append(Spacer(1, 0.05 * inch))

            for finding in audit.findings:
                fc = NIVEAU_COLORS.get(finding.niveau, colors.black)
                finding_s = ParagraphStyle(
                    f"F_{finding.titre[:10]}", parent=s["body"],
                    textColor=fc, fontName="Helvetica-Bold", spaceAfter=2,
                )
                story.append(Paragraph(f"[{finding.niveau}] {finding.titre}", finding_s))
                story.append(Paragraph(finding.description, s["indent"]))
                story.append(Paragraph(
                    f"<b>Recommandation :</b> {finding.recommandation}", s["indent"]
                ))

            story.append(HRFlowable(width="100%", thickness=0.3,
                                    color=colors.HexColor("#DDDDDD")))

        story += self._footer(s)
        doc.build(story)
        return self.output_path

    def generate_crack(self, results: list, auditeur: str = "") -> str:
        doc = self._doc()
        story = []
        s = self._make_styles()

        story += self._header(
            "Rapport de Test WPA2", "Attaque par dictionnaire sur handshakes captures", s
        )
        story += self._scan_info(len(results), auditeur, s)
        story.append(Spacer(1, 0.25 * inch))

        found = [r for r in results if r.found]
        not_found = [r for r in results if not r.found]

        story.append(Paragraph("Resume executif", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.08 * inch))

        if found:
            story.append(Paragraph(
                f"<b>{len(found)} mot(s) de passe trouve(s)</b> sur {len(results)} "
                f"handshake(s) analyses. Ces reseaux sont vulnerables a une attaque "
                f"par dictionnaire et doivent imperativement changer leur mot de passe.",
                s["body"],
            ))
        else:
            story.append(Paragraph(
                f"Aucun mot de passe n'a ete trouve dans la wordlist utilisee sur "
                f"{len(results)} handshake(s) analyses. Cela ne garantit pas la securite "
                f"du reseau — essayer avec une wordlist plus large (ex: rockyou.txt).",
                s["body"],
            ))

        story.append(Spacer(1, 0.25 * inch))
        story.append(Paragraph("Resultats detailles", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.1 * inch))

        for r in results:
            hs = r.handshake
            niveau = "CRITIQUE" if r.found else "INFO"
            c = NIVEAU_COLORS.get(niveau, colors.black)

            titre_s = ParagraphStyle(
                f"CR_{hs.ap_mac}", parent=self._styles["Heading3"],
                fontSize=10, textColor=c, spaceBefore=10, spaceAfter=3,
            )
            story.append(Paragraph(
                f"{hs.ssid}  [{'MOT DE PASSE TROUVE' if r.found else 'NON TROUVE'}]",
                titre_s,
            ))

            info = [
                ["SSID",          hs.ssid],
                ["AP (BSSID)",    hs.ap_mac],
                ["Client",        hs.sta_mac],
                ["Tentatives",    f"{r.attempts:,}"],
                ["Duree",         f"{r.duration:.1f}s"],
                ["Vitesse",       f"{r.speed:.0f} mots/seconde"],
                ["Resultat",      f"MOT DE PASSE : {r.password}" if r.found else "Non trouve dans cette wordlist"],
            ]
            it = Table(info, colWidths=[1.4*inch, 5.1*inch])
            ts = TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
                ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME",   (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE",   (0, 0), (-1, -1), 9),
                ("PADDING",    (0, 0), (-1, -1), 5),
                ("GRID",       (0, 0), (-1, -1), 0.4, BORDER),
            ])
            if r.found:
                ts.add("BACKGROUND", (1, 6), (1, 6), colors.HexColor("#FADBD8"))
                ts.add("TEXTCOLOR",  (1, 6), (1, 6), colors.HexColor("#C0392B"))
                ts.add("FONTNAME",   (1, 6), (1, 6), "Helvetica-Bold")
            it.setStyle(ts)
            story.append(it)
            story.append(Spacer(1, 0.08 * inch))

            if r.found:
                story.append(Paragraph(
                    "<b>Action requise :</b> Changer immediatement le mot de passe WiFi. "
                    "Utiliser 16+ caracteres aleatoires (majuscules, minuscules, chiffres, symboles). "
                    "Privilegier WPA3 si le routeur le supporte.",
                    s["indent"],
                ))
            story.append(HRFlowable(width="100%", thickness=0.3,
                                    color=colors.HexColor("#DDDDDD")))

        story += self._footer(s)
        doc.build(story)
        return self.output_path

    # ---------------------------------------------------------------- helpers

    def _doc(self):
        return SimpleDocTemplate(
            self.output_path, pagesize=A4,
            rightMargin=0.75*inch, leftMargin=0.75*inch,
            topMargin=inch, bottomMargin=inch,
        )

    def _make_styles(self) -> dict:
        p = self._styles
        return {
            "title":  ParagraphStyle("WTitle", parent=p["Title"],
                                     fontSize=22, textColor=DARK, spaceAfter=4),
            "sub":    ParagraphStyle("WSub", parent=p["Normal"],
                                     fontSize=10, textColor=colors.HexColor("#555"),
                                     alignment=TA_CENTER, spaceAfter=14),
            "section":ParagraphStyle("WSection", parent=p["Heading2"],
                                     fontSize=12, textColor=DARK,
                                     spaceBefore=16, spaceAfter=5),
            "body":   ParagraphStyle("WBody", parent=p["Normal"],
                                     fontSize=9, spaceAfter=5, leading=14),
            "indent": ParagraphStyle("WIndent", parent=p["Normal"],
                                     fontSize=9, leftIndent=16, spaceAfter=6, leading=13),
            "footer": ParagraphStyle("WFooter", parent=p["Normal"],
                                     fontSize=7, textColor=colors.HexColor("#999"),
                                     alignment=TA_CENTER),
        }

    def _header(self, titre: str, sous_titre: str, s: dict) -> list:
        return [
            Paragraph(titre, s["title"]),
            Paragraph(sous_titre, s["sub"]),
            HRFlowable(width="100%", thickness=2, color=DARK),
            Spacer(1, 0.2 * inch),
        ]

    def _scan_info(self, nb: int, auditeur: str, s: dict) -> list:
        data = [
            ["Date du rapport", datetime.now().strftime("%d/%m/%Y a %H:%M:%S")],
            ["Elements analyses", str(nb)],
        ]
        if auditeur:
            data.append(["Auditeur", auditeur])
        t = Table(data, colWidths=[1.8*inch, 4.8*inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1), DARK),
            ("TEXTCOLOR",     (0, 0), (0, -1), colors.white),
            ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME",      (1, 0), (1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("PADDING",       (0, 0), (-1, -1), 6),
            ("GRID",          (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS",(0, 0), (-1, -1), [None, LIGHT_BG]),
        ]))
        return [t]

    def _footer(self, s: dict) -> list:
        return [
            Spacer(1, 0.3 * inch),
            HRFlowable(width="100%", thickness=1.5, color=DARK),
            Spacer(1, 0.08 * inch),
            Paragraph(
                f"Rapport genere par WiFi Auditor - Usage autorise sur vos infrastructures uniquement - "
                f"{datetime.now().strftime('%d/%m/%Y a %H:%M:%S')}",
                s["footer"],
            ),
        ]