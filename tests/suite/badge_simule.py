"""Badges simulés, dans le conteneur de tests/suite/badge.sh : vrai pcscd (lecteur vpcd), vrais
barbacane-badge et barbacane-admind, vraies unités systemd."""

import json
import socket
import struct
import subprocess
import sys
import threading
import time

ATR = bytes.fromhex("3b8f8001804f0ca000000306030001000000006a")
ko = 0


def verifier(nom, vrai, detail=""):
    global ko
    print("OK   " if vrai else "ÉCHEC", nom, "" if vrai else detail, flush=True)
    ko |= not vrai


def admin(req):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(60)
    s.connect("/run/barbacane/admin.sock")
    s.sendall(json.dumps(req).encode() + b"\n")
    return json.loads(s.makefile().readline())


class Badge:
    """Carte posée tant que l'objet existe. `reponse(n)` : réponse à la n-ième lecture (None : silence)."""

    def __init__(self, reponse):
        self.reponse, self.lectures = reponse, 0
        for _ in range(50):
            try:
                self.s = socket.create_connection(("127.0.0.1", 35963), 1)
                break
            except OSError:
                time.sleep(0.2)
        self.s.settimeout(None)
        threading.Thread(target=self.servir, daemon=True).start()

    def lire(self, n):
        o = b""
        while len(o) < n:
            m = self.s.recv(n - len(o))
            if not m:
                raise OSError
            o += m
        return o

    def servir(self):
        try:
            while True:
                m = self.lire(struct.unpack(">H", self.lire(2))[0])
                if len(m) == 1:
                    if m[0] == 4:
                        self.s.sendall(struct.pack(">H", len(ATR)) + ATR)
                    continue
                self.lectures += 1
                r = self.reponse(self.lectures)
                if r is None:
                    continue
                self.s.sendall(struct.pack(">H", len(r)) + r)
        except OSError:
            pass

    def retirer(self):
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()
        time.sleep(1.5)


def fixe(numero):
    r = bytes.fromhex(numero) + b"\x90\x00"
    return lambda n: r


def lu(attendu, delai=12):
    """Interroge admind comme l'écran, jusqu'à la réponse attendue."""
    fin = time.time() + delai
    while True:
        r = admin({"op": "badge_lu"})
        if attendu(r) or time.time() > fin:
            return r
        time.sleep(0.3)


def etats(*unites):
    return [
        subprocess.run(["systemctl", "is-active", u], capture_output=True, text=True).stdout.strip()
        for u in unites
    ]


UNITES = ("pcscd.socket", "pcscd.service", "barbacane-badge.service")
A, B = "04a1b2c3d4e5f6", "0a1b2c3d"

subprocess.run(["systemctl", "start", *UNITES], check=False)
verifier("décoché : aucun service, même demandé", "active" not in etats(*UNITES), etats(*UNITES))

jeton = admin({"op": "login", "pin": "246813"})["token"]


def geste(op, **k):
    return admin({"op": op, "token": jeton, **k})


for u in ("a.martin", "b.durand"):
    geste("utilisateur_ajouter", identifiant=u, pin="502817")
geste("set_identification", enabled=True)
r = geste("set_badge", enabled=True)
verifier("option cochée", "message" in r, r)
r = lu(lambda r: r["lecteur"])
verifier("lecteur vu", r["lecteur"], r)
verifier("services actifs", etats(*UNITES) == ["active"] * 3, etats(*UNITES))


def associer(identifiant, *badges):
    for b in badges:
        c = Badge(b)
        lu(lambda r: r["inconnu"] or r["identifiant"])
        r = geste("badge_associer", identifiant=identifiant)
        c.retirer()
        lu(lambda r: not r["inconnu"] and not r["identifiant"])
    return r


r = associer("a.martin", fixe(A), fixe(A))
verifier("badge associé après deux poses", r.get("associe") is True, r)
r = associer("b.durand", fixe(A))
verifier("badge déjà pris refusé", "déjà" in r.get("error", ""), r)
r = associer("b.durand", fixe("08010203"))
verifier("numéro tiré au hasard refusé", "change de numéro" in r.get("error", ""), r)
r = associer("b.durand", fixe("04010203"), fixe("04010204"))
verifier("numéro changeant refusé", "change de numéro" in r.get("error", ""), r)

c = Badge(fixe(A))
r = lu(lambda r: r["identifiant"])
verifier("badge connu : identifiant", r["identifiant"] == "a.martin", r)
r = admin({"op": "trace_debut", "id": "", "operation": "analyse"})
geste("logout")
r = admin({"op": "trace_debut", "id": "", "operation": "analyse"})
verifier("badge seul : aucun transfert", "aucun utilisateur" in r.get("error", ""), r)
c.retirer()
r = lu(lambda r: not r["identifiant"])
verifier("badge retiré : oublié", r["identifiant"] is None and not r["inconnu"], r)

c = Badge(fixe(B))
r = lu(lambda r: r["inconnu"])
verifier("badge inconnu", r["inconnu"] and r["identifiant"] is None, r)
c.retirer()

for nom, rep in {
    "refus de la carte": b"\x6a\x81",
    "réponse vide": b"\x90\x00",
    "réponse trop longue": b"A" * 250 + b"\x90\x00",
    "réponse énorme": b"A" * 60000,
    "un seul octet": b"\x90",
}.items():
    c = Badge(lambda n, rep=rep: rep)
    r = lu(lambda r: r["inconnu"])
    verifier(f"réponse anormale, {nom}", r["inconnu"] and r["identifiant"] is None, r)
    c.retirer()

# Retiré pendant la lecture
c = Badge(lambda n: c.s.close())
time.sleep(3)
c = Badge(fixe(A))
r = lu(lambda r: r["identifiant"])
verifier("badge retiré trop tôt, puis reposé", r["identifiant"] == "a.martin", r)
c.retirer()

# Carte muette : l'écran répond toujours, l'identifiant se tape
c = Badge(lambda n: None)
time.sleep(2)
t = time.time()
r = admin({"op": "badge_lu"})
verifier("carte muette : écran jamais bloqué", time.time() - t < 1, time.time() - t)
r = admin({"op": "utilisateur_verifier", "identifiant": "a.martin", "pin": "502817"})
verifier("carte muette : identifiant tapé accepté", r.get("decision") == "pin_a_changer", r)
c.retirer()

subprocess.run(["systemctl", "kill", "-s", "KILL", "pcscd.service"], check=True)
r = lu(lambda r: not r["lecteur"], 6)
verifier("pcscd tué : lecteur annoncé absent", not r["lecteur"], r)
lu(lambda r: r["lecteur"], 20)
c = Badge(fixe(A))
r = lu(lambda r: r["identifiant"], 20)
verifier("pcscd tué : lecture reprise seule", r["identifiant"] == "a.martin", r)
c.retirer()

LIRE = "from smartcard.System import readers; print(readers())"
for compte, permis in (("barbacane-kiosk", False), ("nobody", False), ("barbacane-badge", True)):
    p = subprocess.run(
        ["setpriv", "--reuid", compte, "--regid", "nogroup", "--clear-groups", "python3", "-c", LIRE],
        capture_output=True, text=True,
    )
    verifier(f"accès à pcscd, {compte} : {permis}", ("Virtual" in p.stdout) == permis, p.stdout + p.stderr)
    p = subprocess.run(
        ["setpriv", "--reuid", compte, "--regid", "nogroup", "--clear-groups", "bash", "-c",
         "pkcheck --action-id org.freedesktop.login1.power-off --process $$"], capture_output=True)
    verifier(f"polkit, éteindre refusé : {compte}", p.returncode == 1, p)
p = subprocess.run(
    ["setpriv", "--reuid", "barbacane-kiosk", "--regid", "nogroup", "--clear-groups", "python3", "-c",
     "import socket; socket.socket(socket.AF_UNIX).connect('/run/barbacane-badge/badge.sock')"],
    capture_output=True, text=True)
verifier("numéro du badge hors de portée de l'écran", "PermissionError" in p.stderr, p.stderr)

subprocess.run(["systemctl", "stop", "barbacane-badge.service"], check=True)
r = admin({"op": "badge_lu"})
verifier("service arrêté : lecteur absent, aucune erreur", r["lecteur"] is False, r)

jeton = admin({"op": "login", "pin": "246813"})["token"]
geste("set_badge", enabled=False)
verifier("option décochée : tout est arrêté", "active" not in etats(*UNITES), etats(*UNITES))
p = subprocess.run(["setpriv", "--reuid", "nobody", "--clear-groups", "python3", "-c", LIRE], capture_output=True, text=True)
verifier("option décochée : pcscd injoignable, pas relancé", "active" not in etats(*UNITES), etats(*UNITES))

journal = subprocess.run(["journalctl", "--no-pager"], capture_output=True, text=True).stdout.lower()
verifier("journal lisible", "badge associé à a.martin" in journal)
fuites = [n for n in (A, B, "502817") if n in journal or " ".join(n[i:i + 2] for i in range(0, len(n), 2)) in journal]
verifier("aucun numéro ni PIN au journal", not fuites, fuites)
sys.exit(ko)
