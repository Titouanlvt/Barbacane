#!/usr/bin/env python3
"""Assemble les images d'`objets3d.py` en bandes PNG pour la borne, et met à jour `3d/sequences.json`.

Usage : python3 bandes3d.py <dossier des images>
Réduit chaque image de moitié, efface l'ombre avant le bord du cadre affiché (la borne rogne les
images de clé et de disque), puis réduit la bande à 256 couleurs (paquet Python `imagequant`).
"""
import json
import pathlib
import sys

import imagequant
import numpy as np
from PIL import Image

SORTIE = pathlib.Path(__file__).resolve().parent.parent / "3d"
# lignes visibles à l'écran (dessin.rs) : l'ombre doit s'éteindre dedans
VISIBLE = {"cle": (70, 170), "cle-destination": (70, 170), "cle-blanche": (70, 170), "disque": (60, 194)}
# pendant le pivot, la borne affiche les lignes 52 à 178
PIVOT = (52, 178)


def lisse(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def preparer(f, nom, derniere):
    im = Image.open(f).convert("RGBA")
    im = im.resize((im.width // 2, im.height // 2), Image.LANCZOS)
    if nom == "fichier":
        return im
    a = np.asarray(im).astype(float)
    h, l = a.shape[:2]
    haut, bas = VISIBLE.get(nom, (0, h)) if derniere or nom == "disque" else PIVOT if nom.startswith("cle") else (0, h)
    y, x = np.mgrid[0:h, 0:l]
    marge = min(l, h) * 0.12
    bord = lisse(np.minimum(x, l - 1 - x) / marge) * lisse((y - haut) / marge) * lisse((bas - 1 - y) / marge)
    alpha = a[..., 3] / 255
    ombre = 1 - np.clip((alpha - 0.8) / 0.18, 0, 1)  # 1 : ombre, 0 : objet
    a[..., 3] = 255 * (ombre * np.clip((alpha - 0.05) / 0.95, 0, 1) * bord + (1 - ombre) * alpha)
    a[a[..., 3] < 1] = 0
    return Image.fromarray(a.round().astype("uint8"))


def main():
    images = pathlib.Path(sys.argv[1])
    index = json.loads((SORTIE / "sequences.json").read_text(encoding="utf-8"))
    for nom, s in index["sequences"].items():
        for theme in ("jour", "nuit"):
            fichiers = sorted(images.glob(f"{nom}-{theme}-[0-9][0-9][0-9].png"))
            assert len(fichiers) == s["images"], f"{nom}-{theme} : {len(fichiers)} images"
            vues = [preparer(f, nom, i == len(fichiers) - 1) for i, f in enumerate(fichiers)]
            l, h = vues[0].size
            assert (l, h) == (s.get("largeur", index["cote"]), s.get("hauteur", index["cote"])), nom
            bande = Image.new("RGBA", (l * len(vues), h))
            for i, v in enumerate(vues):
                bande.paste(v, (i * l, 0))
            chemin = SORTIE / f"{nom}-{theme}.png"
            imagequant.quantize_pil_image(bande, dithering_level=0.6, max_colors=256).save(chemin, optimize=True)
            s["poids"][theme] = chemin.stat().st_size
            print(f"{chemin.name:32} {len(vues):3} images  {chemin.stat().st_size // 1024:4} Kio")
    (SORTIE / "sequences.json").write_text(json.dumps(index, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
