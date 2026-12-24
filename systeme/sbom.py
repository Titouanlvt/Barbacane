#!/usr/bin/env python3
"""Nomenclature (SBOM) CycloneDX 1.5 des composants Rust, d'après Cargo.lock. Usage : systeme/sbom.py > sbom.json"""
import json
import pathlib
import re
import tomllib

racine = pathlib.Path(__file__).resolve().parent.parent
paquets = tomllib.loads((racine / "Cargo.lock").read_text())["package"]
version = tomllib.loads((racine / "Cargo.toml").read_text())["workspace"]["package"]["version"]

composants = []
for p in paquets:
    c = {"type": "library", "name": p["name"], "version": p["version"], "bom-ref": f"{p['name']}@{p['version']}"}
    # Sans source : crate du dépôt (Barbacane, usbsas ou copie corrigée).
    if p.get("source", "").startswith("registry+"):
        c["purl"] = f"pkg:cargo/{p['name']}@{p['version']}"
    elif "source" in p:
        c["purl"] = f"pkg:cargo/{p['name']}@{p['version']}?vcs_url={re.sub(r'[?#].*', '', p['source'])}"
    if "checksum" in p:
        c["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
    composants.append(c)

versions = {}
for p in paquets:
    versions.setdefault(p["name"], []).append(p["version"])


def ref(d):
    nom, _, reste = d.partition(" ")
    return f"{nom}@{reste.split(' ')[0] if reste else versions[nom][0]}"


print(json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "metadata": {"component": {"type": "application", "name": "barbacane", "version": version, "bom-ref": "barbacane"}},
    "components": composants,
    "dependencies": [{"ref": f"{p['name']}@{p['version']}", "dependsOn": sorted(map(ref, p.get("dependencies", [])))}
                     for p in paquets],
}, ensure_ascii=False, indent=1))
