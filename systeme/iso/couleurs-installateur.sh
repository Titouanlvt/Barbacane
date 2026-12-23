# shellcheck shell=bash
# Couleurs de l'installateur, au style de l'Atelier (noir, jaune, fenêtre claire).
# Lu par build-iso.sh et build-iso-serveur.sh.
#
# L'installateur Debian impose sa palette (fond bleu, boutons rouges) et ignore
# NEWT_COLORS. On change donc les 16 couleurs de la console, au démarrage :
#   1 rouge -> laiton         titres, bouton choisi, barre de progression
#   4 bleu  -> noir           fond, ligne choisie, champs
#   7 gris  -> gris clair     fenêtres
#   15 blanc -> jaune         aide en bas de l'écran
# fb=false : sans le terminal graphique de Debian (bterm), qui a ses propres couleurs.
# À placer avant « --- » : le système installé garde ses couleurs.
# shellcheck disable=SC2034 # utilisée par les scripts qui lisent ce fichier
COULEURS_INSTALLATEUR="fb=false vt.default_red=0,138,0,170,0,170,0,236,85,255,85,255,85,255,85,255 vt.default_grn=0,100,170,85,0,0,170,232,85,85,255,255,85,85,255,204 vt.default_blu=0,32,0,0,0,170,170,224,85,85,85,85,255,255,255,0"
