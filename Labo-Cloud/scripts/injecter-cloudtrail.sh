#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# injecter-cloudtrail.sh — Labs 1 et 2, surveillance infonuagique
#
# Convertit un export CloudTrail ({"Records": [...]}) au format produit par le
# module AWS de Wazuh (un objet JSON par ligne, enveloppé dans
# {"integration":"aws","aws":{...,"source":"cloudtrail"}}) et l'ajoute à la fin
# du fichier surveillé par l'agent Wazuh.
#
# Usage (depuis le dossier scripts) : sudo ./injecter-cloudtrail.sh ../donnees/borealis-cloudtrail.json
# -----------------------------------------------------------------------------
set -euo pipefail

SOURCE="${1:-}"
CIBLE="/var/log/lab-nuage/cloudtrail.json"
CONF="/var/ossec/etc/ossec.conf"

if [[ $EUID -ne 0 ]]; then
    echo "Ce script doit être exécuté avec sudo." >&2
    exit 1
fi

if [[ -z "$SOURCE" || ! -f "$SOURCE" ]]; then
    echo "Usage : sudo $0 <fichier-cloudtrail.json>" >&2
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "jq est requis : sudo apt install -y jq" >&2
    exit 1
fi

if ! grep -q "$CIBLE" "$CONF"; then
    echo "ERREUR : $CIBLE n'est pas déclaré dans $CONF." >&2
    echo "Fais d'abord l'étape 2.4 du Lab 1 (bloc <localfile>), puis redémarre l'agent." >&2
    exit 1
fi

mkdir -p "$(dirname "$CIBLE")"
touch "$CIBLE"

N=$(jq '.Records | length' "$SOURCE")
# Les champs à null sont retirés : le décodeur JSON de Wazuh les transforme en
# texte « null », ce qui crée des conflits de types dans l'indexeur (le même
# champ est un objet dans un événement et du texte dans un autre) et fait
# rejeter des événements sans avertissement.
jq -c '.Records[]
       | walk(if type == "object" then with_entries(select(.value != null)) else . end)
       | {integration: "aws", aws: (. + {source: "cloudtrail"})}' "$SOURCE" >> "$CIBLE"

echo "$N événements ajoutés à $CIBLE"
echo "Patientez environ une minute, puis cherchez-les dans le tableau de bord Wazuh."
