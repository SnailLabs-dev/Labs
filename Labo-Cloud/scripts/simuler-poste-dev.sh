#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# simuler-poste-dev.sh — Lab 2, partie C
#
# Reproduit ce que J. Tremblay a fait sur son poste : configurer l'AWS CLI avec
# sa clé d'accès. Le fichier ~/.aws/credentials est d'abord créé vide, puis
# modifié, pour que la surveillance de l'intégrité des fichiers (FIM) de Wazuh
# produise une alerte de modification avec le contenu ajouté.
#
# TOUTES LES VALEURS SONT FICTIVES (la clé secrète est l'exemple de la
# documentation AWS).
#
# Usage : ./simuler-poste-dev.sh      (SANS sudo)
# -----------------------------------------------------------------------------
set -euo pipefail

if [[ $EUID -eq 0 ]]; then
    echo "N'utilisez pas sudo : exécutez ce script avec votre compte habituel." >&2
    exit 1
fi

mkdir -p "$HOME/.aws"

cat > "$HOME/.aws/config" <<'EOF'
[default]
region = ca-central-1
output = json
EOF

printf '[default]\n' > "$HOME/.aws/credentials"
echo "[1/2] $HOME/.aws/credentials créé (sans clé). Attente de 15 secondes..."
sleep 15

cat >> "$HOME/.aws/credentials" <<'EOF'
aws_access_key_id = AKIA4QZ7JT3MBX9KL2PD
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
EOF

echo "[2/2] Clé d'accès ajoutée à $HOME/.aws/credentials."
echo "Cherchez maintenant les alertes FIM (rule.groups: syscheck) dans Wazuh."
