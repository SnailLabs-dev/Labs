# Surveillance d'environnements infonuagiques

Ce module fait suite aux modules sur la surveillance réseau (Security Onion, Suricata, Zeek) et sur les agents installés sur les hôtes (Elastic Agent, Wazuh). Il répond à une question : **en passant au nuage, qu'est-ce qui reste, qu'est-ce qui disparaît et qu'est-ce qui apparaît ?**

| Dossier | Contenu | Durée |
|---|---|---|
| [`lab1-chasse-cloudtrail/`](lab1-chasse-cloudtrail/) | Lab 1 : faire entrer CloudTrail dans Wazuh (archivage) et chasser dans Discover | ~1 h 50 |
| [`lab2-wazuh-nuage/`](lab2-wazuh-nuage/) | Lab 2 : comparer alertes et archives, écrire des règles et corréler un événement sur un poste avec un événement infonuagique | ~1 h 40 |
| [`scripts/`](scripts/) | `injecter-cloudtrail.sh` (Labs 1 et 2) et `simuler-poste-dev.sh` (Lab 2) | |
| [`donnees/`](donnees/) | `borealis-cloudtrail.json` : export CloudTrail de l'incident (utilisé dans les deux labs) | |

## Mise en situation (commune aux deux labs)

**Boréalis Techno** est une PME de Gatineau qui héberge son application de commandes et son système de paie dans AWS (région `ca-central-1`, Canada).

Le matin du 25 novembre 2026, l'administratrice infonuagique, S. Lavoie, constate que la piste CloudTrail principale (`borealis-trail-principal`) ne journalise plus rien. On vous confie l'export des journaux CloudTrail, du 24 novembre 13 h (UTC) jusqu'à l'arrêt de la piste.

Ce que l'on sait de l'environnement normal de Boréalis :

| Élément | Valeur |
|---|---|
| Compte AWS | `111122223333` |
| Réseau du bureau (incluant l'exécuteur CI) | `192.0.2.0/24` |
| Réseau privé dans AWS (VPC) | `10.20.0.0/16` |
| Région utilisée | `ca-central-1` seulement |
| Employés ayant accès à AWS | S. Lavoie (`slavoie`, admin), M. Gagnon (`mgagnon`, dév.), J. Tremblay (`jtremblay`, dév.) |
| Comptes techniques | `ci-runner` (déploiements GitHub), rôle `ci-deployer`, rôle `paie-app-role` (instance EC2 du système de paie) |
| Compartiment S3 sensible | `borealis-paie` (journalisation des *data events* activée) |

> ⚠️ **Toutes les données sont fictives.** Le numéro de compte et les adresses IP proviennent des plages réservées à la documentation (RFC 5737), et les clés d'accès sont inventées.

## Rappel : heure des journaux

CloudTrail donne l'heure en **UTC** (`eventTime`). En novembre, Gatineau est à **UTC−5**.
