# Lab 1 — Nuage : chasse dans les journaux AWS CloudTrail avec Wazuh

> **Objectif :** faire entrer le journal d'audit d'un fournisseur infonuagique (AWS CloudTrail) dans Wazuh, puis l'explorer comme un analyste SOC, avec des filtres et des colonnes. Le but est d'établir ce qui est normal dans un compte AWS et de reconstituer une compromission.

> **Bonne nouvelle :** aucun compte AWS n'est nécessaire, et **toutes les données sont fictives**. Le lab se fait dans le **même environnement que le lab Agents 2 (Wazuh)** : l'agent `ubuntu-lab` doit être actif et le mot de passe `admin` du tableau de bord doit déjà avoir été changé.

---

## 0. Mise en situation

**Boréalis Techno** est une PME de Gatineau qui développe une application de commandes en ligne. Elle héberge cette application et son système de paie dans AWS, dans la région `ca-central-1` (Canada).

Le matin du **mercredi 25 novembre 2026**, l'administratrice infonuagique, S. Lavoie, constate que la piste CloudTrail principale (`borealis-trail-principal`) ne journalise plus rien depuis la nuit. Personne dans l'équipe ne dit l'avoir arrêtée.

Tu es analyste au SOC qui surveille Boréalis. On te remet l'**export des journaux CloudTrail**, du 24 novembre 13 h (UTC) jusqu'à l'arrêt de la piste. Tu vas le charger dans ton SIEM pour comprendre **ce qui s'est passé**, **qui** l'a fait, **comment**, et **ce qui a été touché**.

Voici ce que l'on sait de l'environnement **normal** de Boréalis :

| Élément | Valeur |
|---|---|
| Compte AWS | `111122223333` |
| Réseau du bureau (incluant l'exécuteur de déploiement) | `192.0.2.0/24` |
| Réseau privé dans AWS (VPC) | `10.20.0.0/16` |
| Région utilisée | `ca-central-1` **seulement** |
| Employés ayant accès à AWS | S. Lavoie (`slavoie`, administratrice), M. Gagnon (`mgagnon`, développeur), J. Tremblay (`jtremblay`, développeur) |
| Comptes techniques | `ci-runner` : utilisateur qui lance les déploiements GitHub depuis le bureau. `ci-deployer` : rôle qu'il endosse pour déployer. `paie-app-role` : rôle de l'instance EC2 du système de paie. |
| Compartiment S3 sensible | `borealis-paie` (registres de paie, données RH). Les événements de **données** (lectures et écritures de fichiers) sont journalisés pour ce compartiment seulement. |

---

## 1. Ce qu'il faut savoir avant de commencer

### 1.1 CloudTrail en bref

Dans AWS, toute action, qu'elle soit faite dans la console Web, en ligne de commande ou par un script, est un **appel à l'API** du fournisseur. CloudTrail enregistre ces appels. Pour le nuage, c'est la source de vérité, comme le pcap l'était pour le réseau.

- **Événements de gestion** (`Management`) : créer, modifier, supprimer, se connecter. Journalisés par défaut.
- **Événements de données** (`Data`) : lire ou écrire un fichier (un « objet ») dans S3. Pas journalisés par défaut ; ici, seulement pour `borealis-paie`.
- Les heures (`eventTime`) sont en **UTC**. En novembre, Gatineau est à **UTC−5** : `2026-11-24T15:00:00Z` = 10 h 00 à Gatineau.

### 1.2 Anatomie d'un événement

Dans Wazuh, chaque champ CloudTrail est **préfixé de `data.aws.`** : `eventName` devient `data.aws.eventName`, `userIdentity.userName` devient `data.aws.userIdentity.userName`, etc.

| Champ (dans Wazuh) | Ce qu'il indique | Exemple |
|---|---|---|
| `data.aws.eventTime` | **Quand** (UTC) | `2026-11-24T14:15:09Z` |
| `data.aws.eventSource` | **Quel service** AWS est appelé | `iam.amazonaws.com` |
| `data.aws.eventName` | **Quelle action** | `ListUsers` |
| `data.aws.awsRegion` | **Où** (la région) | `ca-central-1` |
| `data.aws.sourceIPAddress` | **D'où** vient l'appel | `192.0.2.10` |
| `data.aws.userAgent` | **Avec quel outil** (navigateur, AWS CLI, script) | `aws-cli/2.22.35 …` |
| `data.aws.userIdentity.*` | **Qui** : type, arn, userName, accessKeyId | `slavoie` |
| `data.aws.errorCode` | **Échec**. Absent = l'appel a réussi. | `AccessDenied` |
| `data.aws.requestParameters.*` | Les paramètres de la demande | `bucketName, key…` |
| `data.aws.responseElements.*` | La réponse d'AWS | `ConsoleLogin: Success` |
| `data.aws.additionalEventData.*` | Détails : AMF utilisée, octets transférés… | `bytesTransferredOut` |
| `data.aws.eventCategory` | Management ou Data | `Data` |

### 1.3 Petit lexique AWS

| Terme | Signification |
|---|---|
| Utilisateur IAM (`IAMUser`) | Compte permanent d'une personne ou d'un système. |
| Rôle (`AssumedRole`) | Identité **temporaire** qu'un utilisateur, un service ou une machine « endosse ». Son ARN contient `assumed-role/<rôle>/<session>`. |
| Clé `AKIA…` | Clé d'accès **de longue durée** d'un utilisateur IAM, utilisée par l'AWS CLI. Volée, elle fonctionne **de n'importe où** jusqu'à ce qu'on la désactive. |
| Clé `ASIA…` | Clé **temporaire** (session de console, rôle). Elle expire d'elle-même. |
| ARN | Identifiant unique d'une ressource AWS, par exemple `arn:aws:iam::111122223333:user/slavoie`. |
| Région | Emplacement géographique des ressources. `ca-central-1` = Canada (Centre). |
| S3, compartiment, objet | Service de stockage. Un **compartiment** (_bucket_) contient des fichiers appelés **objets**. |
| EC2, Lambda | Machines virtuelles ; fonctions « sans serveur ». |
| AWS CLI, Boto3 | Outil en ligne de commande ; bibliothèque Python. Les deux appellent l'API d'AWS. |

---

## 2. Préparation (30 min)

| VM | Rôle dans ce lab | Adresse IP |
|---|---|---|
| Wazuh | Serveur : tu y actives l'archivage (en SSH depuis Kali) | 10.0.0.2 |
| Ubuntu | Poste supervisé (agent `ubuntu-lab`) : il lit le fichier CloudTrail et l'envoie au serveur | 10.0.0.3 |
| Kali | Poste de l'analyste : tableau de bord Wazuh et session SSH vers le serveur | 10.0.0.5 |
| Windows 11 | Non utilisé dans ce lab | 10.0.0.4 |

### 2.1 Pourquoi activer l'archivage ?

Par défaut, Wazuh ne **conserve** que les événements qui déclenchent une **alerte** (niveau 3 et plus). Tout le reste est analysé, puis oublié. Pour **chasser**, c'est-à-dire chercher librement dans tous les événements, il faut les **archiver** et les rendre consultables dans le tableau de bord (index `wazuh-archives-*`). En entreprise, c'est un choix qui a un coût en stockage. On y reviendra au Lab 2.

### 2.2 Activer l'archivage (serveur Wazuh)

Depuis Kali, connecte-toi en SSH au serveur Wazuh (10.0.0.2) avec les identifiants par défaut des VM du cyber range.

**Étape 1.** Dans la configuration du gestionnaire, trouve la ligne `<logall_json>no</logall_json>` (dans le bloc `<global>`, tout en haut) et remplace `no` par `yes` :

```
sudo nano /var/ossec/etc/ossec.conf
```

```
<logall_json>yes</logall_json>
```

**Étape 2.** Dans la configuration de Filebeat (l'outil qui envoie les événements vers l'indexeur), passe `archives` de `false` à `true` :

```
sudo nano /etc/filebeat/filebeat.yml
```

```
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: true
```

**Étape 3.** Redémarre les deux services :

```
sudo systemctl restart wazuh-manager
sudo systemctl restart filebeat
```

### 2.3 Créer la vue des archives (tableau de bord, Kali)

Attends une ou deux minutes que les premiers événements soient archivés, puis, dans le tableau de bord (`https://10.0.0.2`) :

1. Menu ☰ → **Dashboard management** → **Dashboards management** → **Index patterns** → **Create index pattern**.
2. **Index pattern name :** `wazuh-archives-*`
3. **Time field :** `timestamp` (et **pas** `@timestamp`).
4. Clique sur **Create index pattern**.

> ⚠️ Si Wazuh refuse de créer la vue parce qu'aucun index ne correspond, l'archivage n'a pas encore reçu d'événements. Attends une minute de plus et vérifie l'étape 2.2 (les deux services ont-ils bien redémarré ?).

### 2.4 Faire lire le fichier CloudTrail par l'agent (Ubuntu)

Récupère les fichiers du lab :

```
cd ~ && git clone https://github.com/SnailLabs-dev/Labs.git 2>/dev/null || (cd ~/Labs && git pull)
cd ~/Labs/Labo-Cloud/scripts
chmod +x *.sh
which jq || sudo apt install -y jq
```

Crée le fichier que l'agent va surveiller. **L'agent ne lit que les lignes ajoutées après son démarrage** : le fichier doit exister avant le redémarrage.

```
sudo mkdir -p /var/log/lab-nuage
sudo touch /var/log/lab-nuage/cloudtrail.json
sudo nano /var/ossec/etc/ossec.conf
```

Ajoute ce bloc juste avant la **dernière** ligne `</ossec_config>`, puis redémarre l'agent :

```
<localfile>
  <log_format>json</log_format>
  <location>/var/log/lab-nuage/cloudtrail.json</location>
</localfile>
```

```
sudo systemctl restart wazuh-agent
```

Enfin, injecte l'export de Boréalis. Le script convertit chaque événement au format du module AWS de Wazuh et l'ajoute au fichier surveillé :

```
sudo ./injecter-cloudtrail.sh ../donnees/borealis-cloudtrail.json
```

### 2.5 Ouvrir les archives dans Discover (Kali)

1. Menu ☰ → **Explore** → **Discover**.
2. En haut à gauche, choisis la vue **wazuh-archives-***.
3. Règle la plage de temps sur **Last 24 hours**.
4. Dans la barre de recherche, tape `data.integration: aws` et appuie sur Entrée.

Tu ne vois maintenant que les événements CloudTrail. Sans ce filtre, tu verrais **tout** ce que Wazuh a reçu de tes agents (journaux système, Windows…), ce qui est justement le rôle des archives.

> ℹ️ **Garde toujours `data.integration: aws` dans ta requête** et ajoute tes conditions avec `and`. Exemple : `data.integration: aws and data.aws.eventName: ListUsers`.

### 2.6 Aide-mémoire Discover

La barre de recherche utilise le langage **DQL**.

| Besoin | Requête DQL |
|---|---|
| Valeur exacte | `data.aws.eventName: ListUsers` |
| Le champ existe (n'importe quelle valeur) | `data.aws.errorCode: *` |
| Commence par… (joker) | `data.aws.sourceIPAddress: 192.0.2.*` |
| Plusieurs valeurs possibles | `data.aws.eventName: (CreateUser or CreateAccessKey)` |
| Exclure | `not data.aws.eventName: UpdateInstanceInformation` |
| Combiner | `data.integration: aws and data.aws.userIdentity.userName: jtremblay` |

| Besoin | Comment faire |
|---|---|
| Voir les valeurs les plus fréquentes d'un champ | Dans la colonne de gauche, clique sur le nom du champ : Discover affiche ses **5 valeurs les plus fréquentes** sur les résultats chargés. |
| Compter toutes les valeurs d'un champ | Sous les 5 valeurs, clique sur **Visualize** : un graphique à barres affiche jusqu'à 20 valeurs. Survole une barre pour voir le nombre exact. |
| Filtrer sur une valeur en un clic | À côté d'une valeur, clique sur la **loupe ➕** (inclure) ou **➖** (exclure). |
| Afficher un champ en colonne | Survole le nom du champ dans la colonne de gauche et clique sur **Add** (➕). |
| Trier une colonne | Survole l'en-tête de la colonne et clique sur la flèche de tri. |
| Voir un événement complet | Clique sur la flèche à gauche d'une ligne, puis sur l'onglet **JSON**. |
| Nombre de résultats | Il s'affiche en haut de la liste (_hits_). |

> ⚠️ **Attention à l'heure.** La colonne `timestamp` de Wazuh est l'heure à laquelle **Wazuh a reçu** l'événement (aujourd'hui), pas l'heure où il s'est produit chez AWS. Pour toute chronologie, ajoute la colonne **`data.aws.eventTime`** et **trie sur elle**.

---

## 3. Partie A — Anatomie d'un événement (10 min)

> ❓ **A1.** Combien d'événements CloudTrail trouves-tu dans les archives ? Pourquoi faut-il ajouter le filtre `data.integration: aws` ?

> ❓ **A2.** Quelle est l'heure (UTC) du **premier** et du **dernier** événement selon `data.aws.eventTime` ? Convertis-les en heure de Gatineau. (Ajoute la colonne et trie-la dans un sens, puis dans l'autre.)

> ❓ **A3.** Ouvre un événement complet de type `ConsoleLogin` (onglet JSON). Pour cet événement, indique quel champ répond à chacune des questions du tableau ci-dessous.

| Question | Champ(s) |
|---|---|
| Qui ? |   |
| Quoi (service et action) ? |   |
| Où (région) ? |   |
| Quand ? |   |
| D'où (adresse et outil) ? |   |
| Avec quel résultat ? |   |

> ❓ **A4.** Combien y a-t-il d'événements de chaque catégorie (`data.aws.eventCategory`) ? Quels noms d'événements sont des événements de **données** ? Selon toi, pourquoi AWS ne les journalise-t-il **pas** par défaut ?

---

## 4. Partie B — Établir le normal (15 min)

Comme avec un pcap, on décrit d'abord ce qui est **normal** avant de chercher l'anormal.

> ❓ **B1.** Quelles identités (`data.aws.userIdentity.arn`) apparaissent ? Laquelle produit le plus d'événements ? Combien d'événements produit `jtremblay` ?

> ❓ **B2.** L'identité la plus bavarde répète toujours la même action. Laquelle ? Est-ce suspect ? Écris la requête qui **exclut** ce bruit et **garde-la** pour la suite du lab.

> ❓ **B3.** Une fois le bruit exclu, quelles adresses IP sources (`data.aws.sourceIPAddress`) apparaissent, et combien d'événements chacune ? Classe chaque adresse : **connue** de Boréalis ou **inconnue** (voir la mise en situation).

> ❓ **B4.** Quelles régions (`data.aws.awsRegion`) apparaissent ? Boréalis n'utilise que `ca-central-1`, et pourtant plusieurs événements apparaissent dans `us-east-1`. Filtre sur cette région et regarde les services (`data.aws.eventSource`). Lesquels sont normaux ? (Indice : certains services AWS sont **globaux**.)

---

## 5. Partie C — La chasse (40 min)

> ❓ **C1.** Affiche tous les événements en erreur (`data.aws.errorCode: *`) avec, en colonnes, l'identité, le nom de l'événement et le code d'erreur.

> ⚠️ Compare le nombre de résultats de `data.aws.errorCode: AccessDenied` et de `data.aws.errorCode: AccessDenied*`. Pourquoi sont-ils différents ? Laquelle de ces deux conditions utiliserais-tu dans une règle de détection ?

> ❓ **C2.** Y a-t-il eu des échecs de connexion à la console ? (Indice : un échec de `ConsoleLogin` n'a **pas** de `errorCode` ; regarde plutôt le champ `data.aws.responseElements.ConsoleLogin`.) L'échec est-il inquiétant ? Justifie avec les autres champs de l'événement et avec l'événement suivant.

> ❓ **C3.** Filtre sur `jtremblay`. Pour **chaque adresse IP** qu'il utilise, note l'**outil** (`data.aws.userAgent`) et la **clé d'accès** (`data.aws.userIdentity.accessKeyId`). Combien de combinaisons différentes trouves-tu ?

> ❓ **C4.** Pour chaque combinaison trouvée en C3, dis si l'activité te semble légitime ou malveillante. Appuie-toi au moins sur l'heure, l'agent utilisateur (cherche la mention `exe/` dans `userAgent`) et la nature des actions. L'adresse `198.51.100.24` est-elle forcément malveillante ? Que ferais-tu pour le confirmer ?

> ❓ **C5.** Produis la **chronologie** de toutes les actions provenant des adresses `203.0.113.*` : colonnes `eventTime` (triée), `sourceIPAddress`, `awsRegion`, `eventName` et `errorCode`. À quelle heure **locale** l'attaque commence-t-elle ?

> 📸 **Livrable 1 :** capture de ta chronologie (C5), avec la requête visible.

> ❓ **C6.** L'attaquant appelle `DescribeInstances` dans plusieurs régions. Lesquelles ? Pourquoi un attaquant ferait-il cela ? En quoi ces appels sont-ils anormaux pour Boréalis ?

> ❓ **C7.** Quels fichiers l'attaquant a-t-il téléchargés (`GetObject`) du compartiment `borealis-paie` ? Combien d'octets au total (champ `data.aws.additionalEventData.bytesTransferredOut`) ? Compare avec les lectures légitimes du même compartiment : qui lit normalement ces fichiers, et d'où ?

> ❓ **C8.** L'attaquant tente **deux** façons de garder un accès (cherche `CreateUser` et `CreateAccessKey`). Laquelle réussit ? Quel est l'identifiant de la nouvelle clé créée ? (Regarde dans `data.aws.responseElements`.)

> ❓ **C9.** Suis cette nouvelle clé : d'où est-elle utilisée, avec quel outil, et pour faire quoi ? Combien de temps s'écoule entre sa création et sa première utilisation ?

> ❓ **C10.** Quel est le **dernier** événement CloudTrail (selon `eventTime`) ? Qu'est-ce que cela implique pour la suite de ton enquête ? Où pourrais-tu trouver la trace de ce que l'attaquant a fait ensuite ?

---

## 6. Partie D — Prise de recul (15 min)

> ❓ **D1.** Associe chaque étape de l'attaque à une technique MITRE ATT&CK : accès initial, découverte, collecte, persistance, contournement des défenses. Utilise la matrice [ATT&CK — Cloud](https://attack.mitre.org/matrices/enterprise/cloud/).

> ❓ **D2.** Le bureau de Boréalis est surveillé par un Security Onion (Suricata et Zeek) branché sur un port SPAN. Qu'aurait-il vu de cette attaque ? Explique.

> ❓ **D3.** Les postes des employés ont un agent Wazuh. Qu'est-ce que cet agent **aurait pu** voir ? (On le vérifiera au Lab 2.)

> ❓ **D4.** Réflexion de « faiseur ». Propose **trois** mesures, par ordre de priorité, pour contenir l'incident et éviter qu'il se reproduise.

---

## 7. Remise

> 📸 **Livrable 2 :** un document qui contient, pour **chaque question**, la **requête utilisée** (ou les clics, s'il n'y a pas de requête) et **ta réponse**. Une réponse sans requête ne vaut que la moitié des points.

- Le Livrable 1 (capture de la chronologie) est inséré dans ce document, à la question C5.
- Si une requête ne donne pas le bon résultat, garde-la et explique ce que tu as corrigé : la démarche compte.
- **Ne désactive pas l'archivage** à la fin du lab : on s'en sert au Lab 2.

---

## Annexe — Et sans SIEM ? (optionnel)

Il arrive qu'un analyste reçoive un fichier de journaux sans avoir de SIEM sous la main, par exemple chez un client. L'outil en ligne de commande `jq` permet alors d'interroger le fichier JSON directement. Essaie ces trois commandes sur Kali (ou Ubuntu) et compare avec tes réponses :

```
cd ~/Labs/Labo-Cloud/donnees
F=borealis-cloudtrail.json

# A1 : nombre d'événements
jq '.Records | length' $F

# B3 : adresses IP et nombre d'événements
jq -r '.Records[].sourceIPAddress' $F | sort | uniq -c | sort -rn

# C5 : chronologie de l'attaquant
jq -r '[.Records[] | select(.sourceIPAddress | startswith("203.0.113."))] | sort_by(.eventTime)[] | [.eventTime, .eventName, (.errorCode // "OK")] | @tsv' $F
```

> 📖 **Pour aller plus loin :** le manuel de jq — [jqlang.org/manual](https://jqlang.org/manual/).
