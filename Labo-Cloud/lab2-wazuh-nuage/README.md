# Lab 2 — Nuage : CloudTrail dans Wazuh

> **Objectif :** faire entrer les journaux d'un fournisseur infonuagique dans le SIEM, constater ce que les règles livrées par Wazuh détectent… et ce qu'elles ignorent, écrire tes propres règles, puis relier dans un même SIEM un événement sur un **poste** et des événements dans le **nuage**.

> **Attention :** ce lab fait suite au **Lab 1**, dans le même environnement. L'archivage doit être activé, la vue `wazuh-archives-*` doit exister et l'agent `ubuntu-lab` doit déjà lire le fichier `/var/log/lab-nuage/cloudtrail.json`. Garde aussi tes réponses du Lab 1 à portée de main.

---

## 0. Préparation

| VM | Rôle dans ce lab | Adresse IP |
|---|---|---|
| Wazuh | Serveur : tu y écris les règles et tu les testes (en SSH depuis Kali) | 10.0.0.2 |
| Ubuntu | Poste supervisé (agent `ubuntu-lab`) : il lit le fichier CloudTrail, puis joue le rôle du portable de J. Tremblay | 10.0.0.3 |
| Kali | Poste de l'analyste : tableau de bord Wazuh et session SSH vers le serveur | 10.0.0.5 |
| Windows 11 | Non utilisé dans ce lab | 10.0.0.4 |

Depuis Kali, ouvre le tableau de bord Wazuh : `https://10.0.0.2`. Dans **Agents management → Summary**, vérifie que l'agent `ubuntu-lab` est **Active**. Sinon, refais l'étape 1 du lab Agents 2.

### 0.1 Comment les journaux infonuagiques arrivent dans un SIEM

En entreprise, Wazuh **tire** (_pull_) les journaux CloudTrail d'un compartiment S3 avec son module `aws-s3`, avec un délai de plusieurs minutes. Ton professeur en fait la démonstration en classe avec un vrai compte AWS.

Ici, on n'a pas de compte AWS. On va donc **reproduire exactement le format** que produit le module AWS de Wazuh et le faire lire par l'agent d'Ubuntu. Pour Wazuh, le résultat est le même : ce sont les mêmes règles qui s'appliquent.

```
En entreprise :  AWS → CloudTrail → S3 ──(module aws-s3, pull)──→ Wazuh
Dans ce lab   :  borealis-cloudtrail.json ──(jq)──→ /var/log/lab-nuage/cloudtrail.json ──(agent Ubuntu)──→ Wazuh
```

---

## 1. Partie A — Ce que Wazuh a détecté (15 min)

### 1.1 Réinjecter les événements (Ubuntu)

Au Lab 1, tu as cherché dans les **archives**. Maintenant, on regarde les **alertes**. Pour que les alertes soient récentes et faciles à isoler, réinjecte le fichier : l'agent le lit déjà depuis le Lab 1.

```
cd ~/Labs && git pull
cd ~/Labs/Labo-Cloud/scripts
sudo ./injecter-cloudtrail.sh ../donnees/borealis-cloudtrail.json
```

### 1.2 Alertes ou archives ? (Kali)

Dans le tableau de bord, ouvre **Threat Hunting** (il ne montre que les **alertes**), règle la plage de temps sur les **15 dernières minutes** et filtre avec :

```
rule.groups: amazon
```

> ❓ **Q1.** Combien d'alertes obtiens-tu ? Pour chaque alerte, donne le `rule.id`, le `rule.level` et le `data.aws.eventName`. Ensuite, dans **Discover**, sur la vue `wazuh-archives-*`, avec la même plage de temps, combien d'événements trouves-tu avec `data.integration: aws` ?

> 📖 **Où voir la signification des niveaux :** la table complète des niveaux 0 à 16 est ici — [Wazuh — Rules classification (4.14)](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/rules-classification.html).

> ❓ **Q2.** Au Lab 1, tu as trouvé une exfiltration (`GetObject`), une énumération (`DescribeInstances`, `GetCallerIdentity`) et une désactivation de la journalisation (`StopLogging`). Lesquelles de ces actions ont produit une alerte ? Avec quel niveau ?

**Comprends pourquoi.** Depuis Kali, connecte-toi en SSH au serveur Wazuh (10.0.0.2) avec les identifiants par défaut des VM du cyber range, puis examine la règle CloudTrail de base et la liste qu'elle consulte :

```
sudo grep -n -A8 'id="80202"' /var/ossec/ruleset/rules/0350-amazon_rules.xml
sudo grep -E '^(GetObject|DescribeInstances|GetCallerIdentity|StopLogging|CreateAccessKey):' /var/ossec/etc/lists/amazon/aws-eventnames
```

> ❓ **Q3.** Explique dans tes mots pourquoi la majorité des événements ne produisent **aucune** alerte. Sans l'archivage que tu as activé au Lab 1, qu'en resterait-il dans Wazuh ? Pourquoi l'archivage n'est-il pas activé par défaut ? Que coûterait-il à une PME de tout archiver ?

> ❓ **Q4.** Au Lab 1, tu as vu que `timestamp` est l'heure de **réception** par Wazuh et non l'heure de l'événement (`data.aws.eventTime`). Quel problème cela pose-t-il pour une règle qui compte des événements dans une fenêtre de temps (par exemple, « 5 refus en 5 minutes ») ?

---

## 2. Partie B — Règles personnalisées (45 min)

Les règles personnalisées se placent sur le **serveur** Wazuh, dans le fichier `/var/ossec/etc/rules/lab_nuage_rules.xml`. Tu le modifies dans ta session SSH depuis Kali.

### 2.1 Trois choses à savoir avant d'écrire

- **`<if_sid>80200</if_sid>`** : la règle 80200 reconnaît **tout** événement AWS (champ `integration` = `aws`). En accrochant tes règles à 80200 plutôt qu'à 80202, tu **évites le filtre de la liste** vu à la question Q3.
- **Le niveau compte.** Parmi les règles enfants d'une même règle parente, Wazuh essaie d'abord celles qui ont le **niveau le plus élevé**. Une règle de niveau 10 accrochée à 80200 est donc évaluée avant la règle 80202 (niveau 3).
- **`type="pcre2"`** permet d'utiliser les expressions régulières que tu connais. Les champs JSON s'écrivent avec des points : `aws.userIdentity.accessKeyId`, `aws.requestParameters.bucketName`… Dans le tableau de bord, ils apparaissent préfixés de `data.`.

### 2.2 Règle fournie : modification de la journalisation (serveur)

```
sudo nano /var/ossec/etc/rules/lab_nuage_rules.xml
```

Copie ce contenu :

```
<group name="aws,aws_cloudtrail,lab_nuage,">

  <!-- R1 : quelqu'un arrête, supprime ou modifie une piste CloudTrail -->
  <rule id="100200" level="12">
    <if_sid>80200</if_sid>
    <field name="aws.source">^cloudtrail$</field>
    <field name="aws.eventName" type="pcre2">^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors)$</field>
    <description>AWS CloudTrail : journalisation modifiée ($(aws.eventName)) par $(aws.userIdentity.arn) depuis $(aws.sourceIPAddress)</description>
    <mitre>
      <id>T1562.008</id>
    </mitre>
  </rule>

  <!-- Tes règles R2, R3, R4a et R4b ici -->

</group>
```

### 2.3 Tester une règle sans attendre : wazuh-logtest

Sur **Kali**, dans un **premier** terminal, récupère le dépôt et produis la ligne exacte que Wazuh recevra pour l'événement `StopLogging` :

```
cd ~ && git clone https://github.com/SnailLabs-dev/Labs.git 2>/dev/null || (cd ~/Labs && git pull)
which jq || sudo apt install -y jq
cd ~/Labs
jq -c '.Records[] | select(.eventName=="StopLogging") | {integration:"aws", aws:(. + {source:"cloudtrail"})}' Labo-Cloud/donnees/borealis-cloudtrail.json
```

Dans un **second** terminal de Kali, connecté en SSH au serveur, vérifie la syntaxe, puis lance le testeur :

```
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest
```

La première commande ne doit afficher aucune ligne `ERROR` ni `CRITICAL`. Colle ensuite la ligne JSON dans `wazuh-logtest` : à la **phase 3**, tu dois voir `id: '100200'` et `level: '12'`.

> ℹ️ `wazuh-logtest` relit tes fichiers de règles à chaque lancement : pas besoin de redémarrer le gestionnaire pour **tester**. Par contre, il faut le redémarrer pour que les règles s'appliquent aux **vrais** événements (étape 2.5).

### 2.4 À toi : écris quatre règles

Pour chaque règle, choisis un niveau justifié et ajoute la technique MITRE ATT&CK pertinente. Teste chacune avec `wazuh-logtest` avant de passer à la suivante : dans la commande `jq` de l'étape 2.3, remplace `StopLogging` par le nom de l'événement à tester.

| Règle | ID | Doit alerter quand… | Indice |
|---|---|---|---|
| **R2** | 100201 | une **nouvelle clé d'accès est créée avec succès** ; la description affiche l'identifiant de la nouvelle clé | Un champ de `responseElements` n'existe **que** si la création a réussi. |
| **R3** | 100202 | quelqu'un **liste ou lit des objets** du compartiment `borealis-paie` **depuis une adresse qui n'appartient pas à Boréalis** | `<field … negate="yes">` inverse la condition. Revois les réseaux connus de la mise en situation. |
| **R4a** | 100210 | un appel AWS est **refusé** | Revois la question C1 du Lab 1 : il existe deux codes d'erreur différents. |
| **R4b** | 100211 | **5 refus ou plus en 5 minutes pour une même clé d'accès** (reconnaissance) | `frequency`, `timeframe`, `<if_matched_sid>` et `<same_field>`. |

> 📸 **Livrable 1 :** capture de `wazuh-logtest` (phase 3) pour chacune des règles R2, R3 et R4a.

### 2.5 Appliquer et vérifier

Sur le **serveur** :

```
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Sur **Ubuntu**, réinjecte les mêmes événements :

```
cd ~/Labs/Labo-Cloud/scripts
sudo ./injecter-cloudtrail.sh ../donnees/borealis-cloudtrail.json
```

Dans **Threat Hunting**, filtre avec `rule.groups: lab_nuage` et limite la plage de temps aux **15 dernières minutes** (sinon tu verras aussi les alertes de la première injection).

> ❓ **Q5.** Pour chaque règle (R1 à R4b), combien d'alertes obtiens-tu ? Est-ce le nombre attendu d'après tes réponses au Lab 1 ? Explique tout écart.

> 📸 **Livrable 2 :** capture de tes alertes `lab_nuage`.

> ❓ **Q6.** Ta règle R4b s'est-elle déclenchée ? D'après `data.aws.eventTime`, sur combien de temps les refus de l'attaquant se sont-ils étalés ? Et dans ton SIEM, sur combien de temps ont-ils été **reçus** ? Le résultat aurait-il été le même avec un vrai module `aws-s3`, qui reçoit les journaux par lots toutes les 5 à 15 minutes ?

> ❓ **Q7.** Lis la règle Sigma communautaire équivalente à R1 : `rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml` dans le dépôt [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma). Nomme deux différences avec R1. Quel est l'avantage d'une règle Sigma par rapport à une règle Wazuh ?

---

## 3. Partie C — Corrélation poste ↔ nuage (30 min)

L'enquête révèle que la clé de J. Tremblay se trouvait dans le fichier `~/.aws/credentials` de son portable. Ce portable a un agent Wazuh. **Ta VM Ubuntu joue le rôle de ce portable.**

### 3.1 Surveiller le dossier ~/.aws (Ubuntu)

```
mkdir -p ~/.aws
echo $HOME
sudo nano /var/ossec/etc/ossec.conf
```

Dans la section `<syscheck>`, ajoute la ligne suivante, en remplaçant `/home/TON_USAGER` par le chemin affiché par `echo $HOME` :

```
<directories realtime="yes" report_changes="yes" check_all="yes">/home/TON_USAGER/.aws</directories>
```

```
sudo systemctl restart wazuh-agent
sudo grep "scan ended" /var/ossec/logs/ossec.log | tail -1
```

Attends que la deuxième commande affiche une ligne **récente** (la « photo » initiale est terminée) avant de continuer. Sinon, la création du fichier fera partie de la photo et ne produira pas d'alerte.

### 3.2 Simuler la configuration de l'AWS CLI (Ubuntu)

```
cd ~/Labs/Labo-Cloud/scripts
./simuler-poste-dev.sh
```

> ⚠️ Lance ce script **sans** `sudo` : il doit écrire dans **ton** dossier personnel, comme le ferait le développeur.

### 3.3 Enquêter (Kali)

> ❓ **Q8.** Trouve les alertes FIM liées à `~/.aws/credentials` (filtre : `rule.groups: syscheck`). Quels `rule.id` obtiens-tu ? Que contient le champ `syscheck.diff` de l'alerte de modification ?

> ❓ **Q9.** **Pivote.** À partir de la clé trouvée en Q8, cherche dans Threat Hunting toutes les alertes infonuagiques qui la concernent, avec la requête `data.aws.userIdentity.accessKeyId: "COLLE_LA_CLÉ_ICI"`. Combien d'alertes ? Fais ensuite le même pivot avec la **nouvelle** clé créée par l'attaquant. Quel champ de quelle alerte t'a donné cette nouvelle clé ?

> 📸 **Livrable 3 :** capture du résultat de ton pivot sur la clé volée (Q9).

> ❓ **Q10.** Construis un tableau chronologique de 6 à 8 lignes qui combine des événements **du poste** et **du nuage** : heure de l'événement (pas l'heure d'ingestion), source (poste ou AWS), règle Wazuh et description courte.

> ❓ **Q11.** Au lab Agents 2 (Q3), tu as vu le risque de `report_changes` pour un dossier qui contient des secrets. Que s'est-il passé concrètement ici ? Où se trouve maintenant la clé **secrète** ? Comment configurerais-tu la surveillance de ce dossier en production ? (Cherche l'option `nodiff` dans la documentation de Wazuh.)

---

## 4. Partie D — Synthèse (10 min)

> ❓ **Q12.** Remplis la grille suivante pour **cet incident**.

|   | Réseau (Security Onion) | Hôte (agent Wazuh) | Nuage (CloudTrail dans Wazuh) |
|---|---|---|---|
| Ce que la source a vu |   |   |   |
| Ce qu'elle ne pouvait pas voir |   |   |   |
| Délai avant l'alerte |   |   |   |
| Ce qu'il faut configurer pour qu'elle soit utile |   |   |   |

> 💭 **Pour aller plus loin (optionnel).** Installe Suricata sur Ubuntu et fais lire son fichier `eve.json` par l'agent Wazuh (bloc `<localfile>` avec `log_format` `json`). Tu auras alors les trois sources (réseau, hôte et nuage) dans un même SIEM.

---

## 5. Remise

- Ton fichier `lab_nuage_rules.xml` complet (R1 à R4b).
- Les Livrables 1 à 3 (captures).
- Un document de réponses aux questions Q1 à Q12. Pour Q10 et Q12, remets les tableaux remplis.

> ℹ️ **Après la remise.** Tu peux désactiver l'archivage pour libérer de l'espace disque : sur le serveur, remets `<logall_json>no</logall_json>` dans `ossec.conf` et `archives: enabled: false` dans `filebeat.yml`, puis redémarre `wazuh-manager` et `filebeat`. C'est exactement la décision qu'une entreprise doit prendre : tout garder coûte cher.
