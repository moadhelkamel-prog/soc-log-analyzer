# SOC Log Analyzer

Analyseur de logs d'authentification SSH en Python, par **Moadh EL KAMEL**,
étudiant en Bachelor Cybersécurité et Technologie Cloud (CSTC) à
l'EST Sidi Bennour (Université Chouaib Doukkali).

> **Projet personnel d'apprentissage.** Ce n'est pas un outil SOC de
> production : c'est un exercice que j'ai construit pour comprendre,
> concrètement, comment on lit un fichier `auth.log` Linux et comment
> une règle de détection simple repère une attaque par force brute SSH.
> Les données d'exemple sont entièrement synthétiques (voir plus bas).

## Objectif

Dans un centre d'opérations de sécurité (SOC), une des premières choses
à surveiller sur un serveur Linux, ce sont les tentatives de connexion
SSH échouées : une rafale d'échecs depuis la même adresse IP est le
signe classique d'une attaque par force brute (essai de nombreux mots
de passe ou de comptes).

Ce programme lit un fichier de log au format `auth.log`, en extrait les
événements `sshd`, produit un résumé lisible et signale les adresses
IP qui dépassent un seuil d'échecs dans une fenêtre de temps donnée.

## Fonctionnalités

- Analyse des lignes `sshd` d'un fichier `auth.log` :
  - `Failed password for ...` (y compris `for invalid user ...`)
  - `Accepted password for ...`
  - `Invalid user ...`
- Extraction de l'horodatage (format syslog), du compte visé et de
  l'adresse IP source.
- Résumé dans le terminal : total d'événements, échecs, connexions
  acceptées, utilisateurs invalides.
- Classement des adresses IP les plus actives et des comptes les plus
  ciblés (échecs + utilisateurs invalides).
- Détection de force brute configurable : seuil d'échecs
  (`--threshold`, défaut 5) dans une fenêtre en minutes
  (`--window`, défaut 10), par adresse IP.
- Export du rapport complet en JSON (`--json`) et de la liste des
  événements en CSV (`--csv`).
- Aucune dépendance externe : uniquement la bibliothèque standard
  Python (`argparse`, `re`, `collections`, `json`, `csv`).
- Tests unitaires avec `unittest`.

## Structure du projet

```
soc-log-analyzer/
├── analyzer.py              # le programme (CLI)
├── samples/
│   └── auth_sample.log      # fichier d'exemple SYNTHÉTIQUE
├── tests/
│   └── test_analyzer.py     # tests unitaires
├── README.md
├── LICENSE
└── .gitignore
```

## Installation

Il faut Python 3 (développé et testé avec Python 3.12). Aucun paquet à
installer :

```bash
cd soc-log-analyzer
python3 analyzer.py --help
```

## Utilisation

```bash
# Analyse simple
python3 analyzer.py samples/auth_sample.log

# Seuil et fenêtre personnalisés : alerte à partir de 3 échecs en 5 minutes
python3 analyzer.py samples/auth_sample.log --threshold 3 --window 5

# Avec export JSON (résumé complet) et CSV (un événement par ligne)
python3 analyzer.py samples/auth_sample.log --json rapport.json --csv rapport.csv
```

| Option | Défaut | Rôle |
|---|---|---|
| `logfile` (positionnel) | — | fichier de log à analyser |
| `--threshold` | `5` | nombre d'échecs déclenchant une alerte |
| `--window` | `10` | fenêtre de détection, en minutes |
| `--top` | `5` | nombre d'IP et de comptes affichés dans les classements |
| `--json FICHIER` | — | écrire le rapport complet au format JSON |
| `--csv FICHIER` | — | écrire la liste des événements au format CSV |

Sur un vrai serveur Linux, on lancerait par exemple
`python3 analyzer.py /var/log/auth.log` (avec les droits de lecture
nécessaires).

## Exemple réel

Sortie obtenue en lançant le programme sur le fichier d'exemple fourni
(avec les réglages par défaut : seuil 5, fenêtre 10 minutes) :

```console
$ python3 analyzer.py samples/auth_sample.log
=== Résumé ===
Événements analysés : 21
Échecs de mot de passe (Failed) : 14
Connexions acceptées (Accepted) : 5
Utilisateurs invalides (Invalid user) : 2

=== Adresses IP les plus actives ===
  203.0.113.45 : 11
  192.0.2.10 : 4
  192.0.2.25 : 3
  203.0.113.99 : 3

=== Comptes les plus ciblés ===
  root : 5
  admin : 4
  oracle : 3
  moadh : 1
  ubuntu : 1

=== Alertes force brute (>= 5 échecs en 10 min par IP) ===
  [ALERTE] 203.0.113.45 : 9 échecs entre Dec 27 11:20:07 et Dec 27 11:21:53 (comptes visés : admin, oracle, root, test, ubuntu)
```

Lecture de ce résultat : l'adresse `203.0.113.45` a enchaîné 9 échecs
en moins de 2 minutes en essayant plusieurs comptes (`root`, `admin`,
`oracle`, `test`, `ubuntu`) : c'est le comportement typique d'une
force brute, d'où l'alerte. L'adresse `203.0.113.99` a aussi échoué
3 fois, mais elle reste sous le seuil de 5 : pas d'alerte avec les
réglages par défaut (avec `--threshold 3`, elle serait signalée).
Les connexions acceptées viennent des adresses `192.0.2.x`, qui
représentent les utilisateurs légitimes dans cet exemple.

## Données d'exemple : synthétiques

Le fichier `samples/auth_sample.log` est **100 % inventé** pour la
démonstration : aucun vrai serveur, aucun vrai utilisateur, aucun vrai
mot de passe. Les adresses IP utilisent les plages réservées à la
documentation par la RFC 5737 (`192.0.2.0/24` et `203.0.113.0/24`),
qui ne correspondent à aucune machine réelle. Il contient des
connexions normales, une petite série d'échecs sous le seuil, et une
rafale de force brute, pour pouvoir vérifier le comportement du
programme sans données sensibles.

## Logique de détection, expliquée simplement

1. **Lire** : chaque ligne du fichier est testée avec des expressions
   régulières. Si c'est une ligne `sshd` reconnue (`Failed`,
   `Accepted`, `Invalid user`), on garde l'heure, le compte et l'IP.
   Les autres lignes sont ignorées.
2. **Regrouper** : les échecs de mot de passe (`Failed`) sont regroupés
   par adresse IP source et triés par heure.
3. **Fenêtre glissante** : pour chaque IP, on fait glisser une fenêtre
   de `--window` minutes sur ses échecs et on cherche le moment où le
   plus d'échecs tiennent dans la fenêtre. Si ce maximum atteint
   `--threshold`, on crée une alerte pour cette IP, avec le nombre
   d'échecs, la première et la dernière heure de la rafale, et les
   comptes visés.

Deux choix à noter :

- Seules les lignes `Failed password` comptent pour l'alerte. Dans un
  vrai `auth.log`, une tentative sur un compte inexistant produit
  souvent une ligne `Invalid user` **puis** une ligne
  `Failed password for invalid user ...` pour la même tentative :
  compter les deux doublerait le nombre d'échecs.
- Une seule alerte est produite par IP (la fenêtre la plus dense), pour
  garder un rapport lisible plutôt qu'une alerte par échec.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Les 10 tests couvrent : l'analyse d'une ligne d'échec, d'une ligne
`Failed password for invalid user`, d'une ligne `Invalid user`, d'une
connexion acceptée, le rejet des lignes non reconnues, le déclenchement
de l'alerte au seuil, l'absence d'alerte sous le seuil, l'absence
d'alerte quand les échecs sont étalés hors de la fenêtre, le comptage
par IP séparée, et le classement des IP les plus actives.

## Ce que j'ai appris

- La structure d'un vrai fichier `auth.log` et des messages `sshd`, y
  compris le doublon `Invalid user` / `Failed password for invalid
  user` pour une même tentative.
- Extraire des champs d'un texte semi-structuré avec des expressions
  régulières nommées, et ignorer proprement les lignes non reconnues.
- Le principe d'une règle de détection par seuil et fenêtre de temps,
  comme celles utilisées dans les SIEM, et l'algorithme de fenêtre
  glissante pour la mettre en œuvre.
- Construire une CLI propre avec `argparse` (options, valeurs par
  défaut, messages d'erreur) et exporter en JSON/CSV.
- Écrire des tests unitaires qui vérifient aussi les cas négatifs
  (sous le seuil, hors fenêtre), pas seulement le cas qui déclenche.
- Utiliser des données synthétiques et des IP de documentation
  (RFC 5737) pour démontrer un outil de sécurité sans exposer de
  vraies données.

## Limites

- **Format unique** : seules les lignes `sshd` au format syslog
  classique (`Dec 27 11:20:07 serveur sshd[1234]: ...`) sont reconnues.
  Les formats avec horodatage ISO (certains `journald`), les connexions
  par clé (`Accepted publickey`), `sudo`, etc. ne sont pas analysés.
- **Pas d'année dans le log** : le format syslog classique ne contient
  pas l'année. Le programme utilise l'année courante pour comparer les
  heures ; un fichier qui traverse le nouvel an (31 décembre →
  1er janvier) peut donc fausser les fenêtres à la jonction.
- **Détection simple** : une attaque lente (sous le seuil), répartie
  sur plusieurs IP, ou qui vise un seul compte depuis beaucoup
  d'adresses ne sera pas détectée. À l'inverse, plusieurs utilisateurs
  derrière une même IP (NAT d'entreprise, université) peuvent
  déclencher de fausses alertes.
- **Analyse après coup** : le programme lit un fichier existant, il ne
  surveille pas en temps réel et ne bloque rien. Pour bloquer, on
  utiliserait un outil comme Fail2ban ; pour corréler à grande échelle,
  un SIEM.
- Une seule alerte par IP : si la même IP attaque deux fois à des
  heures différentes, seule la rafale la plus dense est rapportée.

## Licence

MIT — voir le fichier [LICENSE](LICENSE).
