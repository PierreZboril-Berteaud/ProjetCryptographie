# Benchmarks

Le projet contient deux benchmarks complémentaires :

- le benchmark cryptographique hors réseau, qui compare les opérations des
  modes A et B;
- le benchmark réseau local, qui envoie des trames TCP entre Alice, Mallory et
  Bob, puis attend l'accusé de réception de Bob.

Ils sont des outils pédagogiques sur `127.0.0.1`, pas des mesures de
performance sur Internet.

## Benchmark réseau

Depuis la racine du dépôt :

```powershell
python -m src.performance.benchmark_reseau
```

Le parcours est Alice → Mallory → Bob → ACK. Les paramètres par défaut
comparent les modes A et B, RSA-2048/3072/4096, plusieurs tailles de message
et les deux modes de connexion. Le test utilise 100 messages par configuration
pour rendre le p95 plus informatif.

Pour un essai court :

```powershell
python -m src.performance.benchmark_reseau --modes A B --rsa 2048 --tailles-msg 64 1024 --nb-messages 20 --transport persistante
```

Pour tester toutes les combinaisons de tailles RSA et de messages :

```powershell
python -m src.performance.benchmark_reseau --matrice-complete
```

Sans `--matrice-complete`, le benchmark utilise une matrice réduite : il teste
toutes les tailles RSA avec le plus petit message, puis toutes les tailles de
message avec la plus petite clé RSA. La console l'indique au démarrage.

Les autres options sont :

| Option | Valeurs |
|---|---|
| `--modes` | `A`, `B` ou les deux |
| `--rsa` | `2048`, `3072`, `4096` |
| `--tailles-msg` | une ou plusieurs tailles strictement positives en octets |
| `--nb-messages` | nombre strictement positif de messages par configuration |
| `--transport` | `persistante`, `par_message` ou `les_deux` |
| `--matrice-complete` | teste chaque combinaison au lieu de réduire la matrice |

Les résultats agrégés sont écrits dans
`docs/benchmarks_reseau/resultats_reseau.csv`; les graphiques sont enregistrés
dans le même dossier.

### Interprétation des mesures réseau

- **Latence applicative de bout en bout** : commence avant le chiffrement et
  s'arrête à la réception de l'ACK. Elle inclut donc la préparation du message,
  le transport local, le traitement de Bob et le retour de l'ACK. Ce n'est pas
  un RTT réseau isolé.
- **Handshake Mode B** : durée mesurée séparément. Elle comprend l'établissement
  de session et le parcours de l'échange; le coût de connexion TCP est inclus
  en mode `par_message`, mais pas en mode `persistante`, où la connexion est
  établie avant le handshake.
- **Octets réseau par message** : compte les trames de requête et d'ACK
  envoyées sur les deux liaisons (Alice–Mallory et Mallory–Bob). Ce sont des
  octets applicatifs JSON/Base64, sans les en-têtes TCP/IP. Le handshake est
  affiché séparément et n'est pas inclus dans le débit récurrent.
- **Débit** : correspond aux messages récurrents pendant la série. Il exclut
  le handshake et la création des connexions persistantes.
- **p95** : estimation calculée à partir des messages de la série. Elle est
  peu stable avec de petits échantillons; utiliser au moins 100 messages pour
  la comparer prudemment. Le benchmark ne fait pas encore plusieurs exécutions
  indépendantes.

Le harness utilise des sockets TCP réelles sur la machine locale, mais les
rôles tournent dans le même processus et dans des threads. Les mesures
n'incluent ni un réseau distant, ni les en-têtes TCP/IP, ni une charge
concurrente réaliste.

## Benchmark cryptographique hors réseau

```powershell
python -m src.performance.benchmark
```

Exemple avec une sélection de clés et une taille de message :

```powershell
python -m src.performance.benchmark --rsa 2048 3072 --nb-messages 100 --taille-msg 1024
```

Ce benchmark isole les opérations cryptographiques en mémoire. Il affiche la
génération des clés, les coûts récurrents par message, le handshake Mode B et
la taille de la requête sérialisée. Les graphiques hors réseau sont écrits
dans `docs/benchmarks/`. Le handshake est montré séparément du coût récurrent
par message; il n'est pas additionné à celui-ci.
