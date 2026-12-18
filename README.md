# darkey-cli

La CLI `darkey`, en Rust. Elle permet à un agent IA d'**utiliser** des secrets (clés d'API, tokens) stockés dans [`darkey-api`](https://github.com/darkey-dev/darkey-api) **sans jamais les voir** :

- `darkey run` injecte les secrets dans l'environnement d'un processus enfant et masque sa sortie ;
- `darkey proxy` est un proxy HTTP local qui ajoute la clé aux requêtes vers des hôtes autorisés (mode recommandé) ;
- `darkey mcp` expose ces deux mécanismes comme outils MCP (Claude, Cursor…).

Conception : voir `docs/DESIGN.md` dans `darkey-core` (sections 5 et 6). Licence : MIT.

## Installation

```bash
cargo install --git https://github.com/darkey-dev/darkey-cli
```

## Connexion au serveur

```bash
darkey login --server https://127.0.0.1:7700 \
  --fingerprint 3f1c…e9 \
  --project 6d0c2a4e-…
# Agent token: (saisie masquée)
```

- `--fingerprint` : empreinte SHA-256 du certificat de `darkey-api`, affichée par l'API au démarrage. Le certificat est alors **épinglé** : aucune autorité de certification n'est consultée, seule cette empreinte est acceptée (et le serveur doit prouver qu'il détient la clé privée). C'est le mode à utiliser en local, avec le certificat auto-signé.
- Sans `--fingerprint`, le certificat est vérifié par les autorités du système (mode VPS avec Let's Encrypt, par exemple).
- Dans les deux cas : **TLS 1.3 uniquement**, et `https://` obligatoire.
- Le token d'agent (`dk_agent_…`) est demandé sans écho. `--token-stdin` le lit sur l'entrée standard ; `--token` existe mais laisse le token dans l'historique du shell.
- `--project` : projet par défaut pour `run`, `proxy` et `mcp` (identifiant renvoyé par l'API à la création du projet).

La configuration est écrite dans `~/.config/darkey/config.toml` (ou `$XDG_CONFIG_HOME/darkey/`, ou le chemin de `$DARKEY_CONFIG`, ou `--config`) avec les droits `0600`, dans un dossier `0700`. La CLI refuse de lire un fichier accessible à d'autres utilisateurs.

```toml
server = "https://127.0.0.1:7700"
fingerprint = "3f1c…e9"
token = "dk_agent_…"
project = "6d0c2a4e-…"
```

Les variables `DARKEY_SERVER`, `DARKEY_FINGERPRINT`, `DARKEY_TOKEN` et `DARKEY_PROJECT` remplacent les valeurs du fichier (utile en CI). Elles ne sont jamais transmises aux processus lancés par `darkey run`.

```bash
darkey status   # configuration, joignabilité du serveur, état du coffre
darkey logout   # oublie les tokens
```

## `darkey run`

```bash
darkey run --project 6d0c2a4e-… -- python script.py
darkey run --only OPENAI_API_KEY -- npm test
```

- Les secrets du projet (ou seulement ceux passés à `--only`, option répétable) sont ajoutés à l'environnement **du seul processus enfant**. Le shell parent n'est jamais modifié et rien n'est affiché.
- Les sorties standard et d'erreur de l'enfant passent par un **filtre de masquage** : toute occurrence d'une valeur, de son encodage base64 (standard ou URL, avec ou sans `=`, y compris au milieu d'un texte encodé comme `user:CLE` dans un en-tête `Basic`) ou de son encodage URL (`%2B`, `%2b`, `+` pour l'espace) est remplacée par `[darkey:NOM]`. Une valeur coupée entre deux écritures est quand même masquée.
- Le code de sortie de l'enfant est renvoyé tel quel ; s'il est tué par un signal, `darkey` sort avec `128 + signal`, comme un shell. `SIGTERM`, `SIGHUP`, `SIGUSR1/2` sont relayés à l'enfant ; `Ctrl-C` lui parvient directement par le terminal.
- Les variables `DARKEY_*` sont retirées de l'environnement de l'enfant.

## `darkey proxy` (recommandé)

```bash
darkey proxy --listen 127.0.0.1:7777 --project 6d0c2a4e-…
```

L'agent n'a ni la clé ni le token d'agent : il appelle le proxy local, qui ajoute l'en-tête d'authentification et transmet à l'hôte autorisé.

```bash
export OPENAI_BASE_URL=http://127.0.0.1:7777/openai/v1
export OPENAI_API_KEY=inutilise          # le SDK en veut une ; le proxy la remplace
export ANTHROPIC_BASE_URL=http://127.0.0.1:7777/anthropic
curl http://127.0.0.1:7777/github/user
```

Routes intégrées :

| Préfixe | Hôte autorisé | En-tête ajouté |
|---|---|---|
| `/openai` | `https://api.openai.com` | `Authorization: Bearer {{OPENAI_API_KEY}}` |
| `/anthropic` | `https://api.anthropic.com` | `x-api-key: {{ANTHROPIC_API_KEY}}` |
| `/github` | `https://api.github.com` | `Authorization: Bearer {{GITHUB_TOKEN}}` |
| `/stripe` | `https://api.stripe.com` | `Authorization: Bearer {{STRIPE_SECRET_KEY}}` |

Routes personnalisées et choix des routes intégrées, dans `config.toml` :

```toml
[proxy]
presets = ["openai", "anthropic"]   # absent = toutes ; [] = aucune

[[proxy.routes]]
prefix = "/mistral"
upstream = "https://api.mistral.ai"
headers = { Authorization = "Bearer {{MISTRAL_API_KEY}}" }
```

Règles appliquées :

- **Liste blanche stricte** : une requête n'est transmise qu'à l'hôte (schéma, nom, port) de sa route, sous son chemin de base. Un chemin sans route renvoie 404 ; `..`, `%2e`, `%2f`, `\` sont refusés ; le résultat est revérifié après construction de l'URL.
- Les redirections ne sont **pas suivies** (elles pourraient emporter l'en-tête vers un autre hôte) : elles sont renvoyées telles quelles à l'agent.
- Les en-têtes `Authorization` et `Proxy-Authorization` envoyés par l'agent, ainsi que tout en-tête que la route définit, sont supprimés avant l'injection.
- Les amonts doivent être en `https://` (`http://` n'est accepté que vers `localhost`).
- Les réponses (corps et en-têtes) sont masquées comme pour `darkey run`. Les réponses compressées (gzip, br, deflate, zstd) sont décompressées pour pouvoir être masquées ; un autre encodage est refusé.
- Le proxy n'écoute que sur une adresse de bouclage, exige un en-tête `Host` local (contre le DNS rebinding) et refuse les requêtes de navigateur venant d'une autre origine.
- Les secrets sont redemandés à l'API à chaque requête : une révocation du token d'agent prend effet immédiatement.

## `darkey mcp`

Serveur MCP sur stdio (SDK officiel `rmcp`). Par exemple avec Claude Code :

```bash
claude mcp add darkey -- darkey mcp --project 6d0c2a4e-…
```

ou, dans un fichier de configuration MCP :

```json
{ "mcpServers": { "darkey": { "command": "darkey", "args": ["mcp", "--project", "6d0c2a4e-…"] } } }
```

| Outil | Rôle |
|---|---|
| `list_secrets` | Noms des secrets du projet et routes du proxy. **Jamais de valeurs.** |
| `run_with_secrets` | Lance une commande shell avec les secrets dans son environnement ; renvoie le code de sortie et la sortie masquée (limite de temps, sortie plafonnée à 256 Kio). |
| `http_request_with_secret` | Requête HTTP via la logique du proxy (`path` = préfixe de route + chemin, ex. `/openai/v1/models`) ; réponse masquée. |

Aucun outil ne renvoie une valeur en clair.

## Commandes propriétaire (facultatif)

L'app desktop est l'outil principal du propriétaire ; ces commandes dépannent :

```bash
darkey owner init | unlock | lock     # session propriétaire (12 h), mot de passe demandé sans écho
darkey projects list | create NOM | delete ID
darkey secrets list --project ID
printf %s "$VALEUR" | darkey secrets set --project ID NOM   # ou saisie masquée
darkey secrets rm --project ID NOM
darkey agents create --name ci --project ID [--ttl-secs 86400]   # token affiché une seule fois
darkey agents list | revoke ID
```

Il n'y a volontairement pas de commande pour afficher la valeur d'un secret.

## Modèle de sécurité et limites

Ce que la CLI garantit :

- Le canal vers `darkey-api` est en TLS 1.3, avec certificat épinglé ou validé par une autorité.
- Les valeurs ne sont jamais écrites dans un journal, un message d'erreur ou la sortie de `darkey`, et l'outil MCP ne les renvoie jamais.
- Avec le **proxy**, la clé ne quitte pas le processus `darkey` : l'agent ne peut que l'utiliser, et seulement vers l'hôte prévu.

Ce qu'elle **ne garantit pas** (à lire avant de choisir un mode) :

- **`darkey run` ne protège pas d'un programme malveillant.** Le processus enfant a les secrets dans son environnement : il peut les lire, les écrire dans un fichier, les envoyer sur le réseau ou les afficher sous une forme que le filtre ne reconnaît pas (hexadécimal, inversée, chiffrée, caractère par caractère sur plusieurs lignes…). Le masquage évite les fuites **accidentelles** (logs, `env`, messages d'erreur), pas les fuites volontaires. Il en va de même pour l'outil MCP `run_with_secrets`. C'est pourquoi **le proxy est le mode recommandé**.
- **Même utilisateur système = même accès.** Le fichier de configuration contient le token d'agent ; tout processus qui tourne sous le même utilisateur peut le lire et appeler l'API lui-même. Pour une vraie séparation, faites tourner l'agent sous un autre utilisateur (ou dans un conteneur / bac à sable) que `darkey proxy`.
- **Le proxy n'authentifie pas ses clients** : tout processus local peut s'en servir pour faire des requêtes avec la clé (sans la voir). L'agent peut donc consommer le quota d'une API autorisée.
- **Masquage, cas limites** : les formes encodées de moins de 8 caractères ne sont pas masquées (trop de faux positifs) ; avec un secret au milieu d'un texte base64, quelques caractères de bord peuvent rester visibles ; une sortie qui se termine par le début possible d'un secret est retenue jusqu'à la suite ou la fin du processus.
- **Mémoire** : les valeurs sont dans des types effacés à la libération (`zeroize`) quand c'est possible, mais des copies existent dans les tampons HTTP, l'automate de recherche et l'environnement de l'enfant. Un attaquant root sur la machine est hors périmètre.
- Si le certificat du serveur est régénéré, son empreinte change : il faut refaire `darkey login`.

## Développement

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Les tests d'intégration démarrent le vrai routeur de `darkey-api` en TLS dans le processus de test, puis lancent le binaire `darkey` contre lui (`login` → `run` → sortie masquée, proxy, MCP). `darkey-api` et `darkey-core` sont récupérés par git : tant que les dépôts sont privés, définir `CARGO_NET_GIT_FETCH_WITH_CLI=true` avec des identifiants git valides.
