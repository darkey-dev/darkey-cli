# darkey-cli

La CLI `darkey`, en Rust. Elle permet à un agent IA d'**utiliser** des secrets (clés d'API, tokens) stockés dans [`darkey-api`](https://github.com/darkey-dev/darkey-api) **sans jamais les voir** :

- `darkey run` injecte les secrets dans l'environnement d'un processus enfant et masque sa sortie ; les secrets fichiers (`.p8`, `.p12`, `.pem`…) lui sont passés sous forme de chemin ;
- `darkey proxy` est un proxy HTTP local qui ajoute la clé aux requêtes vers des hôtes autorisés (mode recommandé) ;
- `darkey ssh` lance une commande sur un serveur du propriétaire, une fois qu'il l'a approuvée, sans donner la clé SSH à l'agent ;
- `darkey mcp` expose ces mécanismes comme outils MCP (Claude, Cursor…) ;
- `darkey keys` liste tous les projets et les noms de leurs clés (jamais de valeur), pour que l'agent trouve lui-même quoi demander ;
- `darkey request` demande au propriétaire l'accès à **une clé** (un secret) d'un projet, ou si la tâche le justifie au projet entier ; il répond Oui/Non dans une fenêtre de l'app desktop et choisit la durée, et un « oui » n'ouvre que ce qui est demandé.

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
- Si le token d'agent n'a pas (ou plus) accès au projet, `darkey run` sort avec le code 1 et propose la commande `darkey request --project … --secret NOM --reason "…" --wait` (voir plus bas), et rappelle qu'on ne demande le projet entier (sans `--secret`) que si la tâche a vraiment besoin de beaucoup de ses clés ; avec `--only`, une commande par secret manquant, avec son nom.
- Avec seulement certaines clés d'un projet accordées (demandes approuvées), `darkey run --project ID` injecte ces clés-là, et elles seules ; `--only` sur une autre clé du projet échoue avec le même conseil.

### Secrets fichiers (`.p8`, `.p12`, `.pem`, JSON de compte de service…)

Un secret de type `file` est écrit dans un **dossier temporaire privé** (`0700`, dans `$XDG_RUNTIME_DIR` s'il existe, sinon le dossier temporaire du système), sous son nom de fichier d'origine, avec les droits `0600`. La variable d'environnement du même nom contient son **chemin absolu** :

```bash
darkey run --project ios -- sh -c 'xcrun notarytool submit App.zip --key "$ASC_API_KEY" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID"'
# ASC_API_KEY=/run/user/1000/darkey-run-XXXX/AuthKey_ABC123.p8
```

- Si deux secrets ont le même nom de fichier, chacun est placé dans un sous-dossier à son nom (`…/APNS_KEY/AuthKey.p8`).
- Le dossier est **supprimé** (fichiers écrasés par des zéros puis effacés) dès que l'enfant se termine, y compris s'il est tué par un signal, si `darkey` reçoit `SIGTERM`/`SIGINT` (relayé à l'enfant, puis nettoyage) ou en cas de panique. Un `SIGKILL` de `darkey` lui-même ne laisse pas le temps de nettoyer : `$XDG_RUNTIME_DIR` est vidé à la déconnexion.
- `--only` s'applique aussi aux fichiers.
- **Masquage** : si le contenu est du texte UTF-8 d'au moins 8 octets (PEM, JSON…), le contenu entier, chaque ligne d'au moins 16 caractères (sauf les lignes `-----BEGIN/END …-----`, publiques) et leurs encodages sont masqués comme une valeur texte. Pour tout fichier, texte ou binaire, son encodage base64 est masqué, en entier et découpé en lignes de 76 (`base64`) et 64 (`openssl base64`) caractères.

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
- **Seuls les secrets texte** sont injectables dans un en-tête. Les secrets fichiers sont ignorés par le proxy ; une route qui en référence un renvoie une erreur. Pour un fichier, utiliser `darkey run`.

## `darkey mcp`

Serveur MCP sur stdio (SDK officiel `rmcp`). Par exemple avec Claude Code :

```bash
claude mcp add darkey -- darkey mcp --project 6d0c2a4e-…
```

ou, dans un fichier de configuration MCP :

```json
{ "mcpServers": { "darkey": { "command": "darkey", "args": ["mcp", "--project", "6d0c2a4e-…"] } } }
```

| Outil | Arguments | Rôle |
|---|---|---|
| `list_secrets` | `project?` | Secrets du projet (`name`, `kind` = `text` ou `file`, `filename` pour un fichier) et routes du proxy. **Jamais de valeurs.** |
| `run_with_secrets` | `command`, `project?`, `only?`, `cwd?`, `timeout_secs?` | Lance une commande shell avec les secrets dans son environnement (fichiers = chemins, comme `darkey run`) ; renvoie le code de sortie et la sortie masquée (limite de temps, sortie plafonnée à 256 Kio). |
| `http_request_with_secret` | `path`, `method?`, `headers?`, `body?`, `project?` | Requête HTTP via la logique du proxy (`path` = préfixe de route + chemin, ex. `/openai/v1/models`) ; réponse masquée. |
| `list_keys` | `project?` (id ou nom) | Tous les projets du coffre et les **noms** de leurs clés : `projects[].{id, name, access` (`full`, `partial` ou `none`)`, expires_at, secrets[].{name, kind, access, expires_at}}`. **Jamais de valeurs**, ni de nom de fichier. La description demande à l'agent de l'appeler avant `request_access` pour trouver lui-même les noms exacts, sans les demander à l'utilisateur. |
| `request_access` | `project`, `secret?`, `reason`, `ttl_secs?` (3600, 60 à 7 776 000 = 90 j) | Demande au propriétaire l'accès à une clé, ou sans `secret` au projet entier ; renvoie `id`, `status` (`pending`) et `expires_at`. Un « oui » n'ouvre que ce qui est demandé. `ttl_secs` n'est qu'une proposition : le propriétaire choisit la durée. La description demande de préférer une seule clé. |
| `access_status` | `id` | `project_id`, `secret` (`null` pour le projet entier), et `pending`, `approved` (avec `granted_until`, la fin réelle de l'accès), `denied` ou `expired`. |
| `ssh_hosts` | — | Serveurs sur lesquels demander une commande (nom, utilisateur), jamais l'adresse ni la clé. |
| `ssh_exec` | `host`, `command`, `reason`, `timeout_secs?` (60, 600 au plus) | Demande au propriétaire de lancer **une** commande sur un serveur ; renvoie `id` et `status`. |
| `ssh_result` | `id` | Attend jusqu'à 25 s, puis renvoie l'état ou le code de sortie et la sortie masquée. |
| `whoami` | — | Nom de l'agent, projets utilisables en entier (`projects`, `expires_at` d'un accès temporaire) et clés accordées une à une (`secrets`). |

Aucun outil ne renvoie une valeur en clair. Quand un outil échoue faute d'accès, son message indique d'utiliser `request_access`. Les descriptions des outils demandent au modèle une raison honnête et précise, et précisent qu'un refus est définitif.

## Commandes sur un serveur (`darkey ssh`)

L'agent peut lancer une commande sur un serveur enregistré dans l'app desktop (page **Serveurs**), sans avoir la clé SSH ni se connecter lui-même : le propriétaire lit la commande dans une fenêtre et répond, Darkey se connecte en SSH, la lance, et rend la sortie. L'agent doit avoir la permission `ssh.exec` (« Commandes SSH » à sa création).

```bash
darkey ssh hosts
# web	deploy

darkey ssh exec web --reason "Vérifier que le déploiement demandé a démarré." -- 'docker ps --filter name=api'
# (stderr) Waiting for the owner's answer in the Darkey app (if interrupted: darkey ssh result 3f…).
# CONTAINER ID   IMAGE …
```

- `exec` attend la réponse, affiche les sorties standard et d'erreur, et sort avec le **code de la commande**. Autres codes : **3** refusée par le propriétaire, **4** sans réponse après 10 min, **124** arrêtée par `--timeout` (60 s par défaut, 600 au plus), **1** erreur, dont une commande bloquée par les filtres du serveur.
- `--no-wait` rend la main avec l'identifiant ; `darkey ssh result <ID>` attend et affiche le résultat, gardé 15 minutes.
- Un seul argument entre guillemets est envoyé tel quel. Plusieurs sont joints par des espaces, comme avec `ssh`.
- Pas de terminal ni d'entrée : les commandes interactives ne fonctionnent pas.
- Les secrets du coffre qui apparaissent dans la sortie sont masqués par le serveur Darkey, avant d'arriver à la CLI.

## Demander un accès (`darkey keys`, `darkey me`, `darkey request`)

Un token d'agent n'accède qu'aux projets que le propriétaire lui a attribués. Pour une clé d'un autre projet, ou quand un accès temporaire a expiré, l'agent **demande cette clé** : le propriétaire voit une grande fenêtre bloquante dans l'app desktop (agent, clé, projet, raison, durée proposée), choisit la durée (1 h à 90 jours) et clique **Refuser** ou **Autoriser**. Un « oui » ouvre **cette clé seule**, jamais le reste du projet : une demande par clé.

Quand la tâche a vraiment besoin de beaucoup des clés d'un projet (déployer une app qui lit toute sa configuration, par exemple), l'agent peut demander le **projet entier** en omettant `--secret`. La popup avertit alors le propriétaire que toutes les clés du projet s'ouvrent. L'accès reste limité dans le temps.

Pour trouver le nom exact du projet et de la clé, l'agent liste lui-même le catalogue avec `darkey keys` : tous les projets du coffre et les noms de leurs clés, jamais de valeur. Le propriétaire n'a pas à lui dicter les noms.

```bash
darkey keys
# GLOBAL  (0193…)  no access
#   • APPLE_KEY             file
#   • CLOUDFLARE_API_TOKEN
#   • DOKPLOY_API_KEY
# billing  (91aa…)  some keys
#   • STRIPE_SECRET_KEY           ✓ until 1766150000 (in 42m)
#   • STRIPE_WEBHOOK_SECRET
# ios  (6d0c…)  full access · permanent
#   • ASC_API_KEY           file  ✓
# (stderr) Ask for a key with: darkey request --project <PROJECT> --secret <NAME> --reason "…" --wait
```

- Par projet : son nom, son identifiant et ce que l'agent peut déjà en utiliser : `no access`, `some keys` (des clés accordées une à une) ou `full access` (projet entier, `permanent` ou `until …`).
- Par clé : `file` pour un secret fichier, `✓` si l'agent peut déjà l'utiliser (avec la fin de l'accès quand elle diffère de celle du projet).
- `--project <nom|id>` n'affiche qu'un projet (nom exact, sinon sans tenir compte de la casse).
- Si `darkey request` ne trouve pas le projet ou la clé (404), ou si `--secret` est vide, le message renvoie vers `darkey keys`.

```bash
darkey me
# agent:    ci (3b1f…)
# projects:
#   ios  6d0c…  permanent
# secrets (granted one by one, the rest of their project stays closed):
#   billing/STRIPE_SECRET_KEY  91aa…  until 1766150000 (in 42m)

darkey request --project billing --secret STRIPE_SECRET_KEY --reason "Synchroniser les prix Stripe demandés par l'utilisateur." --ttl 30m --wait
# approved	until 1766150000 (in 1h)        ← la durée choisie par le propriétaire
# (stderr) Use it with: darkey run --project 91aa… --only STRIPE_SECRET_KEY -- <command>

darkey request --project ios --reason "Publier la build iOS demandée : fastlane lit toutes les clés du projet." --ttl 8h --wait
# approved	until 1766178800 (in 8h)
# (stderr) Use it with: darkey run --project 6d0c… -- <command>
```

- `--project` : identifiant **ou nom** du projet (par défaut, celui de la configuration). `darkey run` prend ensuite l'identifiant, rappelé après l'approbation.
- `--secret` : nom exact de la clé. Pour quelques clés, une demande chacune. Sans `--secret`, la demande porte sur le projet entier : à réserver aux tâches qui ont vraiment besoin de beaucoup de ses clés.
- `--reason` : 1 à 500 caractères, affichés tels quels au propriétaire et conservés dans le journal d'audit. Ne jamais y mettre de secret.
- `--ttl` : durée **proposée** : `30m`, `1h`, `2h30m`, `1d`, `2w` ou un nombre de secondes, de 1 min à 90 jours (`90d`, défaut `1h`). Le propriétaire choisit la durée réelle en approuvant (1 h à 90 jours) ; `approved\tuntil …` affiche la fin réelle de l'accès.
- Sans `--wait` : affiche `<id>\tpending` et rend la main. `darkey request --id <id>` affiche ensuite l'état, `darkey request --id <id> --wait` l'attend.
- Avec `--wait` : interroge l'API toutes les 2 s jusqu'à la réponse, au plus jusqu'à l'expiration de la demande (10 min). Un indicateur s'affiche sur la sortie d'erreur si c'est un terminal. Codes de sortie : **0** accordé (affiche `approved\tuntil …`, puis sur la sortie d'erreur la commande `darkey run` à utiliser), **3** refusé, **4** expiré sans réponse, **1** erreur.
- Erreurs : projet ou clé inconnus (404), clé déjà lisible (projet entier ou accès en cours), projet entier déjà ouvert, ou même demande déjà en attente (409), déjà 3 demandes en attente (429), token d'agent révoqué ou expiré (401).

## Commandes propriétaire (facultatif)

L'app desktop est l'outil principal du propriétaire ; ces commandes dépannent :

```bash
darkey owner init | unlock | lock     # session propriétaire (12 h), mot de passe demandé sans écho
darkey projects list | create NOM | delete ID
darkey secrets list --project ID      # nom, type (text/file), nom de fichier, taille, date
printf %s "$VALEUR" | darkey secrets set --project ID NOM   # ou saisie masquée
darkey secrets set --project ID ASC_API_KEY --file ./AuthKey_ABC123.p8 [--filename AuthKey.p8]   # secret fichier, 1 Mio max
darkey secrets rm --project ID NOM
darkey agents create --name ci --project ID [--ttl-secs 86400]   # token affiché une seule fois
darkey agents list | revoke ID        # list : projets avec la fin des accès temporaires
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
- **Un secret fichier est sur le disque pendant la commande** (dossier `0700`, fichier `0600`) : l'enfant, et tout processus du même utilisateur, peut le lire ou le copier. Son contenu n'est masqué que s'il est affiché sous une forme reconnue (texte, lignes, base64).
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

Les tests d'intégration démarrent le vrai routeur de `darkey-api` en TLS dans le processus de test, puis lancent le binaire `darkey` contre lui (`login` → `run` → sortie masquée, secrets fichiers, demandes d'accès accordées et refusées, proxy, MCP). `darkey-api` et `darkey-core` sont récupérés par git : tant que les dépôts sont privés, définir `CARGO_NET_GIT_FETCH_WITH_CLI=true` avec des identifiants git valides.
