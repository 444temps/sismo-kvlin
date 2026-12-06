# Budgets de la 1.1 — relevé précis des phases couvertes (STAB-04)

> **Contrat de budget v1 (kvlin 1.2.0, 2026-10-11).** Changements par rapport au relevé ci-dessous :
> - l'échéance (`timeout`) est consultée **avant chaque clé**, **après sa préparation** et **avant les procédures polynomiales et la recherche** (DEF-11) : une clé non commencée à l'échéance est non concluante (`Timeout`) et n'est pas préparée ; un timeout nul ne décide plus rien. Granularité résiduelle : une phase polynomiale d'une clé (préparation O(n log n), zones, réfutations statiques) n'est pas interrompue en son milieu ;
> - la minimisation consulte son échéance dans chaque essai, dans ddmin, dans la certification et dans l'énumération (DEF-12) : à l'échéance, la violation est rendue telle quelle (`Unminimized`) ; `Sources::new` (O(n·p)) reste hors échéance ;
> - `--witness` ne relance plus l'analyse : le témoin vient de la même analyse que le verdict (DEF-20) ;
> - inchangé et documenté : `max_nodes = m` autorise `m − 1` transitions (DEF-16, sémantique gardée pour le déterminisme) ; le budget mémoire porte sur la table d'une recherche de clé, pas sur le processus (DEF-13) ; aucune annulation coopérative (DEF-18).
>
> Les sections ci-dessous sont le relevé de la 1.1 ; là où elles diffèrent, cette note prévaut.

Ce relevé décrit **le comportement actuel**, établi par la lecture du code et par des sondes exécutées : `journaux/20-sondes-budgets.log`. Il ne change aucune sémantique. Les écarts relevés sont classés dans `registre-defauts.md` (DEF-11 à DEF-13 et DEF-16 à DEF-18). Ils doivent être corrigés par une version explicite du contrat de budget, pas en silence.

## 1. Les quatre limites existantes

| Limite | Paramètre | Portée réelle | Unité | Défaut |
|---|---|---|---|---|
| Échéance de vérification | `Config::timeout` | **tout l'appel** `analyze` : toutes les clés partagent la même échéance, en séquentiel comme en parallèle | temps mural | 5 s |
| Échéance de minimisation | `Config::minimize_timeout` | la minimisation de la **première** clé réfutée ; démarre **après** la vérification | temps mural | 5 s |
| Budget de nœuds | `Config::max_nodes` | **chaque recherche de clé** (recherche principale **et** fenêtres de réfutation locale imputées à la même clé) ; **chaque** décision de la minimisation reçoit à nouveau ce budget entier | transitions tentées | aucun |
| Budget mémoire | `Config::max_memory_bytes` | **la table d'états d'une recherche de clé** ; les fenêtres reçoivent ce qu'il reste après la table principale ; **chaque** décision de la minimisation reçoit à nouveau ce budget entier | octets de table | 1 Gio |

**Ce n'est pas une limite de mémoire du processus.** Avec `threads = t`, jusqu'à `t` tables existent en même temps, soit `t × max_memory_bytes`. À cela s'ajoutent, hors budget :
- le texte d'entrée et le document parsé ;
- `Vec<Operation>` ;
- les `KeyProblem` de toutes les clés, gardés jusqu'à la fin de l'analyse ;
- les piles de recherche ;
- les relaxations de fenêtres ;
- les ensembles et caches de la minimisation ;
- le rapport.

## 2. Couverture par phase

Légende : **oui** = la phase consulte la limite ; **non** = elle s'exécute jusqu'au bout quelle que soit la limite ; « — » = sans objet.

| Phase | Code | Échéance | Nœuds | Mémoire | Coût annoncé |
|---|---|---|---|---|---|
| Lecture du fichier (CLI) | `main.rs`, `read_to_string` | non | — | non | O(taille) |
| Parsing JSON/EDN, construction de l'historique | `value.rs`, `history.rs` | **non** | — | **non** (profondeur bornée par `max_depth`, pas de limite de taille) | O(taille) |
| Partition par clé | `partition_by_key` | non | — | non | O(n log n) |
| Préparation d'une clé (normalisation, abstraction) | `KeyProblem::build` | **non** | — | non | O(n log n) |
| Sources uniques (Gibbons & Korach) | `zones::decide` | **non** | — | non | O(n log n) |
| Réfutations statiques G, Z' | `precheck::refutes` | **non** | — | non | O(n log n) |
| Construction de la recherche | `Search::new` | **non** | — | **partiel** : échec `StateTooLarge` si la clé d'état dépasse 256 mots | O(n) |
| Recherche principale | `Search::run` | **oui** : au démarrage, puis tous les 1 024 nœuds | **oui**, à chaque nœud | **oui**, à chaque croissance de la table | — |
| Préparation des fenêtres (par jalon) | `window::candidates`, `window::relax` | **non** | — | non | O(n) par jalon et par relaxation |
| Recherche d'une fenêtre | `Search::run` sur la relaxation | **oui** (même échéance) | **oui** (part du reste ; imputée à la clé) | **oui** (reste du budget) | — |
| Minimisation : fermetures source-closes | `Sources::new`, `down`, `up` | **non** | — | non | jusqu'à O(n²) selon le nombre de producteurs |
| Minimisation : chaque décision | `decide_key` via `Tester::decide` | **oui** (`minimize_timeout`) avant chaque décision non mise en cache, puis dans la recherche | **oui**, budget **entier** par décision | **oui**, budget **entier** par décision | — |
| Témoin global | `find_linearization` | **refait toute l'analyse** avec une **nouvelle** échéance | idem analyse | idem analyse | — |
| Validation de témoin | `validate_linearization` | non | — | non | O(n log n) |
| Impression du rapport (CLI) | `main.rs` | non | — | non | O(n) |

### Conséquences mesurées

Avec `timeout = 1 ms` ou `timeout = 0`, l'appel rend `Inconclusive(Timeout)`, mais seulement après la préparation de toutes les clés.

Conditions de la sonde : 8 octobre 2026, médiane de 3 exécutions (`journaux/20-sondes-budgets.log`), Windows 11, Ryzen 7 9800X3D, Rust 1.98.1. Ces trois exécutions illustrent un ordre de grandeur ; elles ne mesurent pas une performance.

| Charge | Sans échéance | `timeout = 1 ms` | `timeout = 0` |
|---|---|---|---|
| 1 clé, 200 000 opérations séquentielles | 108 ms, linéarisable | 53 ms, non concluant | 53 ms, non concluant |
| 100 clés, 50 000 opérations | 26 ms, linéarisable | 13,5 ms, non concluant | 13,3 ms, non concluant |
| mélange complet, 5 000 opérations | 4,7 ms, linéarisable | 1,3 ms, non concluant | 1,3 ms, non concluant |

Autre conséquence : avec `timeout = 0`, une clé que les procédures polynomiales décident (`Zones`, `Static`) **reste décidée**. Une décision achevée est valide, donc c'est sûr ; mais c'est contraire à l'intuition « 0 = ne rien faire ».

Avec la CLI, le temps total est majoré par la somme : lecture + parsing + `timeout` + dépassement de préparation + `minimize_timeout` + fermetures de minimisation, et le double de l'analyse si `--witness` est donné.

## 3. Frontières exactes (sondes exécutées)

### Nœuds (`max_nodes`)

Le compteur est incrémenté **avant** le test `nodes >= max_nodes`, et la transition qui atteint la limite n'est pas jouée. Sur un historique dont la recherche demande exactement 7 transitions :

| `max_nodes` | Résultat | `nodes` rapporté |
|---|---|---|
| 0 | non concluant (`NodeBudget`) | 1 |
| 1 | non concluant | 1 |
| 2 à 7 | non concluant | 2 à 7 |
| 8 | **linéarisable** | 7 |

Ce qui est vrai aujourd'hui :
- `max_nodes = m` autorise **m − 1** transitions achevées ;
- `0` et `1` sont équivalents ;
- le nombre rapporté compte la transition refusée.

Une clé décidée sans aucune transition est décidée même avec `max_nodes = 0` : sources uniques, réfutations statiques, élagage à la racine.

La documentation dit « transitions explorées par recherche » (`Config::max_nodes`). Elle est donc **décalée d'une unité** (DEF-16).

### Échéance

- Elle n'est consultée que **tous les 1 024 nœuds** dans la recherche. Le coût d'un nœud est borné par la fenêtre d'état et par `SOURCE_SCAN = 4 096` dans les élagages.
- Une échéance qui ne peut pas être représentée par `Instant` est **plafonnée à `MAX_BUDGET` (100 ans)** depuis cette livraison. Avant, elle devenait silencieusement « pas d'échéance » (DEF-05, corrigé). L'ancienne protection contre la panique d'`Instant + Duration::MAX` est conservée (`d2_huge_timeouts_do_not_panic`).

### Mémoire

Les deux sortes de table n'ont pas la même frontière (DEF-17) :
- **Table exacte** (clé sans écrivain en attente) : les 1 024 cases initiales sont allouées sans être confrontées au budget, qui ne s'applique qu'aux croissances. Avec `max_memory_bytes = 0`, une petite recherche aboutit : la sonde donne « linéarisable ».
- **Table de dominance** (écrivains en attente) : les cases initiales ne sont pas comptées non plus, mais le pool de vecteurs est confronté au budget **dès le premier vecteur**. Avec `max_memory_bytes = 0`, la sonde sur le mélange complet donne `Inconclusive(MemoryBudget)` après 1 nœud, avec 24 576 octets de cases déjà alloués.

### Déterminisme

- Sous budget de nœuds seul, le verdict est indépendant de la machine et du nombre de threads (`parallel_verification_matches_sequential`, `local_refutation_and_dominance_are_deterministic`). Le budget est **par clé** : aucune répartition entre threads ne dépend de l'ordonnancement.
- Sous échéance, le verdict dépend de la machine et de la charge, ce qui est documenté.

## 4. Annulation

**Il n'existe aucune API d'annulation coopérative** : pas de jeton d'annulation, pas de rappel de progression. La seule façon d'interrompre un appel est l'échéance, consultée uniquement dans les recherches. Un superviseur externe, qui termine le processus, est donc nécessaire pour un service (cahier §7.1) (DEF-18).

## 5. Contrat cible proposé (à versionner, non implémenté)

1. Un `Budget` de job versionné (`sismo.budget.v1`) qui couvre parsing, préparation, procédures rapides, recherche, minimisation et rapport. Chaque phase consulte une échéance unique et un jeton d'annulation partagé.
2. `max_nodes` avec une sémantique « au plus `m` transitions achevées ». Le compteur doit rapporter séparément la recherche principale, les fenêtres et la minimisation, ainsi que leur total.
3. Un budget mémoire de **job** réparti entre workers, avec une marge réservée au diagnostic. Le budget de table actuel reste un paramètre local du moteur, sous son nom et avec son sens historiques.
4. Un dépassement de la minimisation conserve la violation avec `Unminimized`, comme aujourd'hui. Les fermetures de minimisation doivent aussi consulter l'échéance (DEF-12).
5. Une mesure de la mémoire au niveau du processus, par un superviseur, pour toute promesse de service.
