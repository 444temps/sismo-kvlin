# Contrat de verdict — mapping de la 1.1 vers le contrat produit (STAB-06)

> **État en 1.2.0 (mission SISMO MAX, 2026-10-11).** L'enveloppe produit est implémentée : `kvlin --format json` écrit l'objet `sismo.verdict.v1` (`docs/format-sortie-json.md`), avec les six états `accepted`, `violation`, `inconclusive`, `invalid_input`, `unsupported`, `internal_error` ; la bibliothèque l'expose par `kvlin::job`. Les codes de sortie 0 à 4 sont inchangés ; `unsupported` et `invalid_input` partagent le code 3, l'état exact est dans l'enveloppe. Deux règles du §3 étaient fausses dans la 1.1 et 1.2.0-dev.2 et sont corrigées : un événement de fonction inconnue et une complétion orpheline étaient **supprimés**, ce qui pouvait **inventer** une violation (DEF-32, DEF-33). Depuis 1.2.0 : la clé touchée par un événement de sens inconnu est déclarée non vérifiable (`unsupported`) ; une complétion orpheline est gardée, invoquée au plus tôt. Un journal sans opération vérifiable donne `invalid_input` (DEF-34). Les sections ci-dessous gardent le relevé de la 1.1 pour l'historique ; là où elles diffèrent, cette note prévaut.

Ce document fait correspondre les résultats que produisent aujourd'hui la bibliothèque `kvlin` et la CLI aux six états du contrat produit (cahier de mission, §5). Il distingue ce qui existe déjà de ce qui manque. Les noms produit (`Accepted`, `Violation`…) sont ceux du cahier. Aucune enveloppe produit n'est encore implémentée ; seul le code de sortie 4 a été ajouté (§3).

## 1. États produit et sources actuelles

| État produit | Source dans la bibliothèque 1.1 | Source dans la CLI | Remarque |
|---|---|---|---|
| `Accepted` | `Linearizability::Linearizable` | code 0 | toutes les clés sont `KeyVerdict::Linearizable` |
| `Violation` | `Linearizability::Invalid(Counterexample)` | code 1 | **nom historique trompeur** : `Invalid` désigne une violation de linéarisabilité, jamais une entrée illisible |
| `Inconclusive` | `Linearizability::Inconclusive(Inconclusive { key, reason })` | code 2 | `reason` ∈ `Timeout`, `NodeBudget`, `MemoryBudget`, `StateTooLarge` |
| `InvalidInput` | `Err(ParseError::…)` de `parse_history`/`parse_events`, sauf les deux variantes de la ligne suivante | code 3 | voir le §2 pour la liste |
| `Unsupported` | `ParseError::UnknownOpType`, `ParseError::NonIntegerArithmetic` | code 3 | aujourd'hui confondu avec `InvalidInput` dans la CLI |
| `InternalError` | panique ; `validate_linearization` qui rejette un témoin produit par `find_linearization` | **code 4 (ajouté dans cette livraison)** ; avant : code 101 de Rust, non documenté | la bibliothèque n'a pas d'état dédié : une panique se propage à l'appelant |

### Compatibilité

`Linearizability` garde ses trois variantes. Une future enveloppe produit doit fournir le mapping ci-dessus sans renommer l'énumération publique, sinon il faut passer à une version majeure (cahier §13). Les codes 0 à 3 de la CLI sont inchangés. Le code 4 est un ajout : un pipeline qui teste `== 0` ou `!= 0` garde le même comportement, et un pipeline qui recevait 101 recevait déjà un code non nul.

## 2. Erreurs d'entrée : classement des `ParseError`

| `ParseError` | État produit | Mode |
|---|---|---|
| `Syntax(SyntaxError)` | `InvalidInput` | toujours ; position en ligne, colonne (caractères) et `byte_offset()` (octets) |
| `NotAnEventList` | `InvalidInput` | toujours |
| `Event { index, message }` | `InvalidInput` | toujours (forme d'événement, horodatage trop grand ou non entier) |
| `MissingTimestamp` | `InvalidInput` | `start` : toujours ; `end` : mode strict seulement (en tolérant, opération en attente et anomalie `MissingResponse`) |
| `WriteWithoutValue` | `InvalidInput` | toujours |
| `ReversedInterval` | `InvalidInput` | strict, ou option `ReversedIntervals::Reject` |
| `NegativeTime` | `InvalidInput` | strict, ou option `NegativeTimes::Reject` |
| `ConflictingFields` | `InvalidInput` | toujours |
| `DuplicateInvoke`, `OrphanCompletion`, `OverlappingClientOps` | `InvalidInput` | strict |
| `UnknownOpType` | `Unsupported` | un nom d'opération hors du modèle de registre ; en tolérant, l'événement est ignoré et signalé (`Anomaly::UnknownFunction`) |
| `NonIntegerArithmetic` | `Unsupported` | fetch-add sur des valeurs non entières : sémantique non prise en charge |

Écarts restants :
- Pour JSON Lines, les erreurs donnent un **indice d'événement**, pas un numéro de ligne. Ticket ouvert DEF-08 (`registre-defauts.md`).
- Le format est détecté implicitement : un JSON invalide mais valide en EDN est lu comme EDN (DEF-15).

Corrigés dans cette livraison, et désormais classés `InvalidInput` (`ConflictingFields`, `Event`) :
- une clé dupliquée avec deux valeurs différentes (DEF-09) ;
- un entier écrit en flottant au-delà de 2^53 (DEF-10). Avant la correction, il pouvait produire un faux `Violation`.

## 3. Ce qu'un résultat positif doit déclarer

Un `Accepted` n'a de sens qu'avec ses hypothèses. Voici ce que la 1.1 connaît déjà, et où le trouver :

| Hypothèse ou transformation | Effet sur les contraintes | Où elle est visible aujourd'hui | Manque |
|---|---|---|---|
| Valeur initiale inconnue (`InitialState::Unknown`, défaut) | **existentielle** : l'histoire est acceptée s'il **existe** une valeur initiale qui l'explique. Elle ne vaut pas pour toutes les valeurs initiales | `Config`, et `Linearization::initial_values` (la valeur choisie par le témoin) | à afficher dans le rapport |
| Valeur initiale connue (`Known`, `initial_values`) | **renforce** : si elle est fausse, elle peut créer une violation | `Config` | idem |
| `clock_skew` | **affaiblit** l'ordre temps réel : chaque intervalle est élargi de `skew` des deux côtés (lemme R) | `Config` | idem |
| Intervalle inversé réparé par son enveloppe | **affaiblit** | `Anomaly::ReversedInterval` | idem |
| Temps négatifs décalés | neutre : le décalage préserve l'ordre | `Anomaly::NegativeTimesShifted` | idem |
| Réponse absente → opération en attente | **affaiblit** : l'effet peut intervenir plus tard, ou jamais | `Anomaly::MissingResponse`, `ParsedHistory::pending` | idem |
| Événement ignoré (fonction inconnue, complétion orpheline, processus absent, nemesis) | **1.1 : faux** — ignorer un écrivain peut inventer une violation. **1.2.0** : fonction inconnue, événement sans statut ou sans processus → clé non vérifiable (`unsupported`) ; complétion orpheline → gardée, invocation au plus tôt (**affaiblit**) ; nemesis → neutre | `Anomaly::{UnknownFunction, OrphanCompletion, MissingProcess, Ignored}` | idem ; une perte doit pouvoir faire refuser le job (politique CI) |
| Double invocation → la première passe en attente | **affaiblit** | `Anomaly::DuplicateInvoke` | idem |
| Opérations d'un client qui se chevauchent | gardées telles quelles (aucun ordre de session n'est imposé) | `Anomaly::OverlappingClientOps` | idem |
| `NullRead::Indeterminate` (défaut) | **affaiblit** : une lecture `null` ne contraint rien | `ParseOptions` | à inclure dans l'empreinte de configuration (cahier §6.2) |
| `NullRead::Value(x)` | **renforce** | `ParseOptions` | idem |
| `FailedCas::Drop` (défaut) | **affaiblit** : un CAS en `fail` est retiré | `ParseOptions` | idem |
| `FailedCas::Observation` | **renforce** : correct seulement si le système n'échoue jamais un CAS pour une autre raison | `ParseOptions` | idem |
| `info` ou timeout → résultat inconnu | neutre et sûr : l'opération reste possible, sans résultat observé | `ParsedHistory::pending` | — |
| Lectures indéterminées et CAS identité retirés ; écritures en attente de valeurs jamais observées reportées à la fin | **exactes** (prop. N) : aucun effet sur le verdict | `KeyStats::{dropped, elided}` | — |

Règle de la 1.1, **fausse pour les événements ignorés** (corrigée en 1.2.0, voir la note en tête) : toutes les réparations en mode tolérant vont dans le sens qui **ne peut pas inventer une violation**. Elles peuvent donc **masquer** une violation réelle. Un `Accepted` obtenu avec au moins une anomalie de la colonne « affaiblit » doit le dire.

## 4. Ce qu'une violation doit déclarer

| Type de preuve (cahier §12.2) | Source dans la 1.1 | Visible par l'API ? |
|---|---|---|
| Certificat structurel court (lemmes G, Z, Z') | `Engine::Zones` ou `Engine::Static` | oui, par `KeyStats::engine` dans `check_report` |
| Réfutation locale validée (théorème F, noyau monotone) | `Engine::Search` avec `Outcome::Refuted(Some(window))` | **oui depuis 1.2.0-dev.2** : `Counterexample::local` (`LocalCore`) donne la fenêtre, les écrivains relâchés et le contenu initial supposé (DEF-27, `AUDIT.md` §5.5). `engine` vaut toujours `Search` |
| Décision par épuisement d'une recherche exacte | `Engine::Search` avec `Outcome::Refuted(None)` | **non distinguée** de la ligne précédente |
| Simple indice de diagnostic | la 1.1 n'en produit pas comme verdict | — |

Minimalité (`Counterexample::minimality`). La famille admissible est celle des **ensembles source-clos** (`AUDIT.md` §5.2). Une lecture n'est jamais gardée sans toutes ses sources possibles, ni sans l'écrasement qui exclut les sources plus anciennes quand il y en a (depuis 1.2.0-dev.2 ; avant, l'écrasement était toujours exigé).

| Valeur 1.1 | Signification exacte | Terme du cahier §12.3 |
|---|---|---|
| `Unminimized` | conflit vérifié, taille non certifiée : minimisation désactivée ou budget épuisé | « noyau réduit », sans garantie |
| `OneMinimal` | retirer une opération quelconque, puis fermer par source, donne un ensemble linéarisable | 1-minimal dans la famille source-close |
| `SubsetMinimal` | tout sous-ensemble source-clos propre est linéarisable, et aucun conflit source-clos plus petit n'existe **dans le noyau 1-minimal** | minimal par inclusion, et de cardinal minimum **à l'intérieur du noyau 1-minimal** ; ce n'est pas un minimum global sur l'histoire |

Noyau local (`Counterexample::local`, depuis 1.2.0-dev.2), présent quand une réfutation locale a décidé la clé. Famille admissible : les **fenêtres relâchées**. Ce que la fenêtre affirme est défini dans la documentation de `LocalCore` : aucune exécution des opérations de la fenêtre, avec n'importe quel sous-ensemble des écrivains relâchés agissant à tout instant après leur invocation, depuis le contenu initial annoncé ou n'importe lequel, ne respecte la sémantique du registre et le temps réel.

| Valeur | Signification exacte | Terme du cahier §12.3 |
|---|---|---|
| `LocalMinimality::AsFound` | la fenêtre réfutée telle que trouvée (réduction désactivée ou budget épuisé) | « noyau réduit », sans garantie |
| `LocalMinimality::OneMinimal` | relâcher n'importe laquelle de ses opérations rend la relaxation linéarisable (décisions exactes) | 1-minimal dans la famille des fenêtres |

Un **cardinal globalement minimal** (le plus petit ensemble non linéarisable de toute la clé) n'est jamais certifié, ni par `minimality`, ni par `LocalMinimality`.

Composition entre clés. La 1.1 applique déjà la règle du cahier (§5) :
- une violation sur une clé donne `Invalid`, même si une autre clé est non concluante (`d3_a_violation_is_reported_even_if_another_key_is_undecided`) ;
- `Linearizable` exige que toutes les clés soient linéarisables.

L'indépendance des clés est justifiée par la localité de la linéarisabilité pour des registres indépendants (Herlihy & Wing). Cette justification **ne s'étend pas** aux futurs modèles à invariants entre clés.

## 5. Non concluant : jamais une réussite implicite

- La bibliothèque a trois états et `is_linearizable()` est faux pour `Inconclusive`.
- La CLI renvoie 2 pour un résultat non concluant. Un CI qui teste `exit == 0` le traite donc comme un échec.
- `Inconclusive` ne nomme que **la première** clé non décidée. `check_report` donne toutes les clés.
- Aucune politique CI explicite n'existe encore, par exemple `--on-inconclusive=fail|warn`. C'est le ticket DX-01.

## 6. Prochaine étape (STAB-06, à réaliser)

1. Une enveloppe versionnée `sismo.verdict.v1` (JSON) produite par la CLI avec `--format json`. Elle contient :
   - l'état parmi les six ;
   - la raison d'arrêt ;
   - les hypothèses du §3 et l'empreinte de la configuration ;
   - le type de preuve du §4 ;
   - la minimalité et sa famille ;
   - le budget consommé par phase (`budget-contract.md`).
2. Distinguer dans `KeyStats` la réfutation locale de la réfutation exhaustive, par un champ ajouté de façon non cassante, par exemple une méthode. (Depuis 1.2.0-dev.2, la présence de `Counterexample::local` le dit pour la clé rapportée, pas pour les autres clés réfutées.) **Fait en 1.2.1** : `SearchStats::window_nodes` (champ additif, aussi dans l'enveloppe JSON) sépare les nœuds des relaxations de fenêtres de ceux de la recherche principale.
3. Séparer `Unsupported` de `InvalidInput` dans la CLI. Le code 3 est conservé pour les deux ; l'état exact va dans l'enveloppe JSON.
