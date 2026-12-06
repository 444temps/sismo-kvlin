# Sortie machine `sismo.verdict.v1` (kvlin 1.2.0)

`kvlin --format json …` écrit **une seule valeur JSON** sur la sortie standard, et rien d'autre (les messages de panique éventuels vont sur la sortie d'erreur). Le code de sortie est aussi dans l'objet (`exit_code`). La bibliothèque produit le même objet avec `kvlin::job::run` puis `kvlin::job::to_json`.

Compatibilité : un champ peut être **ajouté** dans une version mineure ; aucun champ n'est retiré ni ne change de sens sans changer `schema`. Un intégrateur doit ignorer les champs qu'il ne connaît pas.

## 1. Statut et code de sortie

| `status` | `exit_code` | Sens | Ce qu'il ne veut pas dire |
|---|---|---|---|
| `accepted` | 0 | toutes les clés vérifiées sont linéarisables (sous les hypothèses de `assumptions`) | que le système est correct en général ; si `assumptions.weakened` est vrai, une violation a pu être masquée par une réparation du journal |
| `violation` | 1 | une clé au moins est **prouvée** non linéarisable ; `violation` donne la preuve | que les autres clés sont correctes (voir `keys`) |
| `inconclusive` | 2 | aucune violation trouvée, mais le budget n'a pas permis de décider une clé | jamais un succès |
| `invalid_input` | 3 | journal illisible, vide (aucune opération à vérifier), arguments invalides, valeur initiale impossible | — |
| `unsupported` | 3 | le journal contient des opérations hors du modèle : toutes les clés, ou certaines (`input.unsupported_keys`), ne sont pas vérifiées, et aucune violation n'a été trouvée ailleurs | qu'il n'y a pas de violation sur ces clés |
| `internal_error` | 4 | défaut de kvlin | jamais un verdict sur l'historique |

Règles d'agrégation : une violation prouvée sur une clé donne `violation` même si d'autres clés sont non concluantes ou non prises en charge (les clés sont indépendantes : localité de la linéarisabilité). `accepted` exige que **toutes** les clés soient vérifiées et linéarisables.

## 2. Champs

| Champ | Contenu |
|---|---|
| `schema` | `"sismo.verdict.v1"` |
| `tool` | `{name, version}` du moteur |
| `summary` | une phrase pour un humain |
| `input` | `path`, `bytes`, `sha256` (empreinte des octets lus), `input_format` (`auto`, `json`, `edn`), `events`, `operations`, `pending`, `failed_dropped` (complétions `fail` : opérations sans effet), `keys`, `unsupported_keys`, `excluded_operations`, `value_interning` (valeurs internées : non entières ou écritures mélangées), `signed_values` |
| `model` | modèle `kv-register` v1 : propriété, décomposition par clé, opérations, arithmétique modulo 2^64 |
| `assumptions` | valeur initiale (`known` avec la valeur telle qu'écrite, ou `unknown` = existentielle), `clock_skew`, règle temps réel, opérations sans réponse, lectures `null`, complétions `fail`, CAS en échec, mode strict, `weakened` |
| `budget` | `timeout_ms`, `minimize_timeout_ms`, `max_nodes` (au plus `max_nodes − 1` transitions par recherche de clé), `max_memory_bytes` (table d'une recherche, pas le processus), `threads`, niveau de minimisation |
| `anomalies[]` | irrégularités réparées : `kind`, `effect` (`weakens` : contraintes retirées, peut masquer une violation ; `neutral` ; `key_unsupported` : la clé n'est pas vérifiée ; `ignored` : ce qui ne peut pas être une opération), `detail` |
| `keys[]` | par clé : `verdict` (`linearizable`, `violation`, `inconclusive`, `unsupported`), `reason` (ressource épuisée), `engine`, `operations`, `searched`, `dropped`, `elided`, `nodes`, `window_nodes` (part des `nodes` dépensée dans les relaxations de fenêtres, depuis 1.2.1), `states`, `memo_bytes`, `elapsed_ms` |
| `violation` | `null` ou : `key` ; `proof` (`unique_source_zones`, `static_refutation`, `local_refutation`, `exhaustive_search`) ; `conflict` = `{ops[], family: "source-closed", minimality, statement}` ; `local_core` = `null` ou `{ops[], relaxed[] (indices), initial, minimality, statement}` |
| `witness` | `{requested: false}`, ou `{requested: true, validated: true, initial_values, order[]}` (témoin issu de la même analyse, contrôlé par `validate_linearization` avant d'être écrit), ou `{requested: true, validated: false, note}` |
| `error` | `null` ou `{kind, message}` ; `kind` ∈ `syntax`, `event`, `unsupported_operation`, `non_integer_arithmetic`, `empty`, `initial_value`, `arguments`, `io`, `internal` |
| `limits[]` | ce que le résultat ne couvre pas, en clair |
| `timing_ms` | `parse`, `check`, `total` (mesures du processus, indicatives) |
| `reproduce` | la ligne de commande qui reproduit le résultat |

Une **opération** (`conflict.ops[]`, `local_core.ops[]`, `witness.order[]`) est `{index, event, id, process, key, kind, start, end, text}` : `index` dans l'historique lu, `event` et `id` = origine dans le journal (position de l'événement d'invocation, identifiant écrit dans le champ `id`/`index`/`op_id`/`opId`), `process` tel qu'écrit, `end` = `null` pour une opération sans réponse, `text` avec les valeurs telles qu'écrites.

## 3. Ce que garantit chaque preuve (`statement`)

- **Conflit** (`conflict`) : l'ensemble n'est pas linéarisable à lui seul. Il est *source-clos* : toute opération qui a pu produire une valeur lue est dedans, ou écartée par un écrasement inclus.
  - `unminimized` : taille non certifiée ;
  - `one_minimal` : parmi les ensembles source-clos, retirer une opération quelconque **puis toute observation restée sans source possible** rend l'ensemble linéarisable ;
  - `subset_minimal` : tout sous-ensemble propre **source-clos** est linéarisable, et aucun conflit source-clos plus petit n'existe à l'intérieur. Un sous-ensemble qui garde une lecture sans ses sources peut ne pas l'être.
  - Aucun cardinal globalement minimal n'est jamais certifié.
- **Noyau local** (`local_core`) : aucune exécution de ces opérations, avec n'importe quel sous-ensemble des écrivains relâchés (chacun prenant effet au plus une fois, à tout instant après son invocation, ou jamais), depuis la valeur initiale indiquée ou n'importe laquelle, ne respecte la sémantique et le temps réel (théorème F, `AUDIT.md` §4.16).

## 4. Exemple (violation, extrait)

```json
{"schema":"sismo.verdict.v1","tool":{"name":"kvlin","version":"1.2.0"},"status":"violation","exit_code":1,
 "summary":"not linearizable: key \"account/0\", conflict of 2 operations",
 "violation":{"key":"account/0","proof":"exhaustive_search","conflict":{"ops":[
   {"index":54,"event":108,"id":null,"process":"4","key":"account/0","kind":"write","start":14244427,"end":14245268,"text":"account/0: write(1500009) [14244427, 14245268]"},
   {"index":55,"event":110,"id":null,"process":"5","key":"account/0","kind":"read","start":14246468,"end":14246872,"text":"account/0: read -> 1100005 [14246468, 14246872]"}],
   "family":"source-closed","minimality":"subset_minimal","statement":"…"},"local_core":null}}
```
