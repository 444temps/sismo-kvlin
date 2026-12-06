# Guide d'intégration — vérifier un système réel avec kvlin 1.2.0

Ce guide s'adresse à l'équipe qui veut vérifier les journaux de son propre service (cache, base clé/valeur, registre répliqué, compteur). kvlin décide une propriété précise — **la linéarisabilité, clé par clé, d'un registre** — sur **un journal** : il ne certifie pas le système, il dit si ce journal-là est explicable par une exécution séquentielle du modèle.

## 1. Le modèle : quand kvlin est le bon outil

| Votre système expose | Modèle kvlin | Remarque |
|---|---|---|
| `get(k)` / `put(k, v)` | `read` / `write` | le cas de base |
| compare-and-set, `SET … IF`, transactions conditionnelles sur **une** clé | `cas` (succès, échec observé, ou résultat inconnu) | un échec observé doit signifier « la valeur n'était pas celle attendue » ; un refus pour une autre raison s'écrit `fail` (sans effet) |
| `GETSET`, échange | `swap` | la valeur précédente est une observation |
| `INCR`, `fetch_add` | `fetch-add` (delta, valeur précédente) | arithmétique modulo 2^64, entiers seulement |
| transactions multi-clés, invariants entre clés (soldes, stocks) | **hors modèle** | une vérification par clé ne vérifie pas un invariant global |
| listes, ensembles, files (`append`, `add`) | **hors modèle** | ces clés sont rapportées `unsupported` |

## 2. Le contrat d'adaptateur : ce que le journal doit contenir

Un adaptateur transforme vos traces en une liste d'événements JSON (ou JSON Lines, ou EDN Jepsen). Deux dispositions sont lues.

**Enregistrements complets** (une ligne par opération terminée ou abandonnée) :

```json
{"id": "req-8812", "process": "api-3", "f": "write", "key": "user:42", "value": 7, "start": 1696000123456, "end": 1696000123498}
{"id": "req-8813", "process": "api-1", "f": "read",  "key": "user:42", "value": 7, "start": 1696000123500, "end": 1696000123510}
{"id": "req-8814", "process": "api-2", "f": "cas",   "key": "user:42", "value": [7, 8], "success": false, "start": 1696000123511, "end": 1696000123520}
```

**Événements séparés** (style Jepsen) : un `invoke` puis un `ok`, `fail` ou `info` du même processus.

| Champ | Obligatoire | Sens exact | Alias acceptés |
|---|---|---|---|
| opération | oui | `read`, `write`, `cas`, `swap`, `fetch-add` (et `add`) | `f`, `fn`, `function`, `op`, `op_type`, `operation`, `kind`, `action`, `type` |
| clé | non (défaut `__default__`) | le registre | `key`, `k`, `register` |
| valeur | selon l'opération | écrite, lue, `[attendu, nouveau]` pour un CAS | `value`, `val`, `v` (`result` pour une lecture) |
| invocation | oui | instant **avant** l'envoi de la requête | `start`, `invoke`, `begin`, `time`… |
| réponse | non | instant **après** la réception ; absente = réponse jamais reçue | `end`, `response`, `ok` (nombre), `time`… |
| processus | conseillé | client **séquentiel** (une requête à la fois) | `process`, `client`, `client_id`, `thread` |
| identifiant | conseillé | rapporté dans chaque diagnostic | `id`, `index`, `op_id`, `opId` |
| statut | événements séparés | `invoke`, `ok`, `fail` (sans effet, certain), `info` (issue inconnue) | `type`, `status`, `outcome` |

Règles qui décident du verdict :

1. **Horloge.** Tous les horodatages doivent venir d'une même horloge, ou d'horloges dont l'écart avec une référence est borné par `S` : passez `--skew S` (chaque intervalle est élargi de `S` des deux côtés). Des intervalles qui se touchent sont concurrents. Les horodatages sont des entiers (convertissez les secondes décimales en micro- ou nanosecondes).
2. **Réponse perdue.** Une requête sans réponse (timeout client) doit rester dans le journal, **sans** réponse (ou en `info`) : kvlin la considère comme ayant pu prendre effet plus tard, ou jamais. La supprimer peut inventer une violation ; lui inventer une réponse peut en masquer une.
3. **`fail`** ne doit être utilisé que si l'opération n'a certainement **pas** pris effet.
4. **Valeurs.** Deux littéraux différents sont deux valeurs différentes (`-1` et `18446744073709551615` aussi). Un nombre à virgule qu'un double ne représente pas exactement est refusé : écrivez-le comme une chaîne.
5. **Opérations inconnues.** Une opération hors modèle sur une clé rend cette clé non vérifiable (`unsupported`) : elle n'est jamais déclarée correcte ni fausse. Les autres clés sont vérifiées.
6. **Journal tronqué.** Une complétion sans invocation est gardée, invoquée « au plus tôt ». La valeur initiale d'une tranche de journal est inconnue : ne passez `--initial` que si vous connaissez l'état au début de la tranche.

## 3. Ce que l'instrumentation doit dater : l'exemple Graviton

Le dépôt contient le journal d'un service de démonstration (`sismo/audits/graviton/`, reproduit dans `exemples/graviton/` du paquet) : deux processus, un journal répliqué et un **cache de lecture** invalidé de façon asynchrone. Une écriture est validée, mais son appelant a déjà abandonné (timeout) ; une lecture servie par le cache de l'autre processus renvoie l'ancienne valeur 1,2 ms plus tard.

| Reconstruction | Ce que contient l'écriture abandonnée | Verdict kvlin |
|---|---|---|
| appelants seuls (`merged-clients-only.json`) | invocation, pas de réponse (en attente) | **linéarisable** : l'écriture a pu prendre effet après la lecture |
| forensique (`merged-forensic.json`) | invocation + heure du commit lue dans le journal serveur | **violation** : `write(1500009) [14244427, 14245268]` puis `read -> 1100005 [14246468, 14246872]`, conflit de 2 opérations, sous-ensemble-minimal |

```
kvlin --format json exemples/graviton/merged-forensic.json
```

Leçon : la violation n'est démontrable que si le journal date **le moment où l'écriture a pris effet** (commit serveur), pas seulement l'abandon du client. Prendre l'heure de commit comme fin de l'intervalle est une hypothèse de l'adaptateur (« l'effet a lieu au plus tard au commit ») : elle doit être documentée par l'intégrateur.

## 4. Intégration continue

```bash
kvlin --format json --skew 2000 --timeout-ms 60000 histories/run-1234.jsonl > verdict.json
```

| Code | Action conseillée en CI |
|---|---|
| 0 | succès ; si `assumptions.weakened` est vrai, garder le rapport |
| 1 | échec ; publier `verdict.json` (le conflit cite les `id` du journal) |
| 2 | échec « non concluant » (jamais un succès) ; augmenter le budget ou réduire la fenêtre du journal |
| 3 | échec d'intégration : journal illisible, vide ou hors modèle ; corriger l'adaptateur |
| 4 | défaut de kvlin : signaler avec le journal |

Budgets : `--timeout-ms` couvre toutes les phases de décision ; `--max-nodes` donne un résultat indépendant de la machine (au plus `n − 1` transitions par clé). La mémoire de la table d'états est bornée par recherche, pas par processus : sur un service, superviser le processus.

## 5. Contrôles avant mise en production d'un adaptateur

1. Un journal **correct connu** (exécution séquentielle) doit donner 0.
2. Un journal avec une **violation plantée** (une lecture d'une valeur écrasée bien avant) doit donner 1, et le conflit doit citer vos identifiants.
3. Un journal **vide** doit donner 3 (sinon l'adaptateur a perdu les événements).
4. Les champs `input.operations` et `input.events` doivent correspondre à ce que vous avez exporté ; `anomalies` doit être vide ou compris.
