# TP Crypto — Sujet 1 : Attaque Temporelle

**Auteur :** Aly HAIDARA
**Niveau :** 5ème année développeur — ESGI  
**Difficulté :** Normale 

---

## Sujet

Certaines implémentations naïves de comparaisons de secrets (mots de passe, tokens, MAC) sont
vulnérables à des *attaques temporelles* : la durée de traitement varie selon les données en entrée
et révèle de l'information sur la valeur secrète.

Le but est de :
1. Écrire un serveur CLI qui compare un mot de passe de façon naïve (arrêt précoce).
2. Écrire un attaquant qui retrouve le mot de passe en mesurant les temps de réponse.
3. Implémenter et justifier une correction en temps constant.

---

## Installation

Python 3.10+ requis. Aucune dépendance externe — uniquement la bibliothèque standard.

```bash
git clone git@github.com:Alhai/tp-timing-attack.git
cd tp-timing-attack
python --version   # doit afficher 3.10 ou supérieur
```

---

## Utilisation

### Programme A — Serveur vulnérable (`server.py`)

Reçoit un mot de passe en argument et retourne un code de sortie.

```bash
python server.py monmotdepasse   # exit 1 → Accès refusé
python server.py s3cr3t!         # exit 0 → Accès autorisé
```

### Programme B — Attaquant (`attacker.py`)

Retrouve le mot de passe sans aucune connaissance préalable en appelant `server.py`
de façon répétée et en mesurant les temps de réponse.

```bash
python attacker.py
```

Sortie attendue (exemple) :

```
==================================================
       ATTAQUE TEMPORELLE — PoC
==================================================

[*] Étape 1 — Détection de la longueur…
    longueur  1 → 0.54 ms
    longueur  2 → 0.51 ms
    ...
    longueur  7 → 2.87 ms   ← pic net
    longueur  8 → 0.52 ms
    ...

[+] Longueur détectée : 7

[*] Étape 2 — Reconstruction caractère par caractère…

[+] Position 1/7 → 's'   mot de passe partiel : 's'
[+] Position 2/7 → '3'   mot de passe partiel : 's3'
...
[+] Position 7/7 → '!'   mot de passe partiel : 's3cr3t!'

==================================================
[!] Mot de passe retrouvé  : 's3cr3t!'
[i] Temps total            : 312.4 s
[i] Appels à server.py     : ~17 130
==================================================

[✓] Vérification : mot de passe CORRECT !
```

### Programme A corrigé — Temps constant (`server_safe.py`)

Même interface que `server.py`, mais la comparaison est résistante à l'attaque.

```bash
python server_safe.py s3cr3t!   # exit 0
```

Pour vérifier la résistance, remplacer `SERVER = "server.py"` par `SERVER = "server_safe.py"`
dans `attacker.py` et relancer : l'attaquant ne retrouve plus le bon mot de passe.

---

## Principe de l'attaque et conditions de possibilité

### Pourquoi le temps varie-t-il ?

La fonction `vulnerable_compare()` dans `server.py` compare les chaînes caractère par caractère
et **s'arrête dès le premier caractère incorrect** (arrêt précoce, *early exit*). Pour amplifier le
signal dans cette démonstration, un `time.sleep(0.002)` est ajouté à chaque itération.

Conséquence : un candidat qui partage un préfixe de longueur *k* avec le secret exécute *k*
itérations avant de retourner, soit *k × 2 ms* de délai observable. Un candidat sans aucun
caractère commun retourne au bout d'une seule itération.

### Conditions nécessaires

| Condition | Pourquoi |
|-----------|----------|
| Arrêt précoce dans la comparaison | Sans ça, toutes les entrées prennent le même temps |
| Canal de timing mesurable | L'attaquant doit pouvoir appeler le programme et mesurer la latence |
| Signal supérieur au bruit | Le délai par caractère doit dépasser la gigue du système (ici artificiellement grossi) |
| Alphabet fini et connu | L'espace à explorer doit rester tractable |

Dans les systèmes réels (authentification HTTP, vérification de token HMAC), le délai par
caractère est de l'ordre de quelques nanosecondes — mais des mesures statistiques sur des milliers
d'appels suffisent à l'exploiter (cf. travaux de Crosby et al., 2009).

---

## Analyse des résultats

### Nombre d'appels

| Phase | Formule | Valeur (secret = 7 chars, charset = 95, reps = 30) |
|-------|---------|-----------------------------------------------------|
| Détection longueur | `MAX_LEN × REPS_LEN` | `20 × 15 = 300` |
| Reconstruction | `longueur × \|charset\| × REPS_CHAR` | `7 × 95 × 30 = 19 950` |
| **Total** | | **~20 250** |

### Fiabilité

La médiane sur 30 mesures rend l'algorithme robuste au bruit système. Dans nos tests :
- Détection de longueur : 100% de réussite (le pic de 2 ms est très au-dessus du bruit).
- Reconstruction caractère par caractère : >99% par position (une seule passe suffit en général).

En cas d'échec sur une position (bruit exceptionnel), relancer `attacker.py` suffit.

---

## Correction : comparaison en temps constant

### Principe

`server_safe.py` utilise `hmac.compare_digest()` (bibliothèque standard Python). Cette fonction :

1. **Parcourt toujours les deux chaînes en entier**, sans jamais s'arrêter tôt.
2. **Accumule les différences bit à bit** (XOR), sans branche conditionnelle sur les données.
3. Retourne `True` uniquement si l'accumulateur est resté à zéro.

Le temps d'exécution dépend uniquement de la longueur des chaînes, jamais de leur contenu :
l'attaquant ne peut plus distinguer un bon préfixe d'un mauvais.

### Pourquoi pas une simple boucle manuelle ?

```python
# FAUX — le compilateur / interpréteur peut optimiser et réintroduire un early exit
result = True
for a, b in zip(provided, secret):
    if a != b:
        result = False
```

`hmac.compare_digest()` est implémentée en C avec des garanties explicites contre ce type
d'optimisation. En Python pur, rien ne garantit que l'interpréteur n'optimise pas la boucle.

### Recommandation en production

Comparer des **hachés de longueur fixe** plutôt que les secrets en clair :

```python
import hmac, hashlib, secrets

def verify_token(provided: str, secret: str) -> bool:
    h1 = hmac.new(b"key", provided.encode(), hashlib.sha256).digest()
    h2 = hmac.new(b"key", secret.encode(),   hashlib.sha256).digest()
    return hmac.compare_digest(h1, h2)
```

Ainsi la longueur des deux entrées est toujours identique (32 octets), éliminant aussi la fuite
sur la longueur du secret.

---

## Structure du projet

```
tp-timing-attack/
├── server.py       # Programme A — comparaison naïve (vulnérable)
├── attacker.py     # Programme B — attaque temporelle
├── server_safe.py  # Programme A corrigé — temps constant
└── README.md       # Ce fichier
```
# tp-timing-attack
