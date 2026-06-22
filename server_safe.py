#!/usr/bin/env python3
"""
Programme A (corrigé) — Comparaison en temps constant.

Usage  : python server_safe.py <mot_de_passe>
Exit 0 : mot de passe correct
Exit 1 : mot de passe incorrect
"""

import sys
import hmac

SECRET = "s3cr3t!"


def constant_time_compare(provided: str, secret: str) -> bool:
    # hmac.compare_digest() parcourt toujours les deux chaînes en entier
    # et accumule les différences bit à bit sans early exit.
    # Le temps d'exécution dépend uniquement de la longueur, jamais du contenu.
    return hmac.compare_digest(
        provided.encode("utf-8"),
        secret.encode("utf-8"),
    )


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python server_safe.py <mot_de_passe>", file=sys.stderr)
        sys.exit(2)

    if constant_time_compare(sys.argv[1], SECRET):
        print("Accès autorisé")
        sys.exit(0)
    else:
        print("Accès refusé")
        sys.exit(1)


if __name__ == "__main__":
    main()
