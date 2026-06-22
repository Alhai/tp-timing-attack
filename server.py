#!/usr/bin/env python3
"""
Programme A — Serveur vulnérable à l'attaque temporelle.

Usage  : python server.py <mot_de_passe>
Exit 0 : mot de passe correct
Exit 1 : mot de passe incorrect
"""

import sys
import time

SECRET = "s3cr3t!"


def vulnerable_compare(provided: str, secret: str) -> bool:
    if len(provided) != len(secret):
        return False

    for a, b in zip(provided, secret):
        # Délai par caractère pour amplifier le signal temporel (démo).
        # Dans un vrai système ce délai est d'ordre nanosecondes,
        # mais l'arrêt précoce reste exploitable statistiquement.
        time.sleep(0.002)
        if a != b:
            return False  # arrêt précoce → fuite d'information
    return True


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python server.py <mot_de_passe>", file=sys.stderr)
        sys.exit(2)

    if vulnerable_compare(sys.argv[1], SECRET):
        print("Accès autorisé")
        sys.exit(0)
    else:
        print("Accès refusé")
        sys.exit(1)


if __name__ == "__main__":
    main()
