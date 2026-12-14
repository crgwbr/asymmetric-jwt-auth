from argparse import ArgumentParser
from typing import Any

from django.core.management.base import BaseCommand

from asymmetric_jwt_auth.keys import (
    Ed25519PrivateKey,
    FacadePrivateKey,
    MLDSA65PrivateKey,
    RSAPrivateKey,
)

TYPE_RSA = "RSA"
TYPE_ED25519 = "Ed25519"
TYPE_MLDSA65 = "ML-DSA-65"
TYPE_CHOICES = [
    TYPE_RSA,
    TYPE_ED25519,
    TYPE_MLDSA65,
]


class Command(BaseCommand):
    help = "Print a PEM key pair (3072-bit RSA by default, or Ed25519 / ML-DSA-65 with --keytype)"

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("-t", "--keytype", choices=TYPE_CHOICES, default=TYPE_RSA)

    def handle(self, *args: Any, keytype: str = TYPE_RSA, **options: Any) -> None:
        privkey: FacadePrivateKey
        if keytype == TYPE_ED25519:
            privkey = Ed25519PrivateKey.generate()
        elif keytype == TYPE_MLDSA65:
            privkey = MLDSA65PrivateKey.generate()
        else:
            privkey = RSAPrivateKey.generate()
        self.stdout.write(privkey.as_pem.decode())
        self.stdout.write(privkey.public_key.as_pem.decode())
