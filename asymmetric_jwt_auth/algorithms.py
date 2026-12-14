"""
JWT signing algorithms that PyJWT doesn't ship yet.
"""

from typing import Literal, overload
import json

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)
from jwt import PyJWT
from jwt.algorithms import Algorithm
from jwt.exceptions import InvalidKeyError
from jwt.types import JWKDict
from jwt.utils import base64url_decode, base64url_encode

#: JOSE name of the ML-DSA-65 signing algorithm (RFC 9964)
ML_DSA_65 = "ML-DSA-65"
#: JWK key type of ML-DSA keys (RFC 9964)
AKP_KEY_TYPE = "AKP"

type MLDSA65Key = mldsa.MLDSA65PrivateKey | mldsa.MLDSA65PublicKey


def akp_public_jwk(public_key: mldsa.MLDSA65PublicKey) -> dict[str, str]:
    """
    The members of an RFC 9964 ``AKP`` JWK that describe an ML-DSA-65 public key.
    """
    return {
        "kty": AKP_KEY_TYPE,
        "alg": ML_DSA_65,
        "pub": base64url_encode(public_key.public_bytes_raw()).decode(),
    }


class MLDSA65Algorithm(Algorithm):
    """
    ML-DSA-65 JWT signatures (RFC 9964), with the empty context string the RFC requires. Keys are read from PEM, or
    from ``AKP`` JWKs.
    """

    def prepare_key(self, key: MLDSA65Key | str | bytes) -> MLDSA65Key:
        if isinstance(key, mldsa.MLDSA65PrivateKey | mldsa.MLDSA65PublicKey):
            return key
        key_bytes = key.encode() if isinstance(key, str) else key
        loaded: PublicKeyTypes | PrivateKeyTypes
        if b"-----BEGIN PUBLIC KEY-----" in key_bytes:
            loaded = serialization.load_pem_public_key(key_bytes)
        elif b"-----BEGIN PRIVATE KEY-----" in key_bytes:
            loaded = serialization.load_pem_private_key(key_bytes, password=None)
        else:
            raise InvalidKeyError("Not a PEM-format key")
        if not isinstance(loaded, mldsa.MLDSA65PrivateKey | mldsa.MLDSA65PublicKey):
            raise InvalidKeyError(f"Not an ML-DSA-65 key: {type(loaded).__name__}")
        return loaded

    def sign(self, msg: bytes, key: mldsa.MLDSA65PrivateKey) -> bytes:
        return key.sign(msg)

    def verify(self, msg: bytes, key: MLDSA65Key, sig: bytes) -> bool:
        public_key = key.public_key() if isinstance(key, mldsa.MLDSA65PrivateKey) else key
        try:
            public_key.verify(sig, msg)
        except InvalidSignature:
            return False
        return True

    @overload
    @staticmethod
    def to_jwk(key_obj: MLDSA65Key, as_dict: Literal[True]) -> JWKDict: ...

    @overload
    @staticmethod
    def to_jwk(key_obj: MLDSA65Key, as_dict: Literal[False] = False) -> str: ...

    @staticmethod
    def to_jwk(key_obj: MLDSA65Key, as_dict: bool = False) -> JWKDict | str:
        if isinstance(key_obj, mldsa.MLDSA65PrivateKey):
            jwk: JWKDict = {
                **akp_public_jwk(key_obj.public_key()),
                "priv": base64url_encode(key_obj.private_bytes_raw()).decode(),
            }
        else:
            jwk = {**akp_public_jwk(key_obj)}
        return jwk if as_dict else json.dumps(jwk)

    @staticmethod
    def from_jwk(jwk: str | JWKDict) -> MLDSA65Key:
        """
        :raises InvalidKeyError: if ``jwk`` isn't an ML-DSA-65 ``AKP`` key, or its ``priv`` seed doesn't belong to
            its ``pub`` key.
        """
        try:
            obj: object = json.loads(jwk) if isinstance(jwk, str) else jwk
        except ValueError:
            raise InvalidKeyError("Key is not valid JSON") from None
        if not isinstance(obj, dict) or obj.get("kty") != AKP_KEY_TYPE or obj.get("alg") != ML_DSA_65:
            raise InvalidKeyError("Not an ML-DSA-65 AKP key")
        pub = obj.get("pub")
        priv = obj.get("priv")
        if not isinstance(pub, str) or not isinstance(priv, str | None):
            raise InvalidKeyError("The pub and priv members must be strings")
        try:
            public_key = mldsa.MLDSA65PublicKey.from_public_bytes(base64url_decode(pub))
            if priv is None:
                return public_key
            private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(base64url_decode(priv))
        except (ValueError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Invalid ML-DSA-65 key: {e}") from e
        # A pub member that doesn't match the seed could otherwise be published or trusted in place of the real key
        if private_key.public_key() != public_key:
            raise InvalidKeyError("The pub member doesn't belong to the priv seed")
        return private_key


def _build_jwt_api() -> PyJWT:
    api = PyJWT()
    # PyJWT has no public way to add an algorithm to one instance
    jws = api._jws
    if ML_DSA_65 not in jws.get_algorithms():
        jws.register_algorithm(ML_DSA_65, MLDSA65Algorithm())
    return api


#: Signs and verifies tokens in place of PyJWT's module-level functions. Registering ML-DSA-65 here, rather than with
#: ``jwt.register_algorithm``, leaves the algorithms other code in the project accepts unchanged. An ML-DSA-65
#: algorithm that PyJWT ships itself is used instead of this one.
jwt_api = _build_jwt_api()
