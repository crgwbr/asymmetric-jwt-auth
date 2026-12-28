"""
ML-DSA-65 JWT signatures (RFC 9964), which PyJWT doesn't ship yet.
"""

from collections.abc import Collection, Mapping
from typing import Any, Literal, overload
import json

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)
from jwt import PyJWS, PyJWT
from jwt.algorithms import Algorithm
from jwt.exceptions import InvalidKeyError
from jwt.types import JWKDict, Options
from jwt.utils import base64url_decode, base64url_encode
import jwt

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
        :raises InvalidKeyError: if ``jwk`` isn't an ML-DSA-65 ``AKP`` key with unpadded base64url members, or its
            ``priv`` seed doesn't belong to its ``pub`` key.
        """
        try:
            obj: object = json.loads(jwk) if isinstance(jwk, str) else jwk
        except ValueError:
            raise InvalidKeyError("Key is not valid JSON") from None
        if not isinstance(obj, dict):
            raise InvalidKeyError("Key is not a JSON object")
        public_key = read_akp_public_key(obj)
        if "priv" not in obj:
            return public_key
        try:
            private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(_decode_member(obj, "priv"))
        except (ValueError, UnsupportedAlgorithm) as e:
            raise InvalidKeyError(f"Invalid ML-DSA-65 seed: {e}") from e
        # A pub member that doesn't match the seed could otherwise be published or trusted in place of the real key
        if private_key.public_key() != public_key:
            raise InvalidKeyError("The pub member doesn't belong to the priv seed")
        return private_key


def read_akp_public_key(jwk: Mapping[str, object]) -> mldsa.MLDSA65PublicKey:
    """
    The ML-DSA-65 public key of an RFC 9964 ``AKP`` JWK. Any ``priv`` member is ignored.

    :raises InvalidKeyError: if ``jwk`` isn't an ML-DSA-65 ``AKP`` key, or its ``pub`` member isn't unpadded
        base64url of one.
    """
    if jwk.get("kty") != AKP_KEY_TYPE or jwk.get("alg") != ML_DSA_65:
        raise InvalidKeyError("Not an ML-DSA-65 AKP key")
    try:
        return mldsa.MLDSA65PublicKey.from_public_bytes(_decode_member(jwk, "pub"))
    except (ValueError, UnsupportedAlgorithm) as e:
        raise InvalidKeyError(f"Invalid ML-DSA-65 public key: {e}") from e


def _decode_member(jwk: Mapping[str, object], name: str) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise InvalidKeyError(f"The {name} member must be a string")
    decoded = base64url_decode(value)
    # PyJWT's decoder skips stray characters and padding, so only the one exact spelling of each value is accepted
    if base64url_encode(decoded).decode() != value:
        raise InvalidKeyError(f"The {name} member isn't unpadded base64url")
    return decoded


def _build_mldsa65_jws() -> PyJWS:
    jws = PyJWS()
    # One that PyJWT ships itself isn't replaced
    if ML_DSA_65 not in jws.get_algorithms():
        jws.register_algorithm(ML_DSA_65, MLDSA65Algorithm())
    return jws


#: Kept apart from PyJWT's module-level registry, so the algorithms other code in the project accepts don't change
_mldsa65_jws = _build_mldsa65_jws()
#: The registered-claim checks (``exp``, ``nbf``, ``aud`` and the rest) :func:`jwt.decode` makes, without its signature check
_CLAIM_CHECKS: Options = {**PyJWT().options, "verify_signature": False}


def encode_jwt(payload: dict[str, object], key: bytes, algorithm: str, headers: dict[str, str]) -> str:
    """
    Sign a JWT with :func:`jwt.encode`, or with ML-DSA-65, which PyJWT doesn't know.

    :param payload: the claims, as values ``json.dumps`` can write. Give times such as ``exp`` as Unix timestamps:
        only the algorithms PyJWT signs with accept a ``datetime``.
    :param key: the private key in PEM format, from its ``as_pem``.
    :param algorithm: one of the ``allowed_algorithms`` of the key's public key.
    :param headers: extra JOSE headers. Set ``kid`` to the public key's ``fingerprint`` if the verifier finds the key
        through the JWKS view.
    """
    if algorithm != ML_DSA_65:
        return jwt.encode(payload=payload, key=key, algorithm=algorithm, headers=headers)
    # The payload bytes jwt.encode would sign
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode()
    return _mldsa65_jws.encode(payload_bytes, key=key, algorithm=algorithm, headers=headers)


def decode_jwt(
    token: str,
    key: str,
    algorithms: list[str],
    *,
    audience: str | Collection[str] | None = None,
    issuer: str | Collection[str] | None = None,
    required_claims: str | Collection[str] = (),
) -> dict[str, Any]:
    """
    Verify and decode a JWT with :func:`jwt.decode`, given the algorithms of one key. For an ML-DSA-65 key, the
    signature is checked here, then the registered claims exactly as :func:`jwt.decode` checks them.

    Claims such as ``exp`` are only checked when the token has them, so list the ones it must have in
    ``required_claims``.

    :param key: the public key in PEM format, from its ``as_pem``.
    :param algorithms: the key's ``allowed_algorithms``. Never build this from the token's own ``alg`` header, which
        whoever made the token controls.
    :param audience: the audience the token must be for, or several of which it must name at least one. When ``None``,
        a token with an ``aud`` claim is refused, unless the claim is falsey (such as ``""``, ``[]`` or ``null``).
    :param issuer: the issuer the token must come from, or several of which it must name one. When ``None``, ``iss``
        isn't checked.
    :param required_claims: the name of a claim the token must have, or several names, all of which it must have.
    :raises jwt.InvalidTokenError: if the token doesn't verify.
    """
    # A string is a collection of its characters, so it would otherwise require a claim named after each one
    options: Options = {"require": [required_claims] if isinstance(required_claims, str) else list(required_claims)}
    if ML_DSA_65 in algorithms:
        _mldsa65_jws.decode_complete(token, key=key, algorithms=algorithms)
        options = {**_CLAIM_CHECKS, **options}
    payload: dict[str, Any] = jwt.decode(token, key=key, algorithms=algorithms, options=options, audience=audience, issuer=issuer)
    return payload
