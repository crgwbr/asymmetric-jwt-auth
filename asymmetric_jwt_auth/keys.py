from typing import Any, Union
import hashlib
import os

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    PrivateKeyTypes,
    PublicKeyTypes,
)
from cryptography.hazmat.primitives.serialization import SSHPublicKeyTypes

from .algorithms import ML_DSA_65, akp_public_jwk
from .utils import long_to_base64

FacadePrivateKey = Union["RSAPrivateKey", "Ed25519PrivateKey", "MLDSA65PrivateKey"]
FacadePublicKey = Union["RSAPublicKey", "Ed25519PublicKey", "MLDSA65PublicKey"]

#: JWT signing algorithms accepted for RSA keys, most preferred first
RSA_ALGORITHMS = ("RS512", "RS384", "RS256")
#: JWT signing algorithms accepted for Ed25519 keys
ED25519_ALGORITHMS = ("EdDSA",)
#: JWT signing algorithms accepted for ML-DSA-65 keys
MLDSA65_ALGORITHMS = (ML_DSA_65,)
#: Every JWT signing algorithm that some supported key type can verify
SUPPORTED_ALGORITHMS = frozenset(RSA_ALGORITHMS + ED25519_ALGORITHMS + MLDSA65_ALGORITHMS)


class PublicKey[PublicKeyType: rsa.RSAPublicKey | ed25519.Ed25519PublicKey | mldsa.MLDSA65PublicKey]:
    """Represents a public key"""

    _key: PublicKeyType

    @staticmethod
    def from_cryptography_pubkey(pubkey: PublicKeyTypes | SSHPublicKeyTypes) -> FacadePublicKey:
        if isinstance(pubkey, rsa.RSAPublicKey):
            return RSAPublicKey(pubkey)
        if isinstance(pubkey, ed25519.Ed25519PublicKey):
            return Ed25519PublicKey(pubkey)
        if isinstance(pubkey, mldsa.MLDSA65PublicKey):
            return MLDSA65PublicKey(pubkey)
        raise TypeError(f"Unknown key type: {pubkey}")

    @classmethod
    def load_pem(cls, pem: bytes) -> FacadePublicKey:
        """
        Load a PEM-format public key
        """
        privkey = serialization.load_pem_public_key(pem)
        return cls.from_cryptography_pubkey(privkey)

    @classmethod
    def load_openssh(cls, key: bytes) -> FacadePublicKey:
        """
        Load a openssh-format public key
        """
        privkey = serialization.load_ssh_public_key(key)
        return cls.from_cryptography_pubkey(privkey)

    @classmethod
    def load_serialized_public_key(cls, key: bytes) -> tuple[Exception | None, FacadePublicKey | None]:
        """
        Load a PEM or openssh format public key. A key of a type ``cryptography``'s OpenSSL can't use, such as
        ML-DSA-65 before OpenSSL 3.5, gives an ``UnsupportedAlgorithm`` exception rather than a parse error.
        """
        exc: Exception | None = None
        for loader in (cls.load_pem, cls.load_openssh):
            try:
                return None, loader(key)
            except Exception as e:  # noqa: BLE001
                if not isinstance(exc, UnsupportedAlgorithm):
                    exc = e
        return exc, None

    @property
    def as_pem(self) -> bytes:
        """
        Get the public key as a PEM-formatted byte string
        """
        pem_bytes = self._key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return pem_bytes

    @property
    def as_jwk(self) -> dict[str, str]:  # pragma: no cover
        """
        Return the public key in JWK format
        """
        raise NotImplementedError("Subclass does not implement as_jwk method")

    @property
    def fingerprint(self) -> str:
        """
        Get a sha256 fingerprint of the key.
        """
        return hashlib.sha256(self.as_pem).hexdigest()

    @property
    def allowed_algorithms(self) -> list[str]:  # pragma: no cover
        """
        Return a list of allowed JWT algorithms for this key, in order of most to least preferred.
        """
        raise NotImplementedError("Subclass does not implement allowed_algorithms method")


class RSAPublicKey(PublicKey[rsa.RSAPublicKey]):
    """Represents an RSA public key"""

    def __init__(self, key: rsa.RSAPublicKey):
        self._key = key

    @property
    def key_size(self) -> int:
        """
        Size of the key's modulus, in bits
        """
        return self._key.key_size

    @property
    def as_jwk(self) -> dict[str, str]:
        """
        Return the public key in JWK format
        """
        public_numbers = self._key.public_numbers()
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": self.allowed_algorithms[0],
            "kid": self.fingerprint,
            "n": long_to_base64(public_numbers.n),
            "e": long_to_base64(public_numbers.e),
        }

    @property
    def allowed_algorithms(self) -> list[str]:
        return list(RSA_ALGORITHMS)


class Ed25519PublicKey(PublicKey[ed25519.Ed25519PublicKey]):
    """Represents an Ed25519 public key"""

    def __init__(self, key: ed25519.Ed25519PublicKey):
        self._key = key

    @property
    def allowed_algorithms(self) -> list[str]:
        return list(ED25519_ALGORITHMS)


class MLDSA65PublicKey(PublicKey[mldsa.MLDSA65PublicKey]):
    """
    Represents an ML-DSA-65 public key. It loads from PEM only, since ``cryptography`` can't read or write ML-DSA-65
    keys in OpenSSH format.
    """

    def __init__(self, key: mldsa.MLDSA65PublicKey):
        self._key = key

    @property
    def as_jwk(self) -> dict[str, str]:
        """
        Return the public key as an RFC 9964 ``AKP`` JWK
        """
        return {
            **akp_public_jwk(self._key),
            "use": "sig",
            "kid": self.fingerprint,
        }

    @property
    def allowed_algorithms(self) -> list[str]:
        return list(MLDSA65_ALGORITHMS)


class PrivateKey[PrivateKeyType: rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey | mldsa.MLDSA65PrivateKey]:
    """Represents a private key"""

    _key: PrivateKeyType

    @staticmethod
    def from_cryptography_privkey(privkey: PrivateKeyTypes) -> FacadePrivateKey:
        if isinstance(privkey, rsa.RSAPrivateKey):
            return RSAPrivateKey(privkey)
        if isinstance(privkey, ed25519.Ed25519PrivateKey):
            return Ed25519PrivateKey(privkey)
        if isinstance(privkey, mldsa.MLDSA65PrivateKey):
            return MLDSA65PrivateKey(privkey)
        raise TypeError("Unknown key type")

    @classmethod
    def load_pem_from_file(
        cls,
        filepath: os.PathLike[Any],
        password: bytes | None = None,
    ) -> FacadePrivateKey:
        """
        Load a PEM-format private key from disk.
        """
        with open(filepath, "rb") as fh:
            key_bytes = fh.read()
        return cls.load_pem(key_bytes, password=password)

    @classmethod
    def load_pem(cls, pem: bytes, password: bytes | None = None) -> FacadePrivateKey:
        """
        Load a PEM-format private key
        """
        privkey = serialization.load_pem_private_key(pem, password=password)
        return cls.from_cryptography_privkey(privkey)

    @property
    def as_pem(self) -> bytes:
        pem_bytes = self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return pem_bytes

    @property
    def public_key(self) -> FacadePublicKey:  # pragma: no cover
        raise NotImplementedError()


class RSAPrivateKey(PrivateKey[rsa.RSAPrivateKey]):
    """Represents an RSA private key"""

    pubkey_cls = RSAPublicKey

    @classmethod
    def generate(cls, size: int = 3072, public_exponent: int = 65537) -> "RSAPrivateKey":
        """
        Generate an RSA private key.
        """
        private = rsa.generate_private_key(public_exponent=public_exponent, key_size=size)
        return cls(private)

    def __init__(self, key: rsa.RSAPrivateKey):
        self._key = key

    @property
    def public_key(self) -> FacadePublicKey:
        public = self._key.public_key()
        return self.pubkey_cls(public)


class Ed25519PrivateKey(PrivateKey[ed25519.Ed25519PrivateKey]):
    """Represents an Ed25519 private key"""

    pubkey_cls = Ed25519PublicKey

    @classmethod
    def generate(cls) -> "Ed25519PrivateKey":
        """
        Generate an Ed25519 private key.
        """
        private = ed25519.Ed25519PrivateKey.generate()
        return cls(private)

    def __init__(self, key: ed25519.Ed25519PrivateKey):
        self._key = key

    @property
    def public_key(self) -> FacadePublicKey:
        public = self._key.public_key()
        return self.pubkey_cls(public)


class MLDSA65PrivateKey(PrivateKey[mldsa.MLDSA65PrivateKey]):
    """Represents an ML-DSA-65 private key"""

    pubkey_cls = MLDSA65PublicKey

    @classmethod
    def generate(cls) -> "MLDSA65PrivateKey":
        """
        Generate an ML-DSA-65 private key.
        """
        private = mldsa.MLDSA65PrivateKey.generate()
        return cls(private)

    def __init__(self, key: mldsa.MLDSA65PrivateKey):
        self._key = key

    @property
    def public_key(self) -> FacadePublicKey:
        public = self._key.public_key()
        return self.pubkey_cls(public)
