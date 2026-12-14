from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from django.test import SimpleTestCase
from jwt.algorithms import Algorithm, get_default_algorithms
from jwt.exceptions import InvalidAlgorithmError, InvalidKeyError
from jwt.utils import base64url_decode, base64url_encode
import jwt

from .. import algorithms, keys
from . import data

#: The seed of RFC 9964's example ML-DSA-65 key
RFC9964_SEED = bytes(32)


class MLDSA65AlgorithmTest(SimpleTestCase):
    def setUp(self) -> None:
        self.algorithm = algorithms.MLDSA65Algorithm()
        self.rfc_private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(RFC9964_SEED)
        self.rfc_public_key = self.rfc_private_key.public_key()

    def test_public_jwk_matches_rfc_example(self) -> None:
        self.assertEqual(
            self.algorithm.to_jwk(self.rfc_public_key, as_dict=True),
            {"kty": "AKP", "alg": "ML-DSA-65", "pub": data.RFC9964_MLDSA65_PUB},
        )

    def test_private_jwk_matches_rfc_example(self) -> None:
        self.assertEqual(
            self.algorithm.to_jwk(self.rfc_private_key, as_dict=True),
            {"kty": "AKP", "alg": "ML-DSA-65", "pub": data.RFC9964_MLDSA65_PUB, "priv": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        )

    def test_verifies_rfc_example_jws(self) -> None:
        header, payload, signature = data.RFC9964_MLDSA65_JWS.split(".")
        signing_input = f"{header}.{payload}".encode()
        self.assertTrue(self.algorithm.verify(signing_input, self.rfc_public_key, base64url_decode(signature)))
        self.assertFalse(self.algorithm.verify(signing_input + b"x", self.rfc_public_key, base64url_decode(signature)))

    def test_jwt_api_verifies_rfc_example_jws(self) -> None:
        pem = self.rfc_public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        payload = algorithms.jwt_api._jws.decode(data.RFC9964_MLDSA65_JWS, key=pem, algorithms=["ML-DSA-65"])
        self.assertEqual(payload.decode(), "It’s a dangerous business, Frodo, going out your door.")

    def test_sign_and_verify(self) -> None:
        signature = self.algorithm.sign(b"message", self.rfc_private_key)
        self.assertEqual(len(signature), 3309)
        self.assertTrue(self.algorithm.verify(b"message", self.rfc_public_key, signature))
        self.assertTrue(self.algorithm.verify(b"message", self.rfc_private_key, signature))
        other_key = mldsa.MLDSA65PrivateKey.generate().public_key()
        self.assertFalse(self.algorithm.verify(b"message", other_key, signature))
        self.assertFalse(self.algorithm.verify(b"message", self.rfc_public_key, signature[:-1]))

    def test_prepare_key(self) -> None:
        public_pem = keys.MLDSA65PublicKey(self.rfc_public_key).as_pem
        private_pem = keys.MLDSA65PrivateKey(self.rfc_private_key).as_pem
        for key in (public_pem, public_pem.decode(), self.rfc_public_key):
            with self.subTest(key=type(key)):
                self.assertEqual(self.algorithm.prepare_key(key), self.rfc_public_key)
        for key in (private_pem, private_pem.decode(), self.rfc_private_key):
            with self.subTest(key=type(key)):
                prepared = self.algorithm.prepare_key(key)
                self.assertIsInstance(prepared, mldsa.MLDSA65PrivateKey)
                self.assertEqual(prepared.public_key(), self.rfc_public_key)

    def test_prepare_key_rejects_other_keys(self) -> None:
        mldsa44_pem = mldsa.MLDSA44PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        for key in (data.PEM_PUBLIC_RSA, data.PEM_PUBLIC_ED25519, data.OPENSSH_ED25519, mldsa44_pem, b"not a key"):
            with self.subTest(key=key[:40]), self.assertRaises(InvalidKeyError):
                self.algorithm.prepare_key(key)

    def test_jwk_round_trip(self) -> None:
        self.assertEqual(self.algorithm.from_jwk(self.algorithm.to_jwk(self.rfc_public_key)), self.rfc_public_key)
        private_key = self.algorithm.from_jwk(self.algorithm.to_jwk(self.rfc_private_key))
        self.assertIsInstance(private_key, mldsa.MLDSA65PrivateKey)
        self.assertEqual(private_key.private_bytes_raw(), RFC9964_SEED)

    def test_from_jwk_rejects_malformed_keys(self) -> None:
        public_jwk = self.algorithm.to_jwk(self.rfc_public_key, as_dict=True)
        malformed: list[object] = [
            "not json",
            "[]",
            {**public_jwk, "kty": "OKP"},
            {**public_jwk, "alg": "ML-DSA-44"},
            {"kty": "AKP", "alg": "ML-DSA-65"},
            {**public_jwk, "pub": 5},
            {**public_jwk, "pub": public_jwk["pub"][:-8]},
            {**public_jwk, "pub": "!"},
            {**public_jwk, "priv": 5},
            {**public_jwk, "priv": "AAAA"},
            # A seed whose public key isn't the pub member
            {**public_jwk, "priv": base64url_encode(b"\x01" * 32).decode()},
        ]
        for jwk in malformed:
            with self.subTest(jwk=str(jwk)[:60]), self.assertRaises(InvalidKeyError):
                self.algorithm.from_jwk(jwk)


class JWTAPITest(SimpleTestCase):
    def setUp(self) -> None:
        self.private_key = keys.MLDSA65PrivateKey.generate()

    def test_encodes_and_decodes_ml_dsa_65(self) -> None:
        token = algorithms.jwt_api.encode({"username": "rusty"}, key=self.private_key.as_pem, algorithm="ML-DSA-65")
        self.assertEqual(jwt.get_unverified_header(token)["alg"], "ML-DSA-65")
        decoded = algorithms.jwt_api.decode(token, key=self.private_key.public_key.as_pem, algorithms=["ML-DSA-65"])
        self.assertEqual(decoded, {"username": "rusty"})

    def test_leaves_pyjwt_module_functions_alone(self) -> None:
        token = algorithms.jwt_api.encode({"username": "rusty"}, key=self.private_key.as_pem, algorithm="ML-DSA-65")
        with self.assertRaises(InvalidAlgorithmError):
            jwt.decode(token, key=self.private_key.public_key.as_pem, algorithms=["ML-DSA-65"])
        with self.assertRaises(NotImplementedError):
            jwt.encode({"username": "rusty"}, key=self.private_key.as_pem, algorithm="ML-DSA-65")

    def test_prefers_an_ml_dsa_65_algorithm_pyjwt_ships(self) -> None:
        upstream = mock.MagicMock(spec=Algorithm)
        with mock.patch("jwt.api_jws.get_default_algorithms", return_value={**get_default_algorithms(), "ML-DSA-65": upstream}):
            api = algorithms._build_jwt_api()
        self.assertIs(api._jws.get_algorithm_by_name("ML-DSA-65"), upstream)
