from datetime import UTC, datetime, timedelta
from unittest import mock
import hmac
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from django.test import SimpleTestCase
from jwt.algorithms import Algorithm, get_default_algorithms
from jwt.exceptions import (
    ExpiredSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
    MissingRequiredClaimError,
)
from jwt.utils import base64url_decode, base64url_encode
import jwt

from .. import algorithms, keys
from . import data
from .support import requires_mldsa65

#: The seed of RFC 9964's example ML-DSA-65 key
RFC9964_SEED = bytes(32)
_BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _with_stray_bits(value: str) -> str:
    """``value`` with an unused low bit of its last character set, which decodes to the same bytes"""
    return value[:-1] + _BASE64URL_ALPHABET[_BASE64URL_ALPHABET.index(value[-1]) + 1]


@requires_mldsa65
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
        private_jwk = self.algorithm.to_jwk(self.rfc_private_key, as_dict=True)
        malformed: list[object] = [
            "not json",
            "[]",
            {**public_jwk, "kty": "OKP"},
            {**public_jwk, "alg": "ML-DSA-44"},
            {"kty": "AKP", "alg": "ML-DSA-65"},
            {**public_jwk, "pub": 5},
            {**public_jwk, "pub": public_jwk["pub"][:-8]},
            {**public_jwk, "pub": public_jwk["pub"] + "="},
            {**public_jwk, "pub": "." + public_jwk["pub"]},
            {**public_jwk, "pub": _with_stray_bits(public_jwk["pub"])},
            {**public_jwk, "pub": "!"},
            {**public_jwk, "priv": None},
            {**public_jwk, "priv": 5},
            {**public_jwk, "priv": "AAAA"},
            {**private_jwk, "priv": private_jwk["priv"] + "="},
            # A seed whose public key isn't the pub member
            {**public_jwk, "priv": base64url_encode(b"\x01" * 32).decode()},
        ]
        for jwk in malformed:
            with self.subTest(jwk=str(jwk)[:60]), self.assertRaises(InvalidKeyError):
                self.algorithm.from_jwk(jwk)


class JWTTest(SimpleTestCase):
    def setUp(self) -> None:
        self.ed25519_key = keys.Ed25519PrivateKey.generate()
        self.payload: dict[str, object] = {"username": "rusty", "time": 1614974974, "nonce": "yVJ0MVWhqPQ"}

    def test_other_algorithms_use_pyjwt(self) -> None:
        token = algorithms.encode_jwt(self.payload, key=self.ed25519_key.as_pem, algorithm="EdDSA", headers={"kid": "a"})
        self.assertEqual(token, jwt.encode(payload=self.payload, key=self.ed25519_key.as_pem, algorithm="EdDSA", headers={"kid": "a"}))
        with mock.patch.object(algorithms.jwt, "decode", wraps=jwt.decode) as decode:
            algorithms.decode_jwt(token, key=self.ed25519_key.public_key.as_pem.decode(), algorithms=["EdDSA"])
        decode.assert_called_once_with(
            token, key=self.ed25519_key.public_key.as_pem.decode(), algorithms=["EdDSA"], options={"require": []}, audience=None, issuer=None
        )

    def test_leaves_pyjwt_global_algorithms_alone(self) -> None:
        def global_algorithms() -> dict[str, Algorithm]:
            registry = jwt.api_jws._jws_global_obj
            return {name: registry.get_algorithm_by_name(name) for name in registry.get_algorithms()}

        before = global_algorithms()
        algorithms._build_mldsa65_jws()
        self.assertEqual(global_algorithms(), before)

    def test_prefers_an_ml_dsa_65_algorithm_pyjwt_ships(self) -> None:
        upstream = mock.MagicMock(spec=Algorithm)
        with mock.patch("jwt.api_jws.get_default_algorithms", return_value={**get_default_algorithms(), "ML-DSA-65": upstream}):
            jws = algorithms._build_mldsa65_jws()
        self.assertIs(jws.get_algorithm_by_name("ML-DSA-65"), upstream)


@requires_mldsa65
class MLDSA65JWTTest(SimpleTestCase):
    def setUp(self) -> None:
        self.private_key = keys.MLDSA65PrivateKey.generate()
        self.public_pem = self.private_key.public_key.as_pem.decode()
        self.ed25519_key = keys.Ed25519PrivateKey.generate()

    def encode(self, private_key: keys.FacadePrivateKey, payload: dict[str, object]) -> str:
        return algorithms.encode_jwt(payload, key=private_key.as_pem, algorithm=private_key.public_key.allowed_algorithms[0], headers={})

    def decode(self, private_key: keys.FacadePrivateKey, token: str) -> dict[str, object]:
        public_key = private_key.public_key
        return algorithms.decode_jwt(token, key=public_key.as_pem.decode(), algorithms=public_key.allowed_algorithms)

    def test_round_trip(self) -> None:
        payload: dict[str, object] = {"username": "rusty", "time": 1614974974}
        token = self.encode(self.private_key, payload)
        self.assertEqual(jwt.get_unverified_header(token), {"alg": "ML-DSA-65", "typ": "JWT"})
        self.assertEqual(token.split(".")[1], self.encode(self.ed25519_key, payload).split(".")[1])
        self.assertEqual(self.decode(self.private_key, token), payload)

    def test_wrong_key_is_refused(self) -> None:
        token = self.encode(keys.MLDSA65PrivateKey.generate(), {"username": "rusty"})
        with self.assertRaises(InvalidSignatureError):
            self.decode(self.private_key, token)

    def test_registered_claims_are_checked_as_for_other_algorithms(self) -> None:
        now = datetime.now(tz=UTC)
        claim_sets: list[dict[str, object]] = [
            {"exp": int((now - timedelta(minutes=1)).timestamp())},
            {"nbf": int((now + timedelta(minutes=1)).timestamp())},
            {"iat": "not a number"},
            {"aud": "somebody"},
        ]
        for claims in claim_sets:
            with self.subTest(claims=claims):
                payload = {"username": "rusty", **claims}
                with self.assertRaises(InvalidTokenError) as expected:
                    self.decode(self.ed25519_key, self.encode(self.ed25519_key, payload))
                with self.assertRaises(type(expected.exception)):
                    self.decode(self.private_key, self.encode(self.private_key, payload))
        future = int((now + timedelta(minutes=1)).timestamp())
        self.assertEqual(self.decode(self.private_key, self.encode(self.private_key, {"exp": future})), {"exp": future})


class StandardClaimsTest(SimpleTestCase):
    audience = "https://auth.example.com/token"
    required_claims = ("iss", "sub", "aud", "exp", "jti")
    private_key: keys.FacadePrivateKey

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.private_key = cls.generate_key()
        cls.public_key = cls.private_key.public_key

    @classmethod
    def generate_key(cls) -> keys.FacadePrivateKey:
        return keys.RSAPrivateKey.generate()

    def claims(self, **changes: object) -> dict[str, object]:
        claims: dict[str, object] = {
            "iss": "client-1",
            "sub": "client-1",
            "aud": self.audience,
            "exp": int((datetime.now(tz=UTC) + timedelta(minutes=1)).timestamp()),
            "jti": "yVJ0MVWhqPQ",
        }
        return {**claims, **changes}

    def sign(self, claims: dict[str, object]) -> str:
        return algorithms.encode_jwt(claims, key=self.private_key.as_pem, algorithm=self.public_key.allowed_algorithms[0], headers={})

    def check(self, token: str, **kwargs: object) -> dict[str, object]:
        expected: dict[str, object] = {"audience": self.audience, "issuer": "client-1", "required_claims": self.required_claims}
        return algorithms.decode_jwt(token, key=self.public_key.as_pem.decode(), algorithms=self.public_key.allowed_algorithms, **{**expected, **kwargs})

    def test_valid_token(self) -> None:
        for aud in (self.audience, ["https://other.example.com", self.audience]):
            with self.subTest(aud=aud):
                claims = self.claims(aud=aud)
                self.assertEqual(self.check(self.sign(claims)), claims)

    def test_any_expected_audience_or_issuer_matches(self) -> None:
        claims = self.claims()
        checked = self.check(self.sign(claims), audience=["https://auth.example.com", self.audience], issuer=["client-0", "client-1"])
        self.assertEqual(checked, claims)

    def test_wrong_audience(self) -> None:
        for aud in ("https://other.example.com", ["https://other.example.com"], self.audience + "/", {"a": 1}):
            with self.subTest(aud=aud), self.assertRaises(InvalidAudienceError):
                self.check(self.sign(self.claims(aud=aud)))

    def test_no_expected_audience_matches_nothing(self) -> None:
        for audience in (None, []):
            with self.subTest(audience=audience), self.assertRaises(InvalidAudienceError):
                self.check(self.sign(self.claims()), audience=audience)

    def test_wrong_issuer(self) -> None:
        for issuer in ("client-2", ["client-2"], []):
            with self.subTest(issuer=issuer), self.assertRaises(InvalidIssuerError):
                self.check(self.sign(self.claims()), issuer=issuer)

    def test_missing_required_claim(self) -> None:
        for name in self.required_claims:
            claims = self.claims()
            del claims[name]
            with self.subTest(claim=name), self.assertRaises(MissingRequiredClaimError) as raised:
                self.check(self.sign(claims))
            self.assertEqual(raised.exception.claim, name)

    def test_a_string_is_one_value(self) -> None:
        # A claim for each letter, so splitting the name up would find them all
        without_exp = self.claims(e=1, x=1, p=1)
        del without_exp["exp"]
        with self.assertRaises(MissingRequiredClaimError) as raised:
            self.check(self.sign(without_exp), required_claims="exp")
        self.assertEqual(raised.exception.claim, "exp")
        claims = self.claims()
        self.assertEqual(self.check(self.sign(claims), required_claims="exp"), claims)
        for part in ("h", "https://auth.example.com"):
            with self.subTest(aud=part), self.assertRaises(InvalidAudienceError):
                self.check(self.sign(self.claims(aud=part)))
        for part in ("c", "client"):
            with self.subTest(iss=part), self.assertRaises(InvalidIssuerError):
                self.check(self.sign(self.claims(iss=part)))

    def test_falsey_audience_claim_counts_as_none(self) -> None:
        for aud in ("", [], None, False, 0):
            claims = self.claims(aud=aud)
            with self.subTest(aud=aud):
                self.assertEqual(self.check(self.sign(claims), audience=None, required_claims=()), claims)
                with self.assertRaises(MissingRequiredClaimError):
                    self.check(self.sign(claims))

    def test_expired_token(self) -> None:
        expired = int((datetime.now(tz=UTC) - timedelta(minutes=1)).timestamp())
        with self.assertRaises(ExpiredSignatureError):
            self.check(self.sign(self.claims(exp=expired)))

    def test_header_cant_widen_the_keys_algorithms(self) -> None:
        payload = self.sign(self.claims()).split(".")[1]
        for alg in ("none", "HS256", "PS256", "ES256"):
            header = base64url_encode(json.dumps({"alg": alg, "typ": "JWT"}).encode()).decode()
            # What an attacker who treats the public key as an HMAC secret would send
            signature = hmac.digest(self.public_key.as_pem, f"{header}.{payload}".encode(), "sha256")
            with self.subTest(alg=alg), self.assertRaises(InvalidAlgorithmError):
                self.check(f"{header}.{payload}.{base64url_encode(signature).decode()}")


@requires_mldsa65
class MLDSA65StandardClaimsTest(StandardClaimsTest):
    @classmethod
    def generate_key(cls) -> keys.FacadePrivateKey:
        return keys.MLDSA65PrivateKey.generate()
