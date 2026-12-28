from datetime import timedelta
from unittest import mock
import time

from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.test import TestCase
from django.utils import timezone
from freezegun import freeze_time
from jwt import PyJWKClient
import jwt

from .. import algorithms, jwks, keys, models, tokens
from . import data
from .support import requires_mldsa65


class ValidatePublicKeyTest(TestCase):
    def test_valid_rsa_pem(self):
        models.validate_public_key(data.PEM_PUBLIC_RSA.decode())

    def test_valid_ed25519_pem(self):
        models.validate_public_key(data.PEM_PUBLIC_ED25519.decode())

    def test_valid_rsa_openssh(self):
        models.validate_public_key(data.OPENSSH_RSA.decode())

    def test_valid_ed25519_openssh(self):
        models.validate_public_key(data.OPENSSH_ED25519.decode())

    def test_invalid_rsa_pem(self):
        with self.assertRaises(ValidationError):
            models.validate_public_key(data.PEM_PUBLIC_RSA_INVALID.decode())

    def test_invalid_ed25519_pem(self):
        with self.assertRaises(ValidationError):
            models.validate_public_key(data.PEM_PUBLIC_ED25519_INVALID.decode())

    def test_invalid_rsa_openssh(self):
        with self.assertRaises(ValidationError):
            models.validate_public_key(data.OPENSSH_RSA_INVALID.decode())

    def test_invalid_ed25519_openssh(self):
        with self.assertRaises(ValidationError):
            models.validate_public_key(data.OPENSSH_ED25519_INVALID.decode())


class IsExpiredTest(TestCase):
    @freeze_time("2026-01-01")
    def test_is_expired(self) -> None:
        now = timezone.now()
        for model in (models.PublicKey, models.JWKSEndpointTrust):
            for expires_on, is_expired in ((None, False), (now + timedelta(minutes=1), False), (now, True), (now - timedelta(minutes=1), True)):
                with self.subTest(model=model.__name__, expires_on=expires_on):
                    self.assertIs(model(expires_on=expires_on).is_expired, is_expired)


class PublicKeyTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="foo")

    def test_extract_comment(self):
        pub = models.PublicKey(user=self.user, key=data.OPENSSH_ED25519, comment="")
        pub.save()
        self.assertEqual(pub.comment, "crgwbr@foo")

    def test_update_last_used_datetime(self):
        pub = models.PublicKey(user=self.user, key=data.OPENSSH_ED25519)
        pub.save()
        self.assertEqual(pub.last_used_on, None)
        pub.update_last_used_datetime()
        # Check the first 19 digits (year – second precision) of ISO time: 2021-03-03T17:00:24
        self.assertEqual(pub.last_used_on.isoformat()[:19], timezone.now().isoformat()[:19])

    def test_get_key_ed25519(self):
        pub = models.PublicKey(user=self.user, key=data.OPENSSH_ED25519)
        pub.save()
        self.assertIsInstance(pub.get_key(), keys.Ed25519PublicKey)

    @requires_mldsa65
    def test_get_key_mldsa65(self) -> None:
        pub = models.PublicKey.objects.create(user=self.user, key=data.PEM_PUBLIC_MLDSA65.decode())
        self.assertIsInstance(pub.get_key(), keys.MLDSA65PublicKey)

    def test_get_loaded_key_rsa(self):
        pub = models.PublicKey(user=self.user, key=data.OPENSSH_RSA, comment="")
        pub.save()
        self.assertIsInstance(pub.get_key(), keys.RSAPublicKey)

    def test_get_loaded_key_invalid(self):
        pub = models.PublicKey(user=self.user, key=data.OPENSSH_ED25519_INVALID)
        pub.save()
        with self.assertRaises(ValueError):
            pub.get_key()


class JWKSEndpointTrustTest(TestCase):
    def setUp(self) -> None:
        refresh_worker = mock.patch.object(jwks, "_refresh_worker")
        refresh_worker.start()
        self.addCleanup(refresh_worker.stop)
        self.user = User.objects.create_user(username="foo")
        self.jwks = models.JWKSEndpointTrust.objects.create(
            user=self.user,
            jwks_url="https://dev-87evx9ru.auth0.com/.well-known/jwks.json",
        )

    def test_get_signing_key(self):
        untrusted_token = tokens.UntrustedToken(
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6Ik5FRTFRVVJCT1RNNE16STVSa0ZETlRZeE9UVTFNRGcyT0Rnd1EwVXpNVGsxUWpZeVJrUkZRdyJ9.eyJpc3MiOiJodHRwczovL2Rldi04N2V2eDlydS5hdXRoMC5jb20vIiwic3ViIjoiYVc0Q2NhNzl4UmVMV1V6MGFFMkg2a0QwTzNjWEJWdENAY2xpZW50cyIsImF1ZCI6Imh0dHBzOi8vZXhwZW5zZXMtYXBpIiwiaWF0IjoxNTcyMDA2OTU0LCJleHAiOjE1NzIwMDY5NjQsImF6cCI6ImFXNENjYTc5eFJlTFdVejBhRTJINmtEME8zY1hCVnRDIiwiZ3R5IjoiY2xpZW50LWNyZWRlbnRpYWxzIn0.PUxE7xn52aTCohGiWoSdMBZGiYAHwE5FYie0Y1qUT68IHSTXwXVd6hn02HTah6epvHHVKA2FqcFZ4GGv5VTHEvYpeggiiZMgbxFrmTEY0csL6VNkX1eaJGcuehwQCRBKRLL3zKmA5IKGy5GeUnIbpPHLHDxr-GXvgFzsdsyWlVQvPX2xjeaQ217r2PtxDeqjlf66UYl6oY6AqNS8DH3iryCvIfCcybRZkc_hdy-6ZMoKT6Piijvk_aXdm7-QQqKJFHLuEqrVSOuBqqiNfVrG27QzAPuPOxvfXTVLXL2jek5meH6n-VWgrBdoMFH93QEszEDowDAEhQPHVs0xj7SIzA"
        )
        signing_key = self.jwks.get_signing_key(untrusted_token)
        self.assertIsInstance(signing_key, keys.RSAPublicKey)
        data = jwt.decode(
            untrusted_token.token,
            signing_key.as_pem,
            algorithms=["RS256"],
            audience="https://expenses-api",
            options={"verify_exp": False},
        )
        self.assertEqual(
            data,
            {
                "iss": "https://dev-87evx9ru.auth0.com/",
                "sub": "aW4Cca79xReLWUz0aE2H6kD0O3cXBVtC@clients",
                "aud": "https://expenses-api",
                "iat": 1572006954,
                "exp": 1572006964,
                "azp": "aW4Cca79xReLWUz0aE2H6kD0O3cXBVtC",
                "gty": "client-credentials",
            },
        )

    def _check_standard_claims_token(self, private_key: keys.FacadePrivateKey) -> None:
        public_key = private_key.public_key
        claims: dict[str, object] = {"iss": "client-1", "sub": "client-1", "aud": "https://auth.example.com/token", "exp": int(time.time()) + 60, "jti": "a"}
        token = algorithms.encode_jwt(claims, key=private_key.as_pem, algorithm=public_key.allowed_algorithms[0], headers={"kid": public_key.fingerprint})
        # Not the URL other tests use, whose cached key set this would replace
        self.jwks.jwks_url = "https://client.example.com/.well-known/jwks.json"
        cache.clear()
        with mock.patch.object(jwks, "_fetch_jwks", return_value={"keys": [public_key.as_jwk]}):
            found_key = self.jwks.get_signing_key(tokens.UntrustedToken(token))
        self.assertEqual(found_key.as_pem, public_key.as_pem)
        checked = algorithms.decode_jwt(
            token,
            key=found_key.as_pem.decode(),
            algorithms=found_key.allowed_algorithms,
            audience="https://auth.example.com/token",
            issuer="client-1",
            required_claims=("iss", "sub", "aud", "exp", "jti"),
        )
        self.assertEqual(checked, claims)

    def test_standard_claims_token_rsa(self) -> None:
        self._check_standard_claims_token(keys.RSAPrivateKey.generate())

    @requires_mldsa65
    def test_standard_claims_token_mldsa65(self) -> None:
        self._check_standard_claims_token(keys.MLDSA65PrivateKey.generate())

    def test_jwks_client_is_deprecated(self) -> None:
        with self.assertWarns(DeprecationWarning):
            client = self.jwks.jwks_client
        self.assertIsInstance(client, PyJWKClient)
        with self.assertWarns(DeprecationWarning):
            self.assertIs(models.get_jwks_client(self.jwks.jwks_url), client)
