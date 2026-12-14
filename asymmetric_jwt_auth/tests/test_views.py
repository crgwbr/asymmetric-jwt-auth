import json

from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from .. import jwks
from ..keys import PublicKey
from . import data
from .support import requires_mldsa65


class JWKSViewTest(TestCase):
    def setUp(self):
        cache.clear()

    def test_no_keys(self):
        client = Client()
        response = client.get(reverse("asymmetric_jwt_auth:jwks"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            json.loads(response.content),
            {
                "keys": [],
            },
        )

    @override_settings(
        ASYMMETRIC_JWT_AUTH={
            "SIGNING_PUBLIC_KEYS": [data.PEM_PUBLIC_RSA, data.PEM_PUBLIC_RSA],
        }
    )
    def test_pem_keys(self):
        client = Client()
        response = client.get(reverse("asymmetric_jwt_auth:jwks"))
        self.assertEqual(response.status_code, 200)
        jwk = {
            "alg": "RS512",
            "e": "AQAB",
            "kid": "53c5b68c5ecba3e25df3f8326de6c0b0befb67e9217651a2f40e388f6567f056",
            "kty": "RSA",
            "n": "odxbRh5LOtoB3Shf6K3mRn7ME7Doo5Qm5h72ITt-E6U0l6qXGdVBTj0XhQVNnGjnZTGzU7IacIw1a_03qVHJfcc0Ki7ig7YSPMMl0WSp0m080YlsCZ-9g-WG6DrgjpGQU7yaBhNsKtR5DP20bm8411S9VLqV2GEOzBKpB10_lwhRZuv_Qj7obwSqdVCzMNb7t5LHqG0MxOF7BeYELXIqTEKFfWkZytXCAnmC9hk9RtzUZ_lryD1UgCHZ16gPtmPdFV7fuN8FBNrbaQCldz6V6HVDjsPVxPmVYswV8qInG8kJUpm48s9PAWfgi4HCGmJgn-Irbed2tlRf73jxyCgX0Q",
            "use": "sig",
        }
        self.assertEqual(
            json.loads(response.content),
            {
                "keys": [
                    jwk,
                    jwk,
                ],
            },
        )

    @override_settings(
        ASYMMETRIC_JWT_AUTH={
            "SIGNING_PUBLIC_KEYS": [
                PublicKey.load_pem(data.PEM_PUBLIC_RSA),
            ],
        }
    )
    def test_loaded_keys(self):
        client = Client()
        response = client.get(reverse("asymmetric_jwt_auth:jwks"))
        self.assertEqual(response.status_code, 200)
        jwk = {
            "alg": "RS512",
            "e": "AQAB",
            "kid": "53c5b68c5ecba3e25df3f8326de6c0b0befb67e9217651a2f40e388f6567f056",
            "kty": "RSA",
            "n": "odxbRh5LOtoB3Shf6K3mRn7ME7Doo5Qm5h72ITt-E6U0l6qXGdVBTj0XhQVNnGjnZTGzU7IacIw1a_03qVHJfcc0Ki7ig7YSPMMl0WSp0m080YlsCZ-9g-WG6DrgjpGQU7yaBhNsKtR5DP20bm8411S9VLqV2GEOzBKpB10_lwhRZuv_Qj7obwSqdVCzMNb7t5LHqG0MxOF7BeYELXIqTEKFfWkZytXCAnmC9hk9RtzUZ_lryD1UgCHZ16gPtmPdFV7fuN8FBNrbaQCldz6V6HVDjsPVxPmVYswV8qInG8kJUpm48s9PAWfgi4HCGmJgn-Irbed2tlRf73jxyCgX0Q",
            "use": "sig",
        }
        self.assertEqual(
            json.loads(response.content),
            {
                "keys": [
                    jwk,
                ],
            },
        )

    @override_settings(
        ASYMMETRIC_JWT_AUTH={
            "SIGNING_PUBLIC_KEYS": [
                data.PEM_PUBLIC_RSA_INVALID,
            ],
        }
    )
    def test_invalid_pem_keys(self):
        client = Client()
        response = client.get(reverse("asymmetric_jwt_auth:jwks"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            json.loads(response.content),
            {
                "keys": [],
            },
        )

    @requires_mldsa65
    @override_settings(
        ASYMMETRIC_JWT_AUTH={
            "SIGNING_PUBLIC_KEYS": [
                data.PEM_PUBLIC_MLDSA65,
                PublicKey.load_pem(data.PEM_PUBLIC_RSA),
            ],
        }
    )
    def test_mldsa65_keys(self) -> None:
        response = Client().get(reverse("asymmetric_jwt_auth:jwks"))
        self.assertEqual(response.status_code, 200)
        published = json.loads(response.content)["keys"]
        self.assertEqual(
            published[0],
            {
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "use": "sig",
                "kid": "c8f6f49d5dab4fa5a5815925a5143692af3c9ff24e3a12ae519d660c8b1970a3",
                "pub": data.RFC9964_MLDSA65_PUB,
            },
        )
        self.assertEqual(published[1]["kty"], "RSA")
        self.assertEqual([signing_key.key_id for signing_key in jwks._parse_signing_keys({"keys": published})], [jwk["kid"] for jwk in published])
