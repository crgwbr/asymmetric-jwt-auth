from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from .. import models
from . import data


class AdminTest(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_superuser(username="diane", password="password")
        self.client.force_login(self.user)

    def test_expires_on_is_shown(self) -> None:
        public_key = models.PublicKey.objects.create(user=self.user, key=data.PEM_PUBLIC_ED25519.decode(), expires_on=timezone.now())
        jwks_endpoint = models.JWKSEndpointTrust.objects.create(user=self.user, jwks_url="https://example.com/.well-known/jwks.json", expires_on=timezone.now())
        for obj in (public_key, jwks_endpoint):
            url_name = f"admin:asymmetric_jwt_auth_{obj._meta.model_name}"
            with self.subTest(model=obj._meta.model_name):
                self.assertContains(self.client.get(reverse(f"{url_name}_changelist")), "column-expires_on")
                self.assertContains(self.client.get(reverse(f"{url_name}_change", args=(obj.pk,))), 'name="expires_on_0"')
