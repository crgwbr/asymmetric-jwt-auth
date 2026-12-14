from collections.abc import Collection
from functools import cached_property
import logging
import time

import jwt

from . import get_setting, keys
from .algorithms import decode_jwt, encode_jwt
from .nonce import get_nonce_backend

logger = logging.getLogger(__name__)


class Token:
    """
    Represents a JWT that's either been constructed by our code or has been
    verified to be valid.
    """

    username: str
    timestamp: int

    def __init__(self, username: str, timestamp: int | None = None):
        self.username = username
        self.timestamp = int(time.time()) if timestamp is None else timestamp

    def create_auth_header(self, private_key: keys.FacadePrivateKey) -> str:
        """
        Create an HTTP Authorization header
        """

        auth_method = get_setting("AUTH_METHOD")
        token = self.sign(private_key)
        return f"{auth_method} {token}"

    def sign(self, private_key: keys.FacadePrivateKey) -> str:
        """
        Create and return signed authentication JWT
        """
        public_key = private_key.public_key
        algorithm = public_key.allowed_algorithms[0]
        nonce = get_nonce_backend().generate_nonce()
        kid = public_key.fingerprint
        # Build and sign claim data
        token_data = {
            "username": self.username,
            "time": self.timestamp,
            "nonce": nonce,
        }
        headers = {
            "kid": kid,
        }
        token = encode_jwt(
            payload=token_data,
            key=private_key.as_pem,
            algorithm=algorithm,
            headers=headers,
        )
        return token


class UntrustedToken:
    """
    Represents a JWT received from user input (and not yet trusted)
    """

    token: str

    def __init__(self, token: str):
        self.token = token

    def has_supported_algorithm(self, algorithms: Collection[str] = keys.SUPPORTED_ALGORITHMS) -> bool:
        """
        Check whether the JWT's (unverified) ``alg`` header names one of the given algorithms. A token that
        fails this check can never be verified by a key that only accepts those algorithms.
        """
        alg = self._unverified_header.get("alg")
        return isinstance(alg, str) and alg in algorithms

    def get_claimed_key_id(self) -> None | str:
        """
        Get the (unverified) ``kid`` header of the JWT, if it has one.
        """
        kid = self._unverified_header.get("kid")
        if isinstance(kid, str):
            return kid
        return None

    @cached_property
    def _unverified_header(self) -> dict[str, object]:
        # Parsed once, so header lookups cost the same however many of them a code path makes
        try:
            return jwt.get_unverified_header(self.token)
        except jwt.InvalidTokenError:
            return {}

    def get_claimed_username(self) -> None | str:
        """
        Given a JWT, get the username that it is claiming to be `without verifying that the signature is valid`.

        :return: Username, or ``None`` if the token is malformed or doesn't claim a username
        """
        try:
            unverified_data = jwt.decode(self.token, options={"verify_signature": False})
        except jwt.InvalidTokenError:
            logger.debug("JWT could not be decoded")
            return None
        username = unverified_data.get("username")
        if isinstance(username, str):
            return username
        return None

    def verify(self, public_key: keys.FacadePublicKey) -> None | Token:
        """
        Verify the validity of the given JWT using the given public key.
        """
        try:
            token_data = decode_jwt(
                token=self.token,
                key=public_key.as_pem.decode(),
                algorithms=public_key.allowed_algorithms,
            )
        except jwt.InvalidTokenError:
            logger.debug("JWT failed verification")
            return None

        claimed_username = token_data.get("username")
        claimed_time = token_data.get("time", 0)
        claimed_nonce = token_data.get("nonce")

        # Ensure fields aren't blank
        if not claimed_username or not claimed_time or not claimed_nonce:
            return None

        # Ensure time is a unix timestamp
        if not isinstance(claimed_time, int | float):
            logger.debug("Claimed time is not a number")
            return None

        # Ensure time is within acceptable bounds
        current_time = time.time()
        timestamp_tolerance = get_setting("TIMESTAMP_TOLERANCE")
        min_time, max_time = (
            current_time - timestamp_tolerance,
            current_time + timestamp_tolerance,
        )
        if not min_time <= claimed_time <= max_time:
            logger.debug("Claimed time is outside of allowable tolerances")
            return None
        claimed_time = int(claimed_time)

        # Ensure nonce is unique
        nonce_backend = get_nonce_backend()
        if not nonce_backend.validate_nonce(claimed_username, claimed_time, claimed_nonce):
            logger.debug("Claimed nonce failed to validate")
            return None

        # If we've gotten this far, the token is valid
        nonce_backend.log_used_nonce(claimed_username, claimed_time, claimed_nonce)
        return Token(claimed_username, claimed_time)
