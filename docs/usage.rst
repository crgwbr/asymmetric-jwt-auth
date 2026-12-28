Usage
=====

Unencrypted Private Key File
----------------------------

Here’s an example of making a request to a server using a JWT authentication header and the `requests`_ HTTP client library.

.. code:: python

    from asymmetric_jwt_auth.keys import PrivateKey
    from asymmetric_jwt_auth.tokens import Token
    import requests

    # Load an RSA private key from file
    privkey = PrivateKey.load_pem_from_file('~/.ssh/id_rsa')
    # This is the user to authenticate as on the server
    auth = Token(username='crgwbr').create_auth_header(privkey)

    r = requests.get('http://example.com/api/endpoint/', headers={
        'Authorization': auth,
    })


Encrypted Private Key File
--------------------------

This method also supports using an encrypted private key.

.. code:: python

    from asymmetric_jwt_auth.keys import PrivateKey
    from asymmetric_jwt_auth.tokens import Token
    import requests

    # Load an RSA private key from file
    privkey = PrivateKey.load_pem_from_file('~/.ssh/id_rsa',
        password='somepassphrase')
    # This is the user to authenticate as on the server
    auth = Token(username='crgwbr').create_auth_header(privkey)

    r = requests.get('http://example.com/api/endpoint/', headers={
        'Authorization': auth
    })


Private Key File String
-----------------------

If already you have the public key as a string, you can work directly with that instead of using a key file.

.. code:: python

    from asymmetric_jwt_auth.keys import PrivateKey
    from asymmetric_jwt_auth.tokens import Token
    import requests

    MY_KEY = """-----BEGIN PRIVATE KEY-----
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCh3FtGHks62gHd
    KF/oreZGfswTsOijlCbmHvYhO34TpTSXqpcZ1UFOPReFBU2caOdlMbNTshpwjDVr
    /TepUcl9xzQqLuKDthI8wyXRZKnSbTzRiWwJn72D5YboOuCOkZBTvJoGE2wq1HkM
    /bRubzjXVL1UupXYYQ7MEqkHXT+XCFFm6/9CPuhvBKp1ULMw1vu3kseobQzE4XsF
    5gQtcipMQoV9aRnK1cICeYL2GT1G3NRn+WvIPVSAIdnXqA+2Y90VXt+43wUE2ttp
    AKV3PpXodUOOw9XE+ZVizBXyoicbyQlSmbjyz08BZ+CLgcIaYmCf4itt53a2VF/v
    ePHIKBfRAgMBAAECggEBAIUeIGbzhTWalEvZ578KPkeeAqLzLPFTaAZ8UjqUniT0
    CuPtZaXWUIZTEiPRb7oCQMRl8rET2lDTzx/IOl3jqM3r5ggHVT2zoR4d9N1YZ55r
    Psipt5PWr1tpiuE1gvdd2hA0HYx/rscuxXucsCbfDCV0SN4FMjWp5SyK8D7hPuor
    ms6EJ+JgNWGJvVKbnBXrtfZtBaTW4BuIu8f2WxuHG3ngQl4jRR8Jnh5JniMROxy8
    MMx3/NmiU3hfhnhU2l1tQTn1t9cvciOF+DrZjdv30h1NPbexL+UczXFWb2aAYMtC
    89iNadfqPdMIZF86Xg1dgLaYGOUa7K1xSCuspvUI2lECgYEA1tV9fwSgNcWqBwS5
    TisaqErVohBGqWB+74NOq6SfV9zM226QtrrU8yNlAhxQfwjDtqnAon3NtvZENula
    dsev99JLjtJFfV7jsqgz/ybEJ3tkEM/EiQU+eGfp58Dq3WpZb7a2PA/hDnRXsJDp
    w7dq/fTzkAmlG02CxpVDCc9R2m0CgYEAwOBPD6+zYQCguXxk/3COQBVpjtFzouqZ
    v5Oy3WVxSw/KCRO7/hMVCAAWI9JCTd3a44m8F8e03UoXs4u1eR49H5OufLilT+lf
    ImdbAvQMHb5cLPr4oh884ANfJih71xTmJnAJ8stX+HSGkKxs9yxVYoZWTGi/mw6z
    FttOYzAx1HUCgYBR9GWIlBIuETbYsJOkX0svEkVHKuBZ8wbZhgT387gZw5Ce0SIB
    o2pjSohY8sY+f/BxeXaURlu4xV+mdwTctTbK2n2agVqjBhTk7cfQOVCxIyA8TZZT
    Ex4Ovs17bJvsVYrC1DfW19PqOLXPFKko0YrOUKittRA4RyxxZzWIw38dTQKBgCEu
    tgth0/+NRxmCQDH+IEsAJA/xEu7lY5wlAfG7ARnD1qNnJMGacNTWhviUtNmGoKDi
    0lxY/FHR7G/0Sj1TKXrkQnGspqwv3zEhDPReHjODy4Hlj578ttFnYxhCgMPJEatt
    PRjrSPAyw+/h6kE//FSd/fzZTJWVmtQE2OCRqxD9AoGASiN9htvqvXldVDMoR2F2
    F+KRA2lXYg78Rg+dpDYLJBk6t8c9e7/xLJATgZy3tLC5YQcpCkrfoCcztdmOiiVt
    Q55GCaDNUu1Ttwlu/6yocwYPPS4pP2/qUUDzzBoCEg+PfXSOAsLrGHQ3YLoqbw/H
    DxwoXAVLIrFyhFJdklMTnZs=
    -----END PRIVATE KEY-----
    """

    privkey = PrivateKey.load_pem(MY_KEY.encode())
    auth = Token(username='crgwbr').create_auth_header(privkey)

    r = requests.get('http://example.com/api/endpoint/', headers={
        'Authorization': auth
    })

ML-DSA-65 Keys
--------------

In addition to RSA and Ed25519, the library can sign and verify tokens with ML-DSA-65 keys. ML-DSA is a post-quantum signature algorithm, and the token's JOSE algorithm name is ``ML-DSA-65`` as defined in `RFC 9964 <https://www.rfc-editor.org/rfc/rfc9964>`_.

RSA stays the default key type for ``generate_key_pair``, so ML-DSA-65 is opt-in. To generate a key pair from the command line, pass ``--keytype ML-DSA-65``:

.. code:: bash

    python manage.py generate_key_pair --keytype ML-DSA-65

This prints the private key followed by the public key, both in PEM format. You can also generate a key pair in Python:

.. code:: python

    from asymmetric_jwt_auth.keys import MLDSA65PrivateKey

    privkey = MLDSA65PrivateKey.generate()
    private_pem = privkey.as_pem
    public_pem = privkey.public_key.as_pem

Keep the private key on the client and give the server the public key the same way as an RSA or Ed25519 key—either as a ``PublicKey`` for the user (in the Django admin or in code) or on a JWKS endpoint the user's account trusts:

.. code:: python

    from asymmetric_jwt_auth.models import PublicKey

    PublicKey.objects.create(user=user, key=public_pem.decode())

ML-DSA-65 keys work in PEM format only. The ``cryptography`` library can't read or write them in OpenSSH format, so an OpenSSH-style public key line won't load.

Clients sign requests the same way as with other keys. ``PrivateKey.load_pem_from_file`` and ``PrivateKey.load_pem`` both return an ML-DSA-65 key when the PEM holds one:

.. code:: python

    from asymmetric_jwt_auth.keys import PrivateKey
    from asymmetric_jwt_auth.tokens import Token
    import requests

    privkey = PrivateKey.load_pem_from_file('ml-dsa-65.privkey')
    auth = Token(username='crgwbr').create_auth_header(privkey)

    r = requests.get('http://example.com/api/endpoint/', headers={
        'Authorization': auth,
    })

**Private key format.** The ``cryptography`` library only reads ML-DSA-65 private keys in seed-only PKCS#8 PEM form (where the private key is stored as its 32-byte seed). Keys made by ``generate_key_pair`` or ``MLDSA65PrivateKey.generate`` are already in that form. However, OpenSSL 3.5 and later write ML-DSA private keys with both the seed and the expanded key by default, and ``PrivateKey.load_pem`` and ``PrivateKey.load_pem_from_file`` can't read those files. To generate a key with OpenSSL that this library can read, pass ``ml-dsa.output_formats=seed-only`` (see `OpenSSL's ML-DSA documentation <https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/>`_):

.. code:: bash

    openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out ml-dsa-65.privkey

If OpenSSL already wrote a key in its default form, it still holds the seed, so you can convert it:

.. code:: bash

    openssl pkey -in old.privkey -provparam ml-dsa.output_formats=seed-only -out ml-dsa-65.privkey

To get the public key from it:

.. code:: bash

    openssl pkey -in ml-dsa-65.privkey -pubout -out ml-dsa-65.pub

This rule only applies to private keys. Public keys load in either case.

**Token size.** A signed ML-DSA-65 token is about 4.5–5 KB, compared to well under 1 KB for RSA or Ed25519. Before switching a client to ML-DSA-65, check the request header size limit on every server, reverse proxy, load balancer, and API gateway the ``Authorization`` header passes through, because one that refuses an oversized header typically rejects the request before Django sees it.

**JWKS.** The JWKS view publishes ML-DSA-65 keys listed in ``SIGNING_PUBLIC_KEYS`` as RFC 9964 ``AKP`` keys:

.. code:: json

    {
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": "QksvJn5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8J…",
        "use": "sig",
        "kid": "c8f6f49d5dab4fa5a5815925a5143692af3c9ff24e3a12ae519d660c8b1970a3"
    }

Here ``kid`` is the key's fingerprint (the SHA-256 of its PEM text in hex, the same as for RSA keys), and each ML-DSA-65 key adds about 2.7 KB to a JWKS response, so the default ``JWKS_MAX_RESPONSE_BYTES`` limit (1 MiB) still fits hundreds of them. A JWKS endpoint a user trusts can publish ML-DSA-65 keys in the same ``AKP`` form, while ``AKP`` keys for other algorithms (such as ``ML-DSA-44`` or ``ML-DSA-87``), ``AKP`` keys that include their private ``priv`` member, and malformed keys are skipped like any other key the library can't use.

Tokens with Standard Claims
---------------------------

The middleware uses a token format of its own, with ``username``, ``time`` and ``nonce`` claims. You can also use the library's keys, ML-DSA-65 support and JWKS lookup for JWTs that carry the standard claims instead, such as the client assertions of `RFC 7523 <https://www.rfc-editor.org/rfc/rfc7523>`_ (``private_key_jwt``). None of the functions below need the middleware or its claims.

**Signing.** ``encode_jwt`` signs any claims with any key type:

.. code:: python

    import time
    import uuid

    from asymmetric_jwt_auth.algorithms import encode_jwt
    from asymmetric_jwt_auth.keys import PrivateKey

    privkey = PrivateKey.load_pem_from_file('client.privkey')
    pubkey = privkey.public_key

    token = encode_jwt(
        {
            'iss': 'client-1',
            'sub': 'client-1',
            'aud': 'https://auth.example.com/token',
            'exp': int(time.time()) + 60,
            'jti': str(uuid.uuid4()),
        },
        key=privkey.as_pem,
        algorithm=pubkey.allowed_algorithms[0],
        headers={'kid': pubkey.fingerprint},
    )

The ``kid`` header is how the other side finds the key in a JWKS. The library's JWKS view publishes RSA and ML-DSA-65 keys, each under its fingerprint. It can't publish Ed25519 keys: listing one in ``SIGNING_PUBLIC_KEYS`` makes the whole view fail. For an Ed25519 key, publish the JWKS some other way, or give the other side the public key to store.

**Finding the key.** ``JWKSEndpointTrust.get_signing_key`` finds the key a token names in the endpoint's key set, with the caching and refreshes described in :doc:`install`. It reads only the token's headers. To look a key up by URL, without a ``JWKSEndpointTrust`` row, call ``jwks.get_public_key``:

.. code:: python

    from asymmetric_jwt_auth import jwks
    from asymmetric_jwt_auth.tokens import UntrustedToken

    untrusted_token = UntrustedToken(token)
    pubkey = jwks.get_public_key(
        'https://client.example.com/.well-known/jwks.json',
        untrusted_token.get_claimed_key_id(),
        untrusted_token.has_supported_algorithm,
    )

Both raise ``jwt.exceptions.PyJWKClientError`` when no key matches. For a key stored as a ``PublicKey``, use its ``get_key()``.

Neither ``get_signing_key`` nor ``get_key`` checks ``expires_on``, so check ``is_expired`` yourself, after the lookup.

**Checking.** Pass ``decode_jwt`` the audience you expect and the claims a token must have:

.. code:: python

    from typing import Any

    from asymmetric_jwt_auth.algorithms import decode_jwt
    from asymmetric_jwt_auth.models import JWKSEndpointTrust
    from asymmetric_jwt_auth.tokens import UntrustedToken
    from jwt.exceptions import InvalidTokenError, PyJWKClientError

    def check_token(endpoint: JWKSEndpointTrust, token: str) -> dict[str, Any] | None:
        # From the same row as the JWKS URL, never from the token
        client_id = endpoint.user.get_username()
        try:
            pubkey = endpoint.get_signing_key(UntrustedToken(token))
        except PyJWKClientError:
            return None
        if endpoint.is_expired:
            return None
        try:
            claims = decode_jwt(
                token,
                key=pubkey.as_pem.decode(),
                algorithms=pubkey.allowed_algorithms,
                audience='https://auth.example.com/token',
                issuer=client_id,
                required_claims=['iss', 'sub', 'aud', 'exp', 'jti'],
            )
        except InvalidTokenError:
            return None
        return claims if claims['sub'] == client_id else None

Here each client's ID is the username of the user its ``JWKSEndpointTrust`` belongs to. If you keep client IDs somewhere else, store each one alongside its key or JWKS URL and load the two together. A valid signature only shows that a token came from someone with a key in that key set, so if the expected issuer came from anywhere else, one client could sign tokens as another.

- Always pass the key's own ``allowed_algorithms``. Never build the list from the token's ``alg`` header, which whoever made the token controls.
- ``exp``, ``nbf`` and ``iat`` are checked when the token has them. A token without ``exp`` never expires unless ``required_claims`` lists it.
- Without ``audience``, a token that has an ``aud`` claim is refused, unless the claim is falsey (such as ``""``, ``[]`` or ``null``), which counts as not having one. With ``audience``, a token whose ``aud`` is missing or falsey is refused.
- The library doesn't track ``jti`` values. To make tokens single-use, record each token's ``iss`` and ``jti`` together once ``decode_jwt`` has passed it, in storage every process shares, and keep the record until ``exp``. Accept the token only if the record is new. Do that in one atomic step, such as an insert under a unique constraint or ``cache.add`` on Redis or Memcached: with a separate check and write, two requests at once can both use the same token.

.. _requests: http://www.python-requests.org/
