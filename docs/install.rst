Installation
============

Dependencies
------------

We don't re-implement JWT or RSA in this library. Instead we rely on the widely used `PyJWT <https://github.com/jpadilla/pyjwt>`_ and `cryptography <https://github.com/pyca/cryptography>`_ libraries as building blocks.. This library serves as a simple drop-in wrapper around those components.

ML-DSA-65 support also comes from ``cryptography``, so no extra package is needed. It requires ``cryptography`` to be built against OpenSSL 3.5 or newer, BoringSSL, or AWS-LC. On an older OpenSSL, ML-DSA-65 keys can't be generated or loaded, but RSA and Ed25519 keys keep working and the middleware starts as usual.


Django Server
-------------

Install the library using pip.

.. code:: bash

    pip install asymmetric_jwt_auth

Add ``asymmetric_jwt_auth`` to the list of ``INSTALLED_APPS`` in ``settings.py``

.. code:: python

    INSTALLED_APPS = (
        …
        'asymmetric_jwt_auth',
        …
    )

Add ``asymmetric_jwt_auth.middleware.JWTAuthMiddleware`` to the list of ``MIDDLEWARE_CLASSES`` in ``settings.py``

.. code:: python

    MIDDLEWARE_CLASSES = (
        …
        'asymmetric_jwt_auth.middleware.JWTAuthMiddleware',
    )

Create the new models in your DB.

.. code:: bash

    python manage.py migrate

This creates a new relationship on the ``django.contrib.auth.models.User`` model. ``User`` now contains a one-to-many relationship to ``asymmetric_jwt_auth.models.PublicKey``. Any number of public key’s can be added to a user using the Django Admin site.

The middleware activated above will watch for incoming requests with a JWT authorization header and will attempt to authenticate it using saved public keys.

Keys from JWKS endpoints
------------------------

Key sets fetched from a user's JWKS endpoint are kept in Django's ``default`` cache and refreshed by a background thread, so requests don't wait on the endpoint. Each process's thread refreshes the key sets that process has used once they are ``JWKS_CACHE_TTL`` seconds old (5 minutes by default), whether or not requests arrive. It checks every ``JWKS_CACHE_TTL / 2`` seconds, so a key set is refreshed at most about 1.5 × ``JWKS_CACHE_TTL`` after its last fetch. A request only fetches a key set itself when nothing is cached for that URL yet. Two things follow from this:

- Use a cache backend shared by every process, such as Redis or Memcached. With a per-process cache, each process fetches each key set the first time it's used.
- The server must let applications run background threads. Under uWSGI, pass ``--enable-threads``. Otherwise key sets aren't refreshed, and once a key set is older than ``JWKS_CACHE_MAX_AGE`` its users are rejected.

A key set stops being trusted ``JWKS_CACHE_MAX_AGE`` seconds (1 hour by default) after it was last fetched successfully. So a key removed from a JWKS endpoint stops working after the next refresh, within about 1.5 × ``JWKS_CACHE_TTL``, and within ``JWKS_CACHE_MAX_AGE`` even when refreshes fail. A process stops refreshing a key set once none of its requests has used it for 24 × ``JWKS_CACHE_MAX_AGE`` (a day by default), so a long-running process doesn't keep fetching a deleted or abandoned endpoint. A key set that no running process has refreshed for ``JWKS_CACHE_MAX_AGE`` is also distrusted, for example after every process restarted, or once its only client has been idle for more than a day: the first request is rejected and queues a refresh, and the key set is refreshed on the timer again from then on.

A token signed with a key that its endpoint has only just published can be rejected until the next refresh, usually a moment later. The ``JWKS_CACHE_TTL``, ``JWKS_CACHE_MAX_AGE``, ``JWKS_REFRESH_COOLDOWN``, and ``JWKS_FETCH_TIMEOUT`` settings control the timing.

Each process refreshes key sets one at a time, so a single slow or misbehaving endpoint must not hold up the others. A download may take at most ``JWKS_FETCH_TIMEOUT`` seconds in total (5 by default), from connecting and the TLS handshake to the last byte (only the DNS lookup is not counted), however slowly the endpoint responds, and a response larger than ``JWKS_MAX_RESPONSE_BYTES`` (1 MiB by default, headers included) is rejected. Either counts as a failed refresh, so the cached key set is kept.

Key Expiration
--------------

Both ``PublicKey`` and ``JWKSEndpointTrust`` have an optional ``expires_on`` date/time field. It defaults to blank (``None``), meaning the key or endpoint never expires. Keys and endpoints stored before this release stay blank, so nothing changes until you set a date. The library never gives new keys a lifetime of its own.

You can set ``expires_on`` in the Django admin using the "Expires On" field on the "Public Keys" and "JSON Web Key Sets" pages, or directly in code:

.. code:: python

    from datetime import timedelta

    from django.utils import timezone

    from asymmetric_jwt_auth.models import PublicKey

    PublicKey.objects.create(
        user=user,
        key=public_key_pem,
        expires_on=timezone.now() + timedelta(days=90),
    )

Build ``expires_on`` from ``django.utils.timezone.now()``, as in the example above, so it matches your project's ``USE_TZ`` setting (timezone-aware when it's on, naive when it's off).

Expiration is a scheduled retirement, not an instant cut-off. The server checks once per request whether a key (or the JWKS endpoint it came from) has expired, just before using the key and after any wait on the database or a JWKS download. A key that has expired by then doesn't authenticate the request. A request that's already being checked at the moment the key expires may still succeed. To cut a key off immediately, delete it instead of setting ``expires_on``. For a JWKS endpoint, no key in that endpoint's key set authenticates requests for that user. A request signed with an expired key continues unauthenticated, the same as one signed with a key the server doesn't know.

To rotate a key, add the new key and set the old key's ``expires_on`` to the time clients will have switched to the new one—both keys work until then. You can also clear ``expires_on`` to make a key work again with no end date, or set a later date to extend it.

Expired keys aren't deleted. They stay in the database and the admin until you delete them. A request refused because its key has expired leaves ``last_used_on`` unchanged. A key or endpoint that's already expired when a request looks it up is checked the same way as a missing one, so response times don't show whether a user's key has expired.
