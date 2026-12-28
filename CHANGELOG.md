## v1.6.0 (2026-12-28)

### Feat

- add is_expired to stored public keys and JWKS endpoints (#39905)
- check the audience, issuer and required claims of a JWT (#39905)

### Fix

- treat a string of required claims as one claim name (#39905)

## v1.5.0 (2026-12-14)

### Feat

- accept ML-DSA-65 keys from trusted JWKS endpoints (#38805)
- sign and verify tokens with ML-DSA-65 keys (#38805)
- generate 3072-bit RSA keys by default (#38805)
- add an optional expiry to stored public keys and JWKS endpoints (#38805)

### Fix

- address review (#38805)
- address review (#38805)
- **deps**: update dependency cryptography to >=51.0.1
- **deps**: lock cryptography 51.0.0, past the minimum release age
- **deps**: accept SSH public key types from cryptography 51
- **deps**: update dependency cryptography to v51
- reject JWTs whose time claim is not a number
- treat malformed JWTs as unauthenticated in get_claimed_username

## v1.4.0 (2026-10-30)

### Feat

- test Django 6.0 and 6.1, drop Django 4.2 and 5.1
- support Python 3.15 and drop Python 3.11

### Refactor

- adopt Python 3.12 syntax

## v1.3.0 (2026-10-26)

### Feat

- support Python 3.14

### Fix

- refresh the JWKS key sets each process uses on a timer (#37280)
- make JWT auth response times independent of the claimed user (#37280)
- **deps**: update dependency cryptography to >=50.0.2
- **deps**: update dependency pyjwt to >=2.15.1,<3
- **deps**: update dependency pyjwt to >=2.15.0,<3
- **deps**: update dependency pyjwt to >=2.14.0,<3
- **deps**: update dependency cryptography to >=50.0.1
- **deps**: update dependency cryptography to >=50.0.0
- **deps**: update dependency cryptography to >=49.0.0
- **deps**: update dependency cryptography to >=48.0.1
- **deps**: update dependency pyjwt to >=2.13.0,<3
- **deps**: update dependency cryptography to >=48.0.0
- **deps**: update dependency cryptography to >=47.0.0
- **deps**: update dependency cryptography to >=46.0.7
- **deps**: update dependency cryptography to >=46.0.6
- **deps**: update dependency pyjwt to >=2.12.1,<3
- **deps**: update dependency pyjwt to >=2.12.0,<3
- **deps**: update dependency cryptography to >=46.0.5
- **deps**: update dependency pyjwt to >=2.11.0,<3
- **deps**: update dependency cryptography to >=46.0.4
- **deps**: update dependency django to >=5.2
- **deps**: update dependency cryptography to >=46.0.3
- **deps**: update dependency cryptography to >=46.0.2
- **deps**: update dependency cryptography to >=46.0.1
- **deps**: update dependency cryptography to >=45.0.7
- **deps**: update dependency cryptography to >=45.0.6
- **deps**: update dependency cryptography to >=44.0.3
- prevent renovate from pointing all URLs at gitlab

## v1.2.1 (2025-08-11)

### Fix

- add more extensive logging to JWTAuthMiddleware to aid in debugging auth failures (#29045)

### Refactor

- migrate black/flake8 -> ruff
- migrate from poetry -> uv

## v1.2.0 (2025-04-03)

### Feat

- support django 5.2
- drop Python 3.10. Add Python 3.13

### Fix

- **deps**: update dependency cryptography to >=44.0.2
- **deps**: update dependency cryptography to >=44.0.1

### Refactor

- add django-upgrade precommit hook
- add pyupgrade precommit hook

## v1.1.1 (2025-02-05)

### Fix

- project urls

## v1.1.0 (2025-02-05)

### Feat

- change default PUBLIC_KEY_REPOSITORIES order to prefer JWKS
- support multiple JWKSEndpointTrusts per user
- add last_used_on timestamp to JWKSEndpointTrust

### Perf

- cache JWKS keys for default time 5 mins

## v1.0.3 (2025-01-15)

### Fix

- enable PEP 740 attestations

## v1.0.2 (2025-01-14)

### Fix

- add type annotations

## v1.0.1 (2024-08-31)

## v1.0.1b9 (2024-08-08)

## v1.0.0 (2021-05-27)

## v0.5.2 (2021-02-17)

## v0.5.1 (2021-01-13)

## v0.5.0 (2019-12-12)

## v0.4.3 (2018-04-23)

## v0.4.2 (2018-04-05)

## v0.4.1 (2017-12-27)

## v0.4.0 (2017-12-27)

## v0.3.1 (2024-08-08)

## v0.3.0 (2024-08-08)

## v0.2.3 (2024-08-08)

## v0.2.2 (2024-08-08)

## v0.2.1 (2024-08-08)

## v0.2.0 (2024-08-08)

## v0.1.7 (2024-08-08)

## v0.1.6 (2024-08-08)

## v0.1.5 (2024-08-08)

## v0.1.4 (2024-08-08)

## v0.1.3 (2024-08-08)

## v0.1.2 (2024-08-08)

## v0.1.1 (2024-08-08)

## v0.1.0 (2024-08-08)
