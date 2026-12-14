from unittest import skipUnless

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa


def _mldsa65_supported() -> bool:
    try:
        mldsa.MLDSA65PrivateKey.generate()
    except UnsupportedAlgorithm:
        return False
    return True


#: Whether cryptography's OpenSSL can do ML-DSA (OpenSSL 3.5 or later, BoringSSL, or AWS-LC)
MLDSA65_SUPPORTED = _mldsa65_supported()
requires_mldsa65 = skipUnless(MLDSA65_SUPPORTED, "cryptography's OpenSSL can't do ML-DSA")
