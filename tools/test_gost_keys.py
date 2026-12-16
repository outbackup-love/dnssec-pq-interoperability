"""Public test-only GOST R 34.10-2012 (256-bit) private keys.

These keys use the RFC 9558 private-key layout with TC26 2012 parameter set A.
They are public test material. Do not use them for any real zone or any
production purpose.
"""
GOST_KSK_PEM = """-----BEGIN PRIVATE KEY-----
MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCAAAQIDBAUGBwgJCgsMDQ4P
EBESExQVFhcYGRobHB0eHw==
-----END PRIVATE KEY-----
"""
GOST_ZSK_PEM = """-----BEGIN PRIVATE KEY-----
MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCAgISIjJCUmJygpKissLS4v
MDEyMzQ1Njc4OTo7PD0+Pw==
-----END PRIVATE KEY-----
"""
