"""Public test-only SM2 private keys for algorithm 17 vectors and fixtures.

These keys use the SM2 curve from RFC 9563 and OpenSSL-compatible PKCS#8
private-key PEM encoding. They are public test material. Do not use them for
any real zone or any production purpose.
"""
SM2_KSK_PEM = """-----BEGIN PRIVATE KEY-----
MIGTAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBHkwdwIBAQQgAQIDBAUGBwgJCgsM
DQ4PEBESExQVFhcYGRobHB0eHyCgCgYIKoEcz1UBgi2hRANCAARG0QhvblyThEfw
UoDbcHwnmntFnDjxnk2aMK0trfnyivRfwdxbN3c2tX6X5+BWPMyiTJf0QOHRN+WU
HYTS60PJ
-----END PRIVATE KEY-----
"""
SM2_ZSK_PEM = """-----BEGIN PRIVATE KEY-----
MIGTAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBHkwdwIBAQQgISIjJCUmJygpKiss
LS4vMDEyMzQ1Njc4OTo7PD0+P0CgCgYIKoEcz1UBgi2hRANCAASWgAsq876MTXmf
RIF7gZA9ExsYH/dw2ATi6av9C6CUb+7Ml+IRrhgikMvwiAhVtj04GF0AfbX5saCk
CGFQA/Tk
-----END PRIVATE KEY-----
"""
