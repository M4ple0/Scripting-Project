"""Weak cryptography: broken hashes and ciphers, predictable randomness, small keys, old TLS."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, RUST, RUST_TYPE, Rule, run_rules

NAME = "weak_crypto"
DESCRIPTION = "MD5/SHA-1, DES/RC4/ECB, predictable random numbers, short keys, obsolete TLS"

RULES = [
    Rule(
        id="CRY001", title="Weak hash function (MD5 / SHA-1)", severity="medium", cwe="CWE-328", languages=ANY,
        pattern=(r"""(?i)\b(?:hashlib\.)?(?:md5|sha1)\s*\("""
                 r"""|\b(?:hashlib\.new|createHash|MessageDigest\.getInstance)\s*\(\s*["'](?:md5|sha-?1)["']"""),
        message="MD5 and SHA-1 are broken for security use. For passwords they are also far too fast.",
        recommendation="Use SHA-256 or better for integrity, and bcrypt, scrypt or Argon2 for passwords.",
    ),
    Rule(
        id="CRY002", title="Weak cipher or ECB mode", severity="high", cwe="CWE-327", languages=ANY,
        pattern=(r"""(?i)\b(?:des3?|arc4|rc4|arc2|blowfish)\.new\s*\(|\bMODE_ECB\b|\baes-\d{3}-ecb\b"""
                 r"""|\bcreateCipher(?:iv)?\s*\(\s*["'](?:des|rc4|bf)|\bEVP_(?:des|rc4|bf|rc2)_\w+"""),
        message="DES, RC4 and Blowfish are obsolete and ECB mode leaks patterns in the data.",
        recommendation="Use AES-GCM or ChaCha20-Poly1305 from a maintained library.",
    ),
    Rule(
        id="CRY003", title="Predictable random number used for a secret", severity="medium", cwe="CWE-338",
        languages=ANY,
        pattern=(r"""(?i)^(?=.*(?:\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)"""
                 r"""|\bMath\.random|\bmt_rand|\brand)\s*\()"""
                 r"""(?=.*(?:token|passw|secret|session|otp|nonce|salt|api_?key|reset|csrf))"""),
        message="General-purpose random generators are predictable and must not create tokens, passwords or keys.",
        recommendation="Use secrets (Python), crypto.randomBytes (Node), random_bytes (PHP) or the OS CSPRNG.",
    ),
    Rule(
        id="CRY004", title="Short RSA / key size", severity="medium", cwe="CWE-326", languages=ANY,
        pattern=(r"""(?i)\bkey_size\s*=\s*(?:512|768|1024)\b|\bRSA\.generate\s*\(\s*(?:512|768|1024)\b"""
                 r"""|\bmodulusLength\s*:\s*(?:512|768|1024)\b"""),
        message="This key length is considered too short today.",
        recommendation="Use RSA keys of at least 2048 bits (3072 recommended) or an elliptic-curve key.",
    ),
    Rule(
        id="CRY005", title="Obsolete SSL/TLS version", severity="high", cwe="CWE-327", languages=ANY,
        pattern=(r"""\bPROTOCOL_(?:SSLv2|SSLv3|SSLv23|TLSv1|TLSv1_1)\b|\bSSLv[23]_(?:client_|server_)?method\b"""
                 r"""|\bTLSv1(?:_1)?_(?:client_|server_)?method\b|\bminVersion\s*:\s*["']TLSv1(?:\.1)?["']"""),
        message="SSLv2/3 and TLS 1.0/1.1 have known weaknesses and are deprecated.",
        recommendation="Require TLS 1.2 or newer (ssl.create_default_context() does this).",
    ),
    Rule(
        id="CRY006", title="Hardcoded cryptographic IV, nonce, or salt", severity="high", cwe="CWE-329",
        languages=ANY,
        pattern=r"""(?i)(?:\b\w*_(?:iv|nonce|salt)|\b(?:iv|nonce|salt))\s*""" + RUST_TYPE + r"""[:=]\s*(?:b?["'][^"']{4,}["']|Buffer\.from\s*\(\s*["'][^"']{4,}["']|bytes\.fromhex\s*\(\s*["'][0-9a-f]{8,}["'])""",
        message="Reusing a static IV, nonce, or salt breaks semantic security and can leak plaintext or keys.",
        recommendation="Generate a fresh cryptographic random IV/nonce/salt per operation (os.urandom / crypto.randomBytes).",
    ),
    Rule(
        id="CRY007", title="Unauthenticated CBC cipher mode", severity="medium", cwe="CWE-327", languages=ANY,
        pattern=r"""(?i)\bMODE_CBC\b|\baes-\d{3}-cbc\b|AES/CBC/PKCS5Padding""",
        message="CBC mode without integrity authentication (Encrypt-then-MAC) is vulnerable to padding-oracle and tampering attacks.",
        recommendation="Prefer authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
    ),
    Rule(
        id="CRY008", title="Weak password-derivation iteration count", severity="medium", cwe="CWE-916",
        languages=ANY,
        pattern=(r"""(?i)\bpbkdf2(?:_hmac|Sync)?\s*\(.*,\s*(?:[1-9]\d{0,4})\s*(?:[,)])"""
                 r"""|\biterations\s*=\s*(?:[1-9]\d{0,4})\b|\bbcrypt\.gensalt\s*\(\s*(?:rounds\s*=\s*)?[4-9]\b"""),
        message="Too few KDF iterations/rounds make offline password cracking dramatically faster.",
        recommendation="Use Argon2id, or PBKDF2-SHA256 with >= 600,000 iterations, or bcrypt with cost >= 12.",
    ),
    Rule(
        id="CRY009", title="Cleartext network protocol (FTP / Telnet / HTTP API)", severity="medium",
        cwe="CWE-319", languages=ANY,
        pattern=(r"""(?i)["'](?:ftp|telnet)://[^"']+["']"""
                 r"""|["']http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)|schemas\.|www\.w3\.org))[^"'\s]*(?:api|auth|login|token|oauth|admin|bank|pay)[^"'\s]*["']"""),
        message="Sensitive traffic over cleartext HTTP, FTP, or Telnet can be intercepted or modified in transit.",
        recommendation="Use HTTPS, SFTP, or SSH for all network communication carrying credentials or sensitive data.",
    ),
    Rule(
        id="CRY010", title="Rust weak hash (MD5 / SHA-1)", severity="medium", cwe="CWE-328", languages=RUST,
        pattern=r"""\b(?:Md5|Sha1)::(?:new|digest)\b|\bmd5::compute\s*\(|\bMessageDigest::(?:md5|sha1)\s*\(|\bSHA1_FOR_LEGACY_USE_ONLY\b""",
        message="MD5 and SHA-1 are broken for security use.",
        recommendation="Use SHA-256 or better, and Argon2 for passwords.",
    ),
    Rule(
        id="CRY011", title="Rust weak cipher or ECB mode", severity="high", cwe="CWE-327", languages=RUST,
        pattern=r"""\b(?:Des|TdesEde2|TdesEde3|Rc4|Rc2|Blowfish)(?:::<[^>]*>)?::new\w*\s*\(|\becb::(?:Encryptor|Decryptor)\b|\bCipher::(?:des_\w+|rc4|bf_\w+|aes_\d+_ecb)\s*\(""",
        message="Obsolete ciphers and ECB mode do not protect data adequately.",
        recommendation="Use the aes-gcm or chacha20poly1305 crate.",
    ),
    Rule(
        id="CRY012", title="Rust unauthenticated CBC mode", severity="medium", cwe="CWE-327", languages=RUST,
        pattern=r"""\bcbc::(?:Encryptor|Decryptor)\b|\bCipher::aes_\d+_cbc\s*\(""",
        message="CBC without a MAC is open to tampering and padding-oracle attacks.",
        recommendation="Use an authenticated cipher such as AES-GCM.",
    ),
    Rule(
        id="CRY013", title="Rust non-cryptographic or fixed-seed random generator", severity="medium", cwe="CWE-338", languages=RUST,
        pattern=r"""(?i)^(?=.*(?:\bSmallRng::|\bfastrand::|\bseed_from_u64\s*\(|\boorandom::))(?=.*(?:token|passw|secret|session|otp|nonce|salt|api_?key|reset|csrf))""",
        message="These generators are predictable and must not create secrets.",
        recommendation="Use rand::rngs::OsRng or the getrandom crate.",
    ),
    Rule(
        id="CRY014", title="Rust short RSA key", severity="medium", cwe="CWE-326", languages=RUST,
        pattern=r"""\bRsaPrivateKey::new\s*\([^,]+,\s*(?:512|768|1024)\s*\)|\bRsa::generate\s*\(\s*(?:512|768|1024)\s*\)""",
        message="This key length is too short.",
        recommendation="Use at least 2048 bits.",
    ),
    Rule(
        id="CRY015", title="Rust obsolete TLS version", severity="high", cwe="CWE-327", languages=RUST,
        pattern=r"""\bSslVersion::(?:SSL3|TLS1|TLS1_1)\b|\bVersion::TLS_1_[01]\b""",
        message="TLS 1.0/1.1 and SSL are deprecated.",
        recommendation="Require TLS 1.2 or newer.",
    ),
    Rule(
        id="CRY016", title="Rust hardcoded IV, nonce or salt", severity="high", cwe="CWE-329", languages=RUST,
        pattern=r"""(?i)\b(?:\w*_)?(?:iv|nonce|salt)\b\s*(?::[^=]*)?=\s*(?:\*b"[^"]{4,}"|&?\[\s*(?:0x[0-9a-f]+|\d+)(?:u8)?\s*[,;])|\bNonce::(?:from_slice|assume_unique_for_key)\s*\(\s*\*?b\"""",
        exclude=r"""\blet\s+mut\b""",
        message="A static IV, nonce or salt breaks the security of the scheme.",
        recommendation="Generate a fresh random value with OsRng for each operation.",
    ),
    Rule(
        id="CRY017", title="Rust weak password-hashing cost", severity="medium", cwe="CWE-916", languages=RUST,
        pattern=r"""\bpbkdf2(?:_hmac)?(?:::<[^>]*>+)?\s*\([^;]*,\s*[1-9](?:_?\d){0,4}\s*,|\bbcrypt::hash\s*\([^;]*,\s*[4-9]\s*\)""",
        message="A low cost makes offline cracking much faster.",
        recommendation="Use Argon2id, PBKDF2 with 600,000+ iterations, or bcrypt cost 12+.",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
