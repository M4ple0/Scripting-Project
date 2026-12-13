"""Authentication, JWT, session secret, timing-attack, and password-storage vulnerabilities."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, GO, JAVA, JS, PHP, PY, RUST, RUST_TYPE, Rule, run_rules

NAME = "auth_and_jwt"
DESCRIPTION = "JWT signature bypass, 'none' algorithm, hardcoded session secrets, timing attacks, weak password hashing"

_PLACEHOLDER = r"""(?i)(?:os\.environ|getenv|process\.env|env::var|env!\(|changeme|placeholder|example|<[^>]+>|\*{3,})"""

RULES = [
    Rule(
        id="AUTH001", title="JWT signature verification disabled", severity="critical", cwe="CWE-347",
        languages=PY + JS + PHP + JAVA + GO,
        pattern=(r"""(?i)\bverify_signature["']?\s*[:=]\s*False\b"""
                 r"""|\bjwt\.decode\s*\([^)]*\bverify\s*=\s*False\b"""
                 r"""|\bjwt\.decode\s*\([^)]*complete\s*:\s*true"""),
        message="Decoding a JWT without verifying its signature lets any attacker forge arbitrary claims and identities.",
        recommendation="Always verify the JWT signature with jwt.verify() / jwt.decode(..., algorithms=[...]) and a trusted key.",
    ),
    Rule(
        id="AUTH002", title="JWT 'none' algorithm permitted", severity="critical", cwe="CWE-327",
        languages=ANY,
        pattern=(r"""(?i)\balgorithms?\s*[:=]\s*\[?[^\]\n]*["']none["']"""
                 r"""|\bAlgorithm\.none\s*\(|\bSigningMethodNone\b"""),
        message="Accepting the 'none' JWT algorithm allows attackers to bypass signature verification completely.",
        recommendation="Explicitly pin allowed algorithms such as ['HS256'] or ['RS256'/'ES256'] and never allow 'none'.",
    ),
    Rule(
        id="AUTH003", title="Hardcoded JWT signing secret", severity="high", cwe="CWE-798", languages=ANY,
        pattern=(r"""(?i)\bjwt\.(?:encode|sign|decode|verify)\s*\([^,\n]+,\s*["'][^"']{3,}["']"""
                 r"""|\bJWT_SECRET(?:_KEY)?\s*""" + RUST_TYPE + r"""[:=]\s*b?["'][^"']{3,}["']"""
                 r"""|\b(?:EncodingKey|DecodingKey)::from_secret\s*\(\s*b?"[^"]{3,}["]"""),
        exclude=_PLACEHOLDER,
        message="A hardcoded JWT secret lets anyone who reads the code forge valid authentication tokens.",
        recommendation="Load signing keys from environment variables or a KMS/secrets manager and rotate compromised secrets.",
    ),
    Rule(
        id="AUTH004", title="Hardcoded Flask / Django / Express session secret", severity="high",
        cwe="CWE-798", languages=PY + JS,
        pattern=(r"""(?i)(?:^|\bapp\.)(?:secret_key|SECRET_KEY)\s*=\s*["'][^"']{3,}["']"""
                 r"""|\bapp\.config\[\s*["']SECRET_KEY["']\s*\]\s*=\s*["'][^"']{3,}["']"""
                 r"""|\bsession\s*\(\s*\{[^}]*\bsecret\s*:\s*["'][^"']{3,}["']"""),
        exclude=_PLACEHOLDER,
        message="Hardcoded session secrets allow attackers to forge signed session cookies.",
        recommendation="Generate a strong random secret and supply it via an environment variable.",
    ),
    Rule(
        id="AUTH005", title="Non-constant-time comparison of secret / MAC / signature", severity="medium",
        cwe="CWE-208", languages=PY + JS + PHP + GO + JAVA + RUST,
        pattern=r"""(?i)\b\w*(?:signature|hmac|digest|mac_tag|csrf_token|api_token)\w*\s*(?:===|==|!=)\s*(?!None\b|null\b|undefined\b|""|'')&?\w+""",
        exclude=r"""compare_digest|timingSafeEqual|hash_equals|ConstantTimeCompare|MessageDigest\.isEqual|ct_eq|constant_time_eq|verify_slice""",
        message="Standard equality checks short-circuit on the first differing byte, leaking secret bytes via timing side channels.",
        recommendation="Use constant-time comparisons: hmac.compare_digest(), crypto.timingSafeEqual(), or hash_equals().",
    ),
    Rule(
        id="AUTH006", title="Fast unsalted hash used on password", severity="high", cwe="CWE-916",
        languages=ANY,
        pattern=(r"""(?i)\b(?:sha256|sha512|md5|sha1)\s*\([^)]*passw(?:or)?d"""
                 r"""|\bcreateHash\s*\(\s*["'](?:sha256|sha512|md5|sha1)["']\s*\)\.update\s*\([^)]*passw(?:or)?d"""),
        exclude=r"""pbkdf2|scrypt|bcrypt|argon2""",
        message="Plain cryptographic hashes (even SHA-256/SHA-512) are far too fast for passwords and vulnerable to GPU brute-forcing.",
        recommendation="Use Argon2id, bcrypt, or scrypt with a unique random salt per password.",
    ),
    Rule(
        id="AUTH007", title="Authentication check explicitly disabled or bypassed", severity="high",
        cwe="CWE-287", languages=ANY,
        pattern=r"""(?i)\b(?:skip_auth|bypass_auth|disable_auth|no_auth|allow_anonymous)\s*[:=]\s*true\b|\b(?:auth_required|verify_auth|require_auth)\s*[:=]\s*false\b""",
        message="Disabling authentication checks in code can accidentally expose protected endpoints in production.",
        recommendation="Enforce authentication by default and guard any public routes explicitly with narrow allow-lists.",
    ),
    Rule(
        id="AUTH008", title="Hardcoded Bearer or Basic Authorization header", severity="high", cwe="CWE-798",
        languages=ANY,
        pattern=r"""(?i)["']Authorization["']\s*[:=]\s*["'](?:Bearer|Basic)\s+[A-Za-z0-9_\-.+/=]{12,}["']""",
        exclude=_PLACEHOLDER,
        message="A literal Authorization credential is embedded in source code.",
        recommendation="Build Authorization headers dynamically from runtime tokens or secrets loaded from the environment.",
    ),
    Rule(
        id="AUTH009", title="Predictable timestamp used for security token or nonce", severity="medium",
        cwe="CWE-330", languages=ANY,
        pattern=(r"""(?i)^(?=.*\b(?:token|session|nonce|csrf|reset|otp|secret)\w*\b)"""
                 r"""(?=.*(?:\btime\.time\s*\(|\bDate\.now\s*\(|\buniqid\s*\(|\buuid\.uuid1\s*\(|\bSystemTime::now\s*\(|\bUtc::now\s*\(|\bUuid::(?:now_v1|new_v1)\s*\())"""),
        message="Timestamps and uuid1() are easily guessed and must not be used to generate tokens or nonces.",
        recommendation="Generate security tokens with a CSPRNG: secrets.token_urlsafe(32), crypto.randomBytes(32), or random_bytes(32).",
    ),
    Rule(
        id="AUTH010", title="Anonymous or unauthenticated LDAP bind", severity="medium", cwe="CWE-287",
        languages=PY + PHP + JAVA,
        pattern=(r"""\.(?:simple_bind|simple_bind_s|bind_s)\s*\(\s*["']{2}\s*(?:,\s*["']{2}\s*)?\)"""
                 r"""|\bldap_bind\s*\(\s*\$\w+\s*\)"""
                 r"""|SECURITY_AUTHENTICATION\s*,\s*["']none["']"""),
        message="Binding to LDAP anonymously allows unauthenticated directory enumeration or authentication bypass.",
        recommendation="Authenticate with a dedicated least-privilege service account and require non-empty passwords.",
    ),
    Rule(
        id="AUTH011", title="Rust JWT signature validation disabled", severity="critical", cwe="CWE-347", languages=RUST,
        pattern=r"""\binsecure_disable_signature_validation\s*\(|\bdangerous(?:::|_)(?:insecure_decode|unsafe_decode)\b|\binsecure_decode\s*(?:::<[^>]*>)?\s*\(""",
        message="Decoding a JWT without verifying its signature lets any attacker forge claims.",
        recommendation="Use jsonwebtoken::decode() with a DecodingKey and a Validation that pins the algorithm.",
    ),
    Rule(
        id="AUTH012", title="Fast hash used on password (Rust)", severity="high", cwe="CWE-916", languages=RUST,
        pattern=r"""(?i)\b(?:Sha1|Sha256|Sha512|Md5)::digest\s*\([^)]*passw|\bmd5::compute\s*\([^)]*passw""",
        message="General-purpose hashes are far too fast to protect passwords.",
        recommendation="Use the argon2, bcrypt or scrypt crate with a random salt per password.",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
