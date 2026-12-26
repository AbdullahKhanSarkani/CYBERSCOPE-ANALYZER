"""SSL/TLS certificate and protocol configuration analyzer."""

from __future__ import annotations

import datetime
import socket
import ssl
from typing import Any, Callable, Dict, List, Optional

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

from core.models import Confidence, Finding, Severity

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _parse_x509_der(der_bytes: bytes) -> Dict[str, Any]:
    """Extract rich certificate metadata using cryptography.x509."""
    if not HAS_CRYPTOGRAPHY or not der_bytes:
        return {}
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_remaining = (not_after - now).days

    pub = cert.public_key()
    key_type = type(pub).__name__
    key_size: Optional[int] = None
    if isinstance(pub, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
        key_type = "RSA" if isinstance(pub, rsa.RSAPublicKey) else "DSA"
        key_size = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type = f"EC ({pub.curve.name})"
        key_size = pub.key_size

    sans: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass

    sig_alg = cert.signature_algorithm_oid._name if cert.signature_algorithm_oid else "unknown"
    subject_str = cert.subject.rfc4514_string()
    issuer_str = cert.issuer.rfc4514_string()
    is_self_signed = subject_str == issuer_str

    return {
        "subject": subject_str,
        "issuer": issuer_str,
        "serial_number": hex(cert.serial_number),
        "version": cert.version.name,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "expired": days_remaining < 0,
        "not_yet_valid": now < not_before,
        "is_self_signed": is_self_signed,
        "signature_algorithm": sig_alg,
        "public_key_type": key_type,
        "public_key_size": key_size,
        "san_dns": sans[:50],
        "san_count": len(sans),
    }


def _probe_deprecated_protocol(
    hostname: str, port: int, version: "ssl.TLSVersion", timeout: float
) -> bool:
    """Safely check whether the server accepts a single legacy TLS version."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return bool(ssock.version())
    except Exception:
        return False


def analyze_ssl(
    hostname: str,
    port: int = 443,
    timeout: float = 6.0,
    log_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Dict[str, Any], List[Finding]]:
    """Inspect TLS version, cipher suite, certificate chain validity, and key strength."""
    def _log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    findings: List[Finding] = []
    data: Dict[str, Any] = {
        "hostname": hostname,
        "port": port,
        "tls_available": False,
        "chain_verified": False,
        "verification_error": None,
        "protocol": None,
        "cipher": None,
        "cipher_bits": None,
        "certificate": {},
        "deprecated_protocols_accepted": [],
    }

    _log(f"[SSL] Inspecting TLS on {hostname}:{port}...")

    # Step 1: Verified TLS handshake
    der_cert: Optional[bytes] = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                data["tls_available"] = True
                data["chain_verified"] = True
                data["protocol"] = ssock.version()
                cipher_info = ssock.cipher()
                if cipher_info:
                    data["cipher"] = cipher_info[0]
                    data["cipher_bits"] = cipher_info[2]
                der_cert = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        data["verification_error"] = str(exc)
        _log(f"[SSL] Certificate verification failed: {exc.verify_message or exc}")
        # Retrieve cert details without validation solely to report exact evidence
        try:
            ctx_u = ssl.create_default_context()
            ctx_u.check_hostname = False
            ctx_u.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx_u.wrap_socket(sock, server_hostname=hostname) as ssock:
                    data["tls_available"] = True
                    data["protocol"] = ssock.version()
                    cipher_info = ssock.cipher()
                    if cipher_info:
                        data["cipher"] = cipher_info[0]
                        data["cipher_bits"] = cipher_info[2]
                    der_cert = ssock.getpeercert(binary_form=True)
        except Exception as inner_exc:
            data["error"] = str(inner_exc)
            return data, findings
    except (OSError, socket.timeout, ssl.SSLError) as exc:
        data["error"] = str(exc)
        _log(f"[SSL] TLS not reachable on {hostname}:{port} ({exc})")
        return data, findings

    if der_cert:
        data["certificate"] = _parse_x509_der(der_cert)

    cert = data["certificate"]
    asset = f"{hostname}:{port}"

    # Findings: Verification & chain
    if data["tls_available"] and not data["chain_verified"]:
        if cert.get("expired"):
            findings.append(
                Finding(
                    title="Expired SSL/TLS Certificate",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    category="SSL/TLS Security",
                    module="ssl_analyzer",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    cwe="CWE-298",
                    affected_asset=asset,
                    description="The server presented an X.509 certificate whose validity period has expired.",
                    evidence=f"not_after={cert.get('not_after')} ({cert.get('days_remaining')} days)",
                    remediation="Renew and install a valid certificate from a trusted Certificate Authority and automate renewals (e.g., ACME).",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
                )
            )
        elif cert.get("is_self_signed"):
            findings.append(
                Finding(
                    title="Self-Signed SSL/TLS Certificate",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="SSL/TLS Security",
                    module="ssl_analyzer",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    cwe="CWE-295",
                    affected_asset=asset,
                    description="The TLS certificate is self-signed and not trusted by standard operating system or browser trust stores.",
                    evidence=f"Subject == Issuer: {cert.get('subject')}; error={data['verification_error']}",
                    remediation="Replace with a CA-issued certificate (e.g., Let's Encrypt or enterprise PKI) for production systems.",
                )
            )
        else:
            findings.append(
                Finding(
                    title="SSL/TLS Certificate Validation Failed",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    category="SSL/TLS Security",
                    module="ssl_analyzer",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    cwe="CWE-295",
                    affected_asset=asset,
                    description="TLS certificate verification against the system trust store failed (hostname mismatch, incomplete chain, or untrusted CA).",
                    evidence=str(data["verification_error"]),
                    remediation="Install the full intermediate certificate chain and ensure the certificate SAN matches the hostname.",
                )
            )

    # Expiring soon check (<= 30 days)
    days_left = cert.get("days_remaining")
    if isinstance(days_left, int) and 0 <= days_left <= 30:
        sev = Severity.MEDIUM if days_left <= 14 else Severity.LOW
        findings.append(
            Finding(
                title=f"SSL/TLS Certificate Expiring Soon ({days_left} days)",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-298",
                affected_asset=asset,
                description=f"The active TLS certificate expires in {days_left} day(s).",
                evidence=f"not_after={cert.get('not_after')}",
                remediation="Renew the certificate promptly and enable automated certificate monitoring and renewal.",
            )
        )

    # Weak signature algorithm
    sig_alg = (cert.get("signature_algorithm") or "").lower()
    if any(weak in sig_alg for weak in ("sha1", "md5")):
        findings.append(
            Finding(
                title=f"Weak Certificate Signature Algorithm ({cert.get('signature_algorithm')})",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-327",
                affected_asset=asset,
                description="The certificate is signed using a deprecated hash algorithm (MD5/SHA-1) vulnerable to collision attacks.",
                evidence=f"signature_algorithm={cert.get('signature_algorithm')}",
                remediation="Reissue the certificate using SHA-256 (or SHA-384) signature algorithms.",
            )
        )

    # Weak RSA/DSA key size
    k_type = cert.get("public_key_type") or ""
    k_size = cert.get("public_key_size")
    if k_type in ("RSA", "DSA") and isinstance(k_size, int) and k_size < 2048:
        findings.append(
            Finding(
                title=f"Weak TLS Public Key Size ({k_type} {k_size}-bit)",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-326",
                affected_asset=asset,
                description="A public key smaller than 2048 bits for RSA/DSA does not meet modern cryptographic strength standards.",
                evidence=f"public_key={k_type} {k_size}-bit",
                remediation="Generate a new key pair using at least RSA 2048-bit (or 3072-bit) or ECDSA P-256.",
            )
        )

    # Negotiated protocol check
    proto = data.get("protocol")
    if proto in DEPRECATED_PROTOCOLS:
        findings.append(
            Finding(
                title=f"Deprecated TLS Protocol Negotiated ({proto})",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-327",
                affected_asset=asset,
                description=f"The server negotiated {proto}, which is deprecated due to known cryptographic weaknesses.",
                evidence=f"Negotiated protocol={proto}; cipher={data.get('cipher')}",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1. Enforce TLS 1.2 and TLS 1.3 only.",
            )
        )

    # Cipher strength check
    cipher_name = (data.get("cipher") or "").upper()
    cipher_bits = data.get("cipher_bits")
    if any(w in cipher_name for w in ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5")):
        findings.append(
            Finding(
                title=f"Weak TLS Cipher Suite Negotiated ({data.get('cipher')})",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-327",
                affected_asset=asset,
                description="The negotiated cipher suite uses weak or deprecated cryptographic primitives.",
                evidence=f"cipher={data.get('cipher')} ({cipher_bits}-bit)",
                remediation="Configure modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with ECDHE key exchange.",
            )
        )
    elif isinstance(cipher_bits, int) and cipher_bits < 128:
        findings.append(
            Finding(
                title=f"Low-Strength Cipher Suite ({cipher_bits}-bit)",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                category="SSL/TLS Security",
                module="ssl_analyzer",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe="CWE-326",
                affected_asset=asset,
                description="Negotiated symmetric cipher key length is below 128 bits.",
                evidence=f"cipher={data.get('cipher')} ({cipher_bits}-bit)",
                remediation="Restrict server cipher configuration to 128-bit or 256-bit AEAD suites.",
            )
        )

    # Check if server explicitly supports legacy TLS 1.0 / 1.1 (best-effort)
    if hasattr(ssl, "TLSVersion"):
        for label, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            if _probe_deprecated_protocol(hostname, port, ver, min(timeout, 3.0)):
                data["deprecated_protocols_accepted"].append(label)
        if data["deprecated_protocols_accepted"]:
            findings.append(
                Finding(
                    title="Server Accepts Deprecated TLS Versions",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category="SSL/TLS Security",
                    module="ssl_analyzer",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    cwe="CWE-327",
                    affected_asset=asset,
                    description="The TLS endpoint still accepts legacy protocol versions that have been deprecated by RFC 8996.",
                    evidence=f"Accepted legacy versions: {', '.join(data['deprecated_protocols_accepted'])}",
                    remediation="Disable TLS 1.0 and TLS 1.1 on the web server, load balancer, or CDN.",
                    references=["https://datatracker.ietf.org/doc/html/rfc8996"],
                )
            )

    _log(
        f"[SSL] Protocol={data.get('protocol')} | Cipher={data.get('cipher')} | "
        f"Verified={data.get('chain_verified')} | DaysLeft={cert.get('days_remaining')}"
    )
    return data, findings
