"""Saudi NCA Essential Cybersecurity Controls (ECC) evaluation rules."""

from __future__ import annotations

from typing import Any

from .models import ControlResult, ControlStatus, Severity

WEAK_CIPHERS = ("rc4", "3des", "des", "null", "export", "md5", "anon")
DEPRECATED_TLS = {"sslv2", "sslv3", "tls1.0", "tlsv1", "tlsv1.0", "tls1.1", "tlsv1.1", "1.0", "1.1"}


def _section(config: dict[str, Any], name: str) -> dict[str, Any] | None:
    val = config.get(name)
    return val if isinstance(val, dict) else None


def evaluate_all_controls(config: dict[str, Any]) -> list[ControlResult]:
    """Evaluate a system/web configuration dictionary against NCA ECC controls."""
    results: list[ControlResult] = []
    results.extend(_audit_ssh(_section(config, "ssh")))
    results.extend(_audit_tls(_section(config, "tls")))
    results.extend(_audit_headers(_section(config, "headers")))
    results.extend(_audit_password_policy(_section(config, "password_policy")))
    results.extend(_audit_logging(_section(config, "logging")))
    return results


def _audit_ssh(ssh: dict[str, Any] | None) -> list[ControlResult]:
    domain = "2-2 Identity & Access Management"
    if ssh is None:
        return [
            ControlResult(
                control_id="ECC-SSH-01",
                nca_reference="ECC 2-2-3",
                domain=domain,
                title="SSH Remote Access Hardening",
                section="ssh",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.HIGH,
                observed="Section 'ssh' not provided",
                expected="Hardened SSH configuration",
                remediation="Include 'ssh' configuration section if SSH is enabled on this host.",
            )
        ]

    res: list[ControlResult] = []

    permit_root = ssh.get("permit_root_login")
    res.append(
        ControlResult(
            control_id="ECC-SSH-01",
            nca_reference="ECC 2-2-3",
            domain=domain,
            title="Disable Direct Root SSH Login",
            section="ssh",
            status=ControlStatus.PASS if permit_root is False else ControlStatus.FAIL,
            severity=Severity.CRITICAL,
            observed=f"permit_root_login={permit_root}",
            expected="permit_root_login=false",
            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and require named administrative accounts.",
        )
    )

    pass_auth = ssh.get("password_authentication")
    res.append(
        ControlResult(
            control_id="ECC-SSH-02",
            nca_reference="ECC 2-2-3",
            domain=domain,
            title="Enforce Key-Based SSH Authentication",
            section="ssh",
            status=ControlStatus.PASS if pass_auth is False else ControlStatus.FAIL,
            severity=Severity.HIGH,
            observed=f"password_authentication={pass_auth}",
            expected="password_authentication=false",
            remediation="Set 'PasswordAuthentication no' and enforce SSH public-key authentication with MFA.",
        )
    )

    protocol = ssh.get("protocol", 2)
    max_tries = ssh.get("max_auth_tries")
    if protocol == 2 and isinstance(max_tries, int) and 1 <= max_tries <= 4:
        st = ControlStatus.PASS
    elif protocol == 2:
        st = ControlStatus.PARTIAL
    else:
        st = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-SSH-03",
            nca_reference="ECC 2-5-3",
            domain="2-5 Network Security Management",
            title="Restrict SSH Protocol Version and Authentication Retries",
            section="ssh",
            status=st,
            severity=Severity.MEDIUM,
            observed=f"protocol={protocol}, max_auth_tries={max_tries}",
            expected="protocol=2 and max_auth_tries <= 4",
            remediation="Enforce SSH Protocol 2 and set 'MaxAuthTries 3' in sshd_config.",
        )
    )

    alive = ssh.get("client_alive_interval")
    res.append(
        ControlResult(
            control_id="ECC-SSH-04",
            nca_reference="ECC 2-3-3",
            domain="2-3 Information System Protection",
            title="Enforce Idle SSH Session Timeout",
            section="ssh",
            status=(
                ControlStatus.PASS
                if isinstance(alive, int) and 60 <= alive <= 600
                else ControlStatus.FAIL
            ),
            severity=Severity.MEDIUM,
            observed=f"client_alive_interval={alive}",
            expected="60 <= client_alive_interval <= 600 seconds",
            remediation="Configure 'ClientAliveInterval 300' and 'ClientAliveCountMax 2' to terminate idle sessions.",
        )
    )
    return res


def _audit_tls(tls: dict[str, Any] | None) -> list[ControlResult]:
    domain = "2-7 Cryptography"
    if tls is None:
        return [
            ControlResult(
                control_id="ECC-TLS-01",
                nca_reference="ECC 2-7-1",
                domain=domain,
                title="Transport Layer Cryptography",
                section="tls",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.HIGH,
                observed="Section 'tls' not provided",
                expected="TLS >= 1.2 with strong ciphers",
                remediation="Include 'tls' section for services exposing HTTPS/TLS endpoints.",
            )
        ]

    res: list[ControlResult] = []
    min_ver = str(tls.get("min_version", "")).strip()
    res.append(
        ControlResult(
            control_id="ECC-TLS-01",
            nca_reference="ECC 2-7-1",
            domain=domain,
            title="Enforce Minimum TLS 1.2 or TLS 1.3",
            section="tls",
            status=ControlStatus.PASS if min_ver in {"1.2", "1.3", "TLSv1.2", "TLSv1.3"} else ControlStatus.FAIL,
            severity=Severity.CRITICAL,
            observed=f"min_version={min_ver or 'unset'}",
            expected="min_version in {'1.2', '1.3'}",
            remediation="Disable legacy SSL/TLS versions and enforce TLS 1.2+ (prefer TLS 1.3).",
        )
    )

    enabled_protocols = [str(p).lower() for p in tls.get("enabled_protocols", [])]
    bad_protos = [p for p in enabled_protocols if p in DEPRECATED_TLS]
    res.append(
        ControlResult(
            control_id="ECC-TLS-02",
            nca_reference="ECC 2-7-1",
            domain=domain,
            title="Disable Deprecated SSL/TLS Protocols",
            section="tls",
            status=ControlStatus.PASS if not bad_protos else ControlStatus.FAIL,
            severity=Severity.HIGH,
            observed=f"enabled_protocols={enabled_protocols}",
            expected="No SSLv2, SSLv3, TLS 1.0, or TLS 1.1",
            remediation="Remove deprecated protocols (SSLv3, TLSv1.0, TLSv1.1) from web server and load balancer configs.",
        )
    )

    ciphers = [str(c) for c in tls.get("ciphers", [])]
    weak_found = [c for c in ciphers if any(w in c.lower() for w in WEAK_CIPHERS)]
    res.append(
        ControlResult(
            control_id="ECC-TLS-03",
            nca_reference="ECC 2-7-2",
            domain=domain,
            title="Restrict TLS to Approved Strong Cipher Suites",
            section="tls",
            status=ControlStatus.PASS if (ciphers and not weak_found) else ControlStatus.FAIL,
            severity=Severity.HIGH,
            observed=f"weak_ciphers={weak_found}" if weak_found else f"ciphers_count={len(ciphers)}",
            expected="Non-empty cipher list with zero weak ciphers (no RC4/3DES/NULL/EXPORT/MD5)",
            remediation="Configure AEAD cipher suites (AES-GCM / CHACHA20-POLY1305) with ECDHE forward secrecy.",
        )
    )

    hsts_enabled = tls.get("hsts_enabled") is True
    hsts_age = tls.get("hsts_max_age", 0)
    if hsts_enabled and isinstance(hsts_age, int) and hsts_age >= 31536000:
        hsts_status = ControlStatus.PASS
    elif hsts_enabled:
        hsts_status = ControlStatus.PARTIAL
    else:
        hsts_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-TLS-04",
            nca_reference="ECC 2-7-2",
            domain=domain,
            title="Enable HTTP Strict Transport Security (HSTS)",
            section="tls",
            status=hsts_status,
            severity=Severity.MEDIUM,
            observed=f"hsts_enabled={hsts_enabled}, hsts_max_age={hsts_age}",
            expected="hsts_enabled=true and hsts_max_age >= 31536000",
            remediation="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.",
        )
    )
    return res


def _audit_headers(headers: dict[str, Any] | None) -> list[ControlResult]:
    domain = "2-13 Web Application Security"
    if headers is None:
        return [
            ControlResult(
                control_id="ECC-WEB-01",
                nca_reference="ECC 2-13-1",
                domain=domain,
                title="Web Security Headers",
                section="headers",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.MEDIUM,
                observed="Section 'headers' not provided",
                expected="Hardened HTTP security headers",
                remediation="Include 'headers' section for web applications and reverse proxies.",
            )
        ]

    res: list[ControlResult] = []
    csp = str(headers.get("content_security_policy", "")).strip()
    res.append(
        ControlResult(
            control_id="ECC-WEB-01",
            nca_reference="ECC 2-13-1",
            domain=domain,
            title="Configure Content-Security-Policy (CSP) Header",
            section="headers",
            status=ControlStatus.PASS if (csp and "unsafe-eval" not in csp.lower()) else (
                ControlStatus.PARTIAL if csp else ControlStatus.FAIL
            ),
            severity=Severity.HIGH,
            observed=f"content_security_policy='{csp or 'missing'}'",
            expected="Non-empty strict CSP without 'unsafe-eval'",
            remediation="Deploy a strict Content-Security-Policy header to mitigate XSS and script injection.",
        )
    )

    xfo = str(headers.get("x_frame_options", "")).strip().upper()
    xcto = str(headers.get("x_content_type_options", "")).strip().lower()
    if xfo in {"DENY", "SAMEORIGIN"} and xcto == "nosniff":
        click_status = ControlStatus.PASS
    elif xfo in {"DENY", "SAMEORIGIN"} or xcto == "nosniff":
        click_status = ControlStatus.PARTIAL
    else:
        click_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-WEB-02",
            nca_reference="ECC 2-13-1",
            domain=domain,
            title="Enforce Anti-Clickjacking and MIME-Sniffing Protection",
            section="headers",
            status=click_status,
            severity=Severity.MEDIUM,
            observed=f"x_frame_options='{xfo or 'missing'}', x_content_type_options='{xcto or 'missing'}'",
            expected="x_frame_options in {'DENY', 'SAMEORIGIN'} and x_content_type_options='nosniff'",
            remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and 'X-Content-Type-Options: nosniff'.",
        )
    )

    ref_policy = str(headers.get("referrer_policy", "")).strip()
    server_tokens = headers.get("server_tokens")
    if ref_policy and server_tokens is False:
        info_status = ControlStatus.PASS
    elif ref_policy or server_tokens is False:
        info_status = ControlStatus.PARTIAL
    else:
        info_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-WEB-03",
            nca_reference="ECC 2-13-2",
            domain=domain,
            title="Minimize Information Disclosure via HTTP Headers",
            section="headers",
            status=info_status,
            severity=Severity.LOW,
            observed=f"referrer_policy='{ref_policy or 'missing'}', server_tokens={server_tokens}",
            expected="referrer_policy configured and server_tokens=false",
            remediation="Disable server version banners ('server_tokens off') and set 'Referrer-Policy: strict-origin-when-cross-origin'.",
        )
    )
    return res


def _audit_password_policy(policy: dict[str, Any] | None) -> list[ControlResult]:
    domain = "2-2 Identity & Access Management"
    if policy is None:
        return [
            ControlResult(
                control_id="ECC-IAM-01",
                nca_reference="ECC 2-2-1",
                domain=domain,
                title="Password & Authentication Policy",
                section="password_policy",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.HIGH,
                observed="Section 'password_policy' not provided",
                expected="Strong password length, MFA, and lockout controls",
                remediation="Include 'password_policy' section to verify NCA ECC IAM controls.",
            )
        ]

    res: list[ControlResult] = []
    min_len = policy.get("min_length", 0)
    complexity = policy.get("require_complexity") is True
    if isinstance(min_len, int) and min_len >= 12 and complexity:
        pwd_status = ControlStatus.PASS
    elif isinstance(min_len, int) and min_len >= 10:
        pwd_status = ControlStatus.PARTIAL
    else:
        pwd_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-IAM-01",
            nca_reference="ECC 2-2-1",
            domain=domain,
            title="Enforce Strong Password Length and Complexity",
            section="password_policy",
            status=pwd_status,
            severity=Severity.HIGH,
            observed=f"min_length={min_len}, require_complexity={complexity}",
            expected="min_length >= 12 and require_complexity=true",
            remediation="Enforce minimum 12-character passwords with complexity requirements across identity providers.",
        )
    )

    mfa = policy.get("mfa_enforced") is True
    res.append(
        ControlResult(
            control_id="ECC-IAM-02",
            nca_reference="ECC 2-2-2",
            domain=domain,
            title="Enforce Multi-Factor Authentication (MFA)",
            section="password_policy",
            status=ControlStatus.PASS if mfa else ControlStatus.FAIL,
            severity=Severity.CRITICAL,
            observed=f"mfa_enforced={mfa}",
            expected="mfa_enforced=true",
            remediation="Mandate phishing-resistant MFA for all privileged, administrative, and remote access accounts.",
        )
    )

    lockout = policy.get("lockout_threshold")
    res.append(
        ControlResult(
            control_id="ECC-IAM-03",
            nca_reference="ECC 2-2-2",
            domain=domain,
            title="Configure Account Lockout Against Brute-Force Attacks",
            section="password_policy",
            status=(
                ControlStatus.PASS
                if isinstance(lockout, int) and 1 <= lockout <= 5
                else ControlStatus.FAIL
            ),
            severity=Severity.HIGH,
            observed=f"lockout_threshold={lockout}",
            expected="1 <= lockout_threshold <= 5 failed attempts",
            remediation="Configure account lockout after at most 5 consecutive failed authentication attempts.",
        )
    )
    return res


def _audit_logging(logging_cfg: dict[str, Any] | None) -> list[ControlResult]:
    domain = "2-11 Event Logs & Monitoring Management"
    if logging_cfg is None:
        return [
            ControlResult(
                control_id="ECC-LOG-01",
                nca_reference="ECC 2-11-1",
                domain=domain,
                title="Cybersecurity Event Logging & SIEM",
                section="logging",
                status=ControlStatus.NOT_APPLICABLE,
                severity=Severity.HIGH,
                observed="Section 'logging' not provided",
                expected="Audit logging, SIEM forwarding, >=365d retention, NTP sync",
                remediation="Include 'logging' section to verify NCA ECC monitoring requirements.",
            )
        ]

    res: list[ControlResult] = []
    audit_enabled = logging_cfg.get("audit_logging_enabled") is True
    siem_enabled = logging_cfg.get("centralized_siem") is True
    if audit_enabled and siem_enabled:
        log_status = ControlStatus.PASS
    elif audit_enabled:
        log_status = ControlStatus.PARTIAL
    else:
        log_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-LOG-01",
            nca_reference="ECC 2-11-1",
            domain=domain,
            title="Enable Security Audit Logging and Centralized SIEM Forwarding",
            section="logging",
            status=log_status,
            severity=Severity.CRITICAL,
            observed=f"audit_logging_enabled={audit_enabled}, centralized_siem={siem_enabled}",
            expected="audit_logging_enabled=true and centralized_siem=true",
            remediation="Enable comprehensive security event logging and forward logs in real time to a centralized SIEM.",
        )
    )

    retention = logging_cfg.get("retention_days", 0)
    ntp_sync = logging_cfg.get("ntp_synchronized") is True
    if isinstance(retention, int) and retention >= 365 and ntp_sync:
        ret_status = ControlStatus.PASS
    elif (isinstance(retention, int) and retention >= 365) or ntp_sync:
        ret_status = ControlStatus.PARTIAL
    else:
        ret_status = ControlStatus.FAIL
    res.append(
        ControlResult(
            control_id="ECC-LOG-02",
            nca_reference="ECC 2-11-2",
            domain=domain,
            title="Maintain >= 12-Month Log Retention and NTP Time Synchronization",
            section="logging",
            status=ret_status,
            severity=Severity.HIGH,
            observed=f"retention_days={retention}, ntp_synchronized={ntp_sync}",
            expected="retention_days >= 365 and ntp_synchronized=true",
            remediation="Retain security logs for at least 12 months (365 days) per NCA ECC and synchronize clocks via authenticated NTP.",
        )
    )
    return res
