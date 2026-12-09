"""
Milestone 6: Post-Quantum Cryptography (PQC) & Crypto-Agility Readiness Scanner.

Audits X.509 certificates, TLS handshake suites, SAML/JWT signing algorithms,
SSH endpoints, KMS/data-at-rest envelope keys, and code-signing artifacts
against Shor's algorithm (asymmetric RSA/ECC/DH break), Grover's algorithm
(symmetric key-strength halving), classical weaknesses, and Harvest Now,
Decrypt Later (HNDL) risk, producing a prioritized NIST PQC migration plan
(FIPS 203 ML-KEM / FIPS 204 ML-DSA) and crypto-agility assessment.
"""

import base64
import json
import xml.etree.ElementTree as ET
from enum import StrEnum
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from pydantic import BaseModel, Field


class CryptoAssetKind(StrEnum):
    X509_CERT = "X509_CERT"
    TLS_HANDSHAKE = "TLS_HANDSHAKE"
    SAML_ASSERTION = "SAML_ASSERTION"
    JWT_TOKEN = "JWT_TOKEN"
    SYMMETRIC_CIPHER = "SYMMETRIC_CIPHER"
    SSH_ENDPOINT = "SSH_ENDPOINT"
    KMS_ENVELOPE = "KMS_ENVELOPE"
    CODE_SIGNING = "CODE_SIGNING"


class QuantumThreatVector(StrEnum):
    SHOR_ASYMMETRIC = "SHOR_ASYMMETRIC"
    GROVER_SYMMETRIC = "GROVER_SYMMETRIC"
    CLASSICAL_WEAK = "CLASSICAL_WEAK"
    NONE = "NONE"


class PqcReadinessStatus(StrEnum):
    VULNERABLE_HNDL = "VULNERABLE_HNDL"
    VULNERABLE_TRANSITIONAL = "VULNERABLE_TRANSITIONAL"
    HYBRID_TRANSITION = "HYBRID_TRANSITION"
    QUANTUM_SAFE = "QUANTUM_SAFE"


class MigrationPriority(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class CryptoAssetMetadata(BaseModel):
    """Normalized cryptographic metadata for a certificate, TLS/SSH endpoint, KMS key, or token issuer."""

    asset_id: str
    name: str
    kind: CryptoAssetKind
    key_exchange: str | None = None
    signature_algorithm: str | None = None
    symmetric_cipher: str | None = None
    hash_algorithm: str | None = None
    tls_version: str | None = None
    data_retention_years: int = Field(default=0, ge=0)
    automated_rotation: bool | None = None
    cert_validity_days: int | None = Field(default=None, ge=0)


class PqcFinding(BaseModel):
    """Audit verdict, crypto-agility notes, and NIST PQC migration guidance for a single asset."""

    asset_id: str
    name: str
    kind: CryptoAssetKind
    status: PqcReadinessStatus
    threat_vector: QuantumThreatVector
    hndl_exposed: bool
    priority: MigrationPriority
    vulnerable_primitives: list[str] = Field(default_factory=list)
    agility_notes: list[str] = Field(default_factory=list)
    recommended_target: str
    nist_standard: str
    rationale: str


class PqcAuditReport(BaseModel):
    """Aggregate PQC readiness scorecard and prioritized migration plan."""

    total_assets: int
    vulnerable_count: int
    hndl_exposed_count: int
    hybrid_count: int
    quantum_safe_count: int
    readiness_score_pct: float
    findings: list[PqcFinding]
    migration_plan: list[str]


_CLASSICAL_WEAK_TOKENS = (
    "SHA-1",
    "SHA1",
    "MD5",
    "RC4",
    "3DES",
    "DES",
    "TLS 1.0",
    "TLS 1.1",
    "RSA-1024",
    "SSH-RSA",
    "ALG:NONE",
)
_SHOR_TOKENS = (
    "RSA",
    "ECDSA",
    "ECDHE",
    "ECDH",
    "ED25519",
    "ED448",
    "X25519",
    "CURVE25519",
    "X448",
    "DSA",
    "DH",
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "EDDSA",
    "NISTP256",
    "NISTP384",
)
_PQC_KEX_TOKENS = ("ML-KEM", "MLKEM", "KYBER", "SNTRUP761")
_PQC_SIG_TOKENS = ("ML-DSA", "MLDSA", "SLH-DSA", "DILITHIUM", "FALCON")
_GROVER_WEAK_SYMMETRIC = ("AES-128", "AES128", "HS256")
_QUANTUM_SAFE_SYMMETRIC = ("AES-256", "AES256", "CHACHA20-POLY1305", "HS512")


def _contains_any(value: str | None, tokens: tuple[str, ...]) -> bool:
    if not value:
        return False
    upper = value.upper()
    return any(token in upper for token in tokens)


def _contains_shor_token(value: str | None) -> bool:
    """Check for classical Shor-vulnerable algorithms after stripping PQC algorithm names."""
    if not value:
        return False
    cleaned = value.upper()
    for pqc_token in _PQC_KEX_TOKENS + _PQC_SIG_TOKENS:
        cleaned = cleaned.replace(pqc_token, "")
    return any(token in cleaned for token in _SHOR_TOKENS)


class PQCAuditor:
    """Deterministic PQC & Crypto-Agility auditor for PKI, TLS, SAML, JWT, SSH, KMS, and code-signing assets."""

    DEFAULT_SAMPLE_ASSETS: list[CryptoAssetMetadata] = [
        CryptoAssetMetadata(
            asset_id="AST-TLS-01",
            name="Public API Gateway (api.example.com)",
            kind=CryptoAssetKind.TLS_HANDSHAKE,
            key_exchange="ECDHE-X25519",
            signature_algorithm="ECDSA-P256-SHA256",
            symmetric_cipher="AES-128-GCM",
            hash_algorithm="SHA-256",
            tls_version="TLS 1.3",
            data_retention_years=10,
            automated_rotation=True,
            cert_validity_days=90,
        ),
        CryptoAssetMetadata(
            asset_id="AST-SAML-01",
            name="Legacy IdP SAML Signing Certificate",
            kind=CryptoAssetKind.SAML_ASSERTION,
            signature_algorithm="RSA-2048-SHA1",
            hash_algorithm="SHA-1",
            data_retention_years=7,
            automated_rotation=False,
            cert_validity_days=1095,
        ),
        CryptoAssetMetadata(
            asset_id="AST-JWT-01",
            name="Customer OAuth/JWT Token Issuer",
            kind=CryptoAssetKind.JWT_TOKEN,
            signature_algorithm="ES256 (ECDSA P-256)",
            hash_algorithm="SHA-256",
            data_retention_years=1,
            automated_rotation=True,
        ),
        CryptoAssetMetadata(
            asset_id="AST-SSH-01",
            name="Bastion SSH Host & Key Exchange",
            kind=CryptoAssetKind.SSH_ENDPOINT,
            key_exchange="curve25519-sha256 (X25519)",
            signature_algorithm="ssh-ed25519",
            symmetric_cipher="CHACHA20-POLY1305",
            data_retention_years=5,
            automated_rotation=False,
        ),
        CryptoAssetMetadata(
            asset_id="AST-KMS-01",
            name="Database Backup Envelope Key (KMS)",
            kind=CryptoAssetKind.KMS_ENVELOPE,
            key_exchange="RSA-OAEP-2048",
            symmetric_cipher="AES-256-GCM",
            data_retention_years=10,
            automated_rotation=True,
        ),
        CryptoAssetMetadata(
            asset_id="AST-TLS-02",
            name="Edge Hybrid PQC Ingress (Cloudflare-style)",
            kind=CryptoAssetKind.TLS_HANDSHAKE,
            key_exchange="X25519+MLKEM768",
            signature_algorithm="ECDSA-P256-SHA256",
            symmetric_cipher="AES-256-GCM",
            hash_algorithm="SHA-256",
            tls_version="TLS 1.3",
            data_retention_years=5,
            automated_rotation=True,
            cert_validity_days=90,
        ),
        CryptoAssetMetadata(
            asset_id="AST-MESH-01",
            name="Internal PQC Service Mesh mTLS",
            kind=CryptoAssetKind.X509_CERT,
            key_exchange="ML-KEM-1024",
            signature_algorithm="ML-DSA-87",
            symmetric_cipher="AES-256-GCM",
            hash_algorithm="SHA-384",
            tls_version="TLS 1.3",
            data_retention_years=10,
            automated_rotation=True,
            cert_validity_days=30,
        ),
    ]

    @classmethod
    def parse_x509_pem(
        cls,
        pem_bytes: bytes,
        asset_id: str = "X509-PEM-01",
        name: str = "X.509 Certificate",
    ) -> CryptoAssetMetadata:
        """Parse a PEM-encoded X.509 certificate into normalized CryptoAssetMetadata."""
        cert = x509.load_pem_x509_certificate(pem_bytes)
        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey):
            key_desc = f"RSA-{pub_key.key_size}"
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            key_desc = f"ECDSA-{pub_key.curve.name.upper()}"
        elif isinstance(pub_key, ed25519.Ed25519PublicKey):
            key_desc = "ED25519"
        elif isinstance(pub_key, ed448.Ed448PublicKey):
            key_desc = "ED448"
        elif isinstance(pub_key, dsa.DSAPublicKey):
            key_desc = f"DSA-{pub_key.key_size}"
        else:
            key_desc = type(pub_key).__name__

        sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "UNKNOWN"
        validity_days = max(0, (cert.not_valid_after_utc - cert.not_valid_before_utc).days)

        return CryptoAssetMetadata(
            asset_id=asset_id,
            name=name,
            kind=CryptoAssetKind.X509_CERT,
            signature_algorithm=f"{key_desc}-{sig_hash}",
            hash_algorithm=sig_hash,
            cert_validity_days=validity_days,
        )

    @classmethod
    def parse_jwt_token(
        cls,
        token: str,
        asset_id: str = "JWT-RAW-01",
        name: str = "JWT Token",
    ) -> CryptoAssetMetadata:
        """Decode a compact JWT header and map its signing algorithm (`alg`) to CryptoAssetMetadata."""
        parts = token.strip().split(".")
        if len(parts) < 2:
            raise ValueError("Invalid JWT format: expected at least header.payload")
        header_b64 = parts[0]
        padded = header_b64 + "=" * (-len(header_b64) % 4)
        header = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        alg = str(header.get("alg", "none"))
        sig_alg = "ALG:NONE" if alg.lower() == "none" else alg
        sym_cipher = alg if alg.upper().startswith("HS") else None

        return CryptoAssetMetadata(
            asset_id=asset_id,
            name=name,
            kind=CryptoAssetKind.JWT_TOKEN,
            signature_algorithm=None if sym_cipher else sig_alg,
            symmetric_cipher=sym_cipher,
            hash_algorithm="SHA-256"
            if "256" in alg
            else ("SHA-384" if "384" in alg else ("SHA-512" if "512" in alg else None)),
        )

    @classmethod
    def parse_saml_xml(
        cls,
        xml_text: str,
        asset_id: str = "SAML-XML-01",
        name: str = "SAML Metadata / Assertion",
    ) -> CryptoAssetMetadata:
        """Extract SignatureMethod and DigestMethod URIs from SAML XML into CryptoAssetMetadata."""
        root = ET.fromstring(xml_text)
        sig_uris: list[str] = []
        digest_uris: list[str] = []
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            alg = elem.attrib.get("Algorithm")
            if not alg:
                continue
            if tag == "SignatureMethod":
                sig_uris.append(alg.rsplit("#", 1)[-1].upper())
            elif tag == "DigestMethod":
                digest_uris.append(alg.rsplit("#", 1)[-1].upper())

        return CryptoAssetMetadata(
            asset_id=asset_id,
            name=name,
            kind=CryptoAssetKind.SAML_ASSERTION,
            signature_algorithm=", ".join(dict.fromkeys(sig_uris)) or "UNKNOWN",
            hash_algorithm=", ".join(dict.fromkeys(digest_uris)) or None,
        )

    @classmethod
    def audit_asset(cls, asset: CryptoAssetMetadata) -> PqcFinding:
        """Evaluate a single cryptographic asset for HNDL, Shor, Grover, classical weaknesses, and crypto-agility."""
        vulnerable: list[str] = []
        recommendations: list[str] = []
        nist_standards: list[str] = []
        rationales: list[str] = []
        agility_notes: list[str] = []

        if asset.automated_rotation is False:
            agility_notes.append("Manual/static key rotation slows PQC cutover; automate via ACME/KMS.")
        if asset.cert_validity_days is not None and asset.cert_validity_days > 365:
            agility_notes.append(
                f"Long-lived {asset.cert_validity_days}-day certificate reduces crypto-agility; target <=90 days."
            )

        classical_weak = (
            _contains_any(asset.signature_algorithm, _CLASSICAL_WEAK_TOKENS)
            or _contains_any(asset.hash_algorithm, _CLASSICAL_WEAK_TOKENS)
            or _contains_any(asset.tls_version, _CLASSICAL_WEAK_TOKENS)
        )
        if classical_weak:
            if _contains_any(asset.hash_algorithm, ("SHA-1", "SHA1")) or _contains_any(
                asset.signature_algorithm, ("SHA-1", "SHA1")
            ):
                vulnerable.append("SHA-1")
                rationales.append("SHA-1 is already broken against classical collision attacks.")
            if _contains_any(asset.tls_version, ("TLS 1.0", "TLS 1.1")):
                vulnerable.append(asset.tls_version or "Legacy TLS")
                rationales.append("Deprecated TLS version lacks modern AEAD and PQC hybrid support.")
            if _contains_any(asset.signature_algorithm, ("RSA-1024", "SSH-RSA", "ALG:NONE")):
                vulnerable.append(asset.signature_algorithm or "Weak Signature")
                rationales.append("Classically broken or unauthenticated signature algorithm.")

        kex_has_pqc = _contains_any(asset.key_exchange, _PQC_KEX_TOKENS)
        kex_has_shor = _contains_shor_token(asset.key_exchange)
        sig_has_pqc = _contains_any(asset.signature_algorithm, _PQC_SIG_TOKENS)
        sig_has_shor = _contains_shor_token(asset.signature_algorithm)
        sym_grover_weak = _contains_any(asset.symmetric_cipher, _GROVER_WEAK_SYMMETRIC)

        hndl_exposed = False
        if kex_has_shor and not kex_has_pqc:
            vulnerable.append(f"KEX:{asset.key_exchange}")
            if asset.kind == CryptoAssetKind.SSH_ENDPOINT:
                recommendations.append("OpenSSH hybrid mlkem768x25519-sha256 (or sntrup761x25519)")
            elif asset.kind == CryptoAssetKind.KMS_ENVELOPE:
                recommendations.append("Hybrid/PQC KEM key wrapping (ML-KEM-1024) + AES-256-GCM DEKs")
            else:
                recommendations.append("Hybrid TLS 1.3 X25519+MLKEM768 (or ML-KEM-1024)")
            nist_standards.append("FIPS 203 (ML-KEM)")
            hndl_exposed = True
            rationales.append(
                f"Key exchange/wrapping '{asset.key_exchange}' is vulnerable to Shor's algorithm and Harvest Now, Decrypt Later (HNDL)."
            )

        if sig_has_shor and not sig_has_pqc:
            vulnerable.append(f"SIG:{asset.signature_algorithm}")
            recommendations.append("ML-DSA-65 (or hybrid ECDSA+ML-DSA-65)")
            nist_standards.append("FIPS 204 (ML-DSA)")
            rationales.append(
                f"Signature '{asset.signature_algorithm}' relies on classical factoring/discrete-log math broken by Shor's algorithm."
            )

        if sym_grover_weak:
            vulnerable.append(f"SYM:{asset.symmetric_cipher}")
            recommendations.append(
                "AES-256-GCM" if "AES" in (asset.symmetric_cipher or "").upper() else "HS512 / ML-DSA"
            )
            nist_standards.append("NIST SP 800-131A / AES-256")
            rationales.append(
                f"Symmetric primitive '{asset.symmetric_cipher}' loses half its effective key bits under Grover's algorithm; upgrade to 256-bit."
            )

        is_hybrid = (
            (kex_has_pqc and kex_has_shor)
            or (sig_has_pqc and sig_has_shor)
            or (kex_has_pqc and sig_has_shor and not sig_has_pqc)
        )

        if not vulnerable and (
            kex_has_pqc or sig_has_pqc or _contains_any(asset.symmetric_cipher, _QUANTUM_SAFE_SYMMETRIC)
        ):
            status = PqcReadinessStatus.HYBRID_TRANSITION if is_hybrid else PqcReadinessStatus.QUANTUM_SAFE
            threat_vector = QuantumThreatVector.NONE
            priority = MigrationPriority.LOW
            target = (
                "Maintain crypto-agility; complete pure ML-DSA cutover when ecosystem supports"
                if is_hybrid
                else "Compliant — maintain crypto-agility"
            )
            std = ", ".join(dict.fromkeys(nist_standards)) or "FIPS 203 / FIPS 204 / AES-256"
            rationale = (
                "Hybrid PQC key exchange deployed; no immediate HNDL exposure."
                if is_hybrid
                else "Asset uses NIST PQC (ML-KEM/ML-DSA) and/or 256-bit symmetric cryptography."
            )
        elif kex_has_pqc and sig_has_shor and not sym_grover_weak and not classical_weak:
            status = PqcReadinessStatus.HYBRID_TRANSITION
            threat_vector = QuantumThreatVector.SHOR_ASYMMETRIC
            priority = MigrationPriority.MEDIUM
            target = "Add FIPS 204 ML-DSA-65 authentication alongside X25519+MLKEM768"
            std = "FIPS 203 (ML-KEM) + FIPS 204 (ML-DSA)"
            rationale = "Hybrid ML-KEM protects against HNDL confidentiality harvest; classical signature still requires ML-DSA migration for quantum-safe authentication."
        else:
            if classical_weak:
                threat_vector = QuantumThreatVector.CLASSICAL_WEAK
            elif kex_has_shor or sig_has_shor:
                threat_vector = QuantumThreatVector.SHOR_ASYMMETRIC
            else:
                threat_vector = QuantumThreatVector.GROVER_SYMMETRIC

            if hndl_exposed or classical_weak:
                status = (
                    PqcReadinessStatus.VULNERABLE_HNDL if hndl_exposed else PqcReadinessStatus.VULNERABLE_TRANSITIONAL
                )
                priority = (
                    MigrationPriority.CRITICAL
                    if (classical_weak or asset.data_retention_years >= 5)
                    else MigrationPriority.HIGH
                )
            elif threat_vector == QuantumThreatVector.SHOR_ASYMMETRIC:
                status = PqcReadinessStatus.VULNERABLE_TRANSITIONAL
                priority = MigrationPriority.HIGH
            else:
                status = PqcReadinessStatus.VULNERABLE_TRANSITIONAL
                priority = MigrationPriority.HIGH if asset.data_retention_years >= 5 else MigrationPriority.MEDIUM

            target = " + ".join(dict.fromkeys(recommendations)) or "Upgrade to FIPS 203 / FIPS 204 + AES-256"
            std = ", ".join(dict.fromkeys(nist_standards)) or "FIPS 203 / FIPS 204"
            rationale = " ".join(rationales)

        return PqcFinding(
            asset_id=asset.asset_id,
            name=asset.name,
            kind=asset.kind,
            status=status,
            threat_vector=threat_vector,
            hndl_exposed=hndl_exposed,
            priority=priority,
            vulnerable_primitives=vulnerable,
            agility_notes=agility_notes,
            recommended_target=target,
            nist_standard=std,
            rationale=rationale,
        )

    @classmethod
    def audit_inventory(cls, assets: list[CryptoAssetMetadata]) -> PqcAuditReport:
        """Audit a list of cryptographic assets and synthesize a NIST PQC migration plan."""
        findings = [cls.audit_asset(asset) for asset in assets]
        total = len(findings)
        hndl_count = sum(1 for f in findings if f.hndl_exposed)
        hybrid_count = sum(1 for f in findings if f.status == PqcReadinessStatus.HYBRID_TRANSITION)
        safe_count = sum(1 for f in findings if f.status == PqcReadinessStatus.QUANTUM_SAFE)
        vuln_count = sum(
            1
            for f in findings
            if f.status in (PqcReadinessStatus.VULNERABLE_HNDL, PqcReadinessStatus.VULNERABLE_TRANSITIONAL)
        )

        score = round(((safe_count + 0.5 * hybrid_count) / total) * 100.0, 1) if total > 0 else 100.0

        migration_plan: list[str] = []
        priority_order = {
            MigrationPriority.CRITICAL: 0,
            MigrationPriority.HIGH: 1,
            MigrationPriority.MEDIUM: 2,
            MigrationPriority.LOW: 3,
        }
        for finding in sorted(findings, key=lambda f: priority_order[f.priority]):
            if finding.status != PqcReadinessStatus.QUANTUM_SAFE:
                agility_suffix = f" | Agility: {' '.join(finding.agility_notes)}" if finding.agility_notes else ""
                migration_plan.append(
                    f"[{finding.priority.value}] {finding.asset_id} ({finding.name}): "
                    f"Migrate {', '.join(finding.vulnerable_primitives)} -> {finding.recommended_target} ({finding.nist_standard}).{agility_suffix}"
                )

        if not migration_plan:
            migration_plan.append("[LOW] All inventoried cryptographic assets meet NIST PQC readiness targets.")

        return PqcAuditReport(
            total_assets=total,
            vulnerable_count=vuln_count,
            hndl_exposed_count=hndl_count,
            hybrid_count=hybrid_count,
            quantum_safe_count=safe_count,
            readiness_score_pct=score,
            findings=findings,
            migration_plan=migration_plan,
        )

    @classmethod
    def audit_file(cls, path: Path) -> PqcAuditReport:
        """Auto-detect and audit a JSON inventory, PEM X.509 certificate, SAML XML, or raw JWT file."""
        if not path.exists():
            raise FileNotFoundError(f"PQC inventory file not found: {path}")

        suffix = path.suffix.lower()
        if suffix in (".pem", ".crt", ".cer"):
            asset = cls.parse_x509_pem(path.read_bytes(), asset_id=path.stem.upper(), name=path.name)
            return cls.audit_inventory([asset])
        if suffix == ".xml":
            asset = cls.parse_saml_xml(
                path.read_text(encoding="utf-8"),
                asset_id=path.stem.upper(),
                name=path.name,
            )
            return cls.audit_inventory([asset])
        if suffix in (".jwt", ".txt"):
            text = path.read_text(encoding="utf-8").strip()
            asset = cls.parse_jwt_token(text, asset_id=path.stem.upper(), name=path.name)
            return cls.audit_inventory([asset])

        raw = json.loads(path.read_text(encoding="utf-8"))
        items = raw["assets"] if isinstance(raw, dict) and "assets" in raw else raw
        assets = [CryptoAssetMetadata.model_validate(item) for item in items]
        return cls.audit_inventory(assets)

    @classmethod
    def render_markdown(cls, report: PqcAuditReport) -> str:
        """Render a Markdown PQC Readiness & Crypto-Agility Audit Report."""
        lines = [
            "# Post-Quantum Cryptography (PQC) & Crypto-Agility Audit",
            "",
            "## Executive Summary",
            f"- **Total Cryptographic Assets Audited:** {report.total_assets}",
            f"- **PQC Readiness Score:** {report.readiness_score_pct:.1f}%",
            f"- **Vulnerable (Action Required):** {report.vulnerable_count}",
            f"- **HNDL Exposed (Harvest Now, Decrypt Later):** {report.hndl_exposed_count}",
            f"- **Hybrid Transition (e.g., X25519+MLKEM768):** {report.hybrid_count}",
            f"- **Quantum-Safe (NIST PQC):** {report.quantum_safe_count}",
            "",
            "## Asset Inventory & Vulnerability Findings",
            "",
            "| Asset ID | Asset Name | Kind | Status | HNDL | Priority | Vulnerable Primitives | NIST Target |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for f in report.findings:
            prims = ", ".join(f.vulnerable_primitives) if f.vulnerable_primitives else "None"
            hndl = "YES" if f.hndl_exposed else "NO"
            lines.append(
                f"| `{f.asset_id}` | {f.name} | `{f.kind.value}` | `{f.status.value}` | **{hndl}** | `{f.priority.value}` | {prims} | {f.recommended_target} |"
            )

        lines.extend(["", "## Prioritized NIST PQC Migration Plan", ""])
        for idx, step in enumerate(report.migration_plan, start=1):
            lines.append(f"{idx}. {step}")

        return "\n".join(lines) + "\n"
