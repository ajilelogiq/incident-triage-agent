"""Tests for Milestone 6 Post-Quantum Cryptography (PQC) & Crypto-Agility Audit."""

import base64
import datetime as dt
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from incident_triage_agent import (
    CryptoAssetKind,
    CryptoAssetMetadata,
    MigrationPriority,
    PQCAuditor,
    PqcReadinessStatus,
    QuantumThreatVector,
    main,
)


def test_tls_classical_kex_and_aes128_flags_hndl_and_grover() -> None:
    asset = CryptoAssetMetadata(
        asset_id="TLS-01",
        name="Gateway TLS",
        kind=CryptoAssetKind.TLS_HANDSHAKE,
        key_exchange="ECDHE-X25519",
        signature_algorithm="ECDSA-P256-SHA256",
        symmetric_cipher="AES-128-GCM",
        hash_algorithm="SHA-256",
        tls_version="TLS 1.3",
        data_retention_years=10,
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.status == PqcReadinessStatus.VULNERABLE_HNDL
    assert finding.hndl_exposed is True
    assert finding.priority == MigrationPriority.CRITICAL
    assert finding.threat_vector == QuantumThreatVector.SHOR_ASYMMETRIC
    assert "KEX:ECDHE-X25519" in finding.vulnerable_primitives
    assert "SIG:ECDSA-P256-SHA256" in finding.vulnerable_primitives
    assert "SYM:AES-128-GCM" in finding.vulnerable_primitives
    assert "FIPS 203" in finding.nist_standard
    assert "FIPS 204" in finding.nist_standard


def test_legacy_saml_sha1_flags_classical_weak_and_critical() -> None:
    asset = CryptoAssetMetadata(
        asset_id="SAML-01",
        name="Legacy SAML IdP",
        kind=CryptoAssetKind.SAML_ASSERTION,
        signature_algorithm="RSA-2048-SHA1",
        hash_algorithm="SHA-1",
        data_retention_years=2,
        automated_rotation=False,
        cert_validity_days=1095,
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.threat_vector == QuantumThreatVector.CLASSICAL_WEAK
    assert finding.priority == MigrationPriority.CRITICAL
    assert finding.hndl_exposed is False
    assert "SHA-1" in finding.vulnerable_primitives
    assert "ML-DSA" in finding.recommended_target
    assert len(finding.agility_notes) == 2


def test_jwt_es256_flags_shor_without_hndl() -> None:
    asset = CryptoAssetMetadata(
        asset_id="JWT-01",
        name="OAuth Issuer",
        kind=CryptoAssetKind.JWT_TOKEN,
        signature_algorithm="ES256",
        hash_algorithm="SHA-256",
        data_retention_years=1,
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.status == PqcReadinessStatus.VULNERABLE_TRANSITIONAL
    assert finding.hndl_exposed is False
    assert finding.threat_vector == QuantumThreatVector.SHOR_ASYMMETRIC
    assert finding.priority == MigrationPriority.HIGH


def test_ssh_and_kms_envelope_flag_hndl_with_domain_targets() -> None:
    ssh = CryptoAssetMetadata(
        asset_id="SSH-01",
        name="Bastion SSH",
        kind=CryptoAssetKind.SSH_ENDPOINT,
        key_exchange="curve25519-sha256",
        signature_algorithm="ssh-ed25519",
        data_retention_years=5,
        automated_rotation=False,
    )
    kms = CryptoAssetMetadata(
        asset_id="KMS-01",
        name="Backup Envelope Key",
        kind=CryptoAssetKind.KMS_ENVELOPE,
        key_exchange="RSA-OAEP-2048",
        symmetric_cipher="AES-256-GCM",
        data_retention_years=10,
    )
    ssh_finding = PQCAuditor.audit_asset(ssh)
    kms_finding = PQCAuditor.audit_asset(kms)

    assert ssh_finding.hndl_exposed is True
    assert "mlkem768x25519-sha256" in ssh_finding.recommended_target
    assert len(ssh_finding.agility_notes) == 1
    assert kms_finding.hndl_exposed is True
    assert kms_finding.priority == MigrationPriority.CRITICAL
    assert "ML-KEM-1024" in kms_finding.recommended_target


def test_hybrid_tls_eliminates_hndl_and_reports_hybrid_transition() -> None:
    asset = CryptoAssetMetadata(
        asset_id="TLS-HYB",
        name="Hybrid Edge TLS",
        kind=CryptoAssetKind.TLS_HANDSHAKE,
        key_exchange="X25519+MLKEM768",
        signature_algorithm="ECDSA-P256-SHA256",
        symmetric_cipher="AES-256-GCM",
        hash_algorithm="SHA-256",
        tls_version="TLS 1.3",
        data_retention_years=5,
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.status == PqcReadinessStatus.HYBRID_TRANSITION
    assert finding.hndl_exposed is False
    assert finding.priority == MigrationPriority.MEDIUM
    assert "ML-DSA" in finding.recommended_target


def test_pure_pqc_asset_is_quantum_safe() -> None:
    asset = CryptoAssetMetadata(
        asset_id="MESH-01",
        name="PQC Service Mesh",
        kind=CryptoAssetKind.X509_CERT,
        key_exchange="ML-KEM-1024",
        signature_algorithm="ML-DSA-87",
        symmetric_cipher="AES-256-GCM",
        hash_algorithm="SHA-384",
        tls_version="TLS 1.3",
        data_retention_years=10,
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.status == PqcReadinessStatus.QUANTUM_SAFE
    assert finding.hndl_exposed is False
    assert finding.threat_vector == QuantumThreatVector.NONE
    assert finding.priority == MigrationPriority.LOW
    assert finding.vulnerable_primitives == []


def test_real_x509_pem_jwt_and_saml_xml_parsers(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=730))
        .sign(key, hashes.SHA256())
    )
    pem_path = tmp_path / "gateway.pem"
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem_report = PQCAuditor.audit_file(pem_path)
    assert pem_report.findings[0].kind == CryptoAssetKind.X509_CERT
    assert "RSA-2048" in pem_report.findings[0].vulnerable_primitives[0]
    assert any("730-day" in note for note in pem_report.findings[0].agility_notes)

    jwt_header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    jwt_payload = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
    jwt_path = tmp_path / "token.jwt"
    jwt_path.write_text(f"{jwt_header}.{jwt_payload}.sig", encoding="utf-8")
    jwt_report = PQCAuditor.audit_file(jwt_path)
    assert jwt_report.findings[0].kind == CryptoAssetKind.JWT_TOKEN
    assert "SIG:RS256" in jwt_report.findings[0].vulnerable_primitives

    saml_path = tmp_path / "idp.xml"
    saml_path.write_text(
        '<EntityDescriptor xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>'
        '<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>'
        "</EntityDescriptor>",
        encoding="utf-8",
    )
    saml_report = PQCAuditor.audit_file(saml_path)
    assert saml_report.findings[0].kind == CryptoAssetKind.SAML_ASSERTION
    assert saml_report.findings[0].threat_vector == QuantumThreatVector.CLASSICAL_WEAK


def test_default_inventory_and_markdown_rendering() -> None:
    report = PQCAuditor.audit_inventory(PQCAuditor.DEFAULT_SAMPLE_ASSETS)

    assert report.total_assets == 7
    assert report.hndl_exposed_count == 3
    assert report.hybrid_count == 1
    assert report.quantum_safe_count == 1
    assert report.vulnerable_count == 5
    assert report.readiness_score_pct == 21.4
    assert len(report.migration_plan) == 6

    md = PQCAuditor.render_markdown(report)
    assert "# Post-Quantum Cryptography (PQC) & Crypto-Agility Audit" in md
    assert "Prioritized NIST PQC Migration Plan" in md
    assert "AST-SSH-01" in md
    assert "AST-KMS-01" in md


def test_cli_pqc_audit_with_file_and_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inventory_path = tmp_path / "pqc_inventory.json"
    output_path = tmp_path / "pqc_report.md"
    inventory_path.write_text(
        json.dumps(
            {
                "assets": [
                    {
                        "asset_id": "CUSTOM-01",
                        "name": "Custom PQC Endpoint",
                        "kind": "TLS_HANDSHAKE",
                        "key_exchange": "ML-KEM-768",
                        "signature_algorithm": "ML-DSA-65",
                        "symmetric_cipher": "AES-256-GCM",
                        "tls_version": "TLS 1.3",
                        "data_retention_years": 3,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc:
        main(["--pqc-audit", "--file", str(inventory_path), "--output", str(output_path)])

    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "PQC Readiness Score:** 100.0%" in captured.out
    assert output_path.exists()
    assert "CUSTOM-01" in output_path.read_text(encoding="utf-8")


def test_cli_pqc_audit_missing_file_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(SystemExit) as exc:
        main(["--pqc-audit", "--file", str(missing)])

    assert exc.value.code == 2
    assert "not found" in capsys.readouterr().err


def test_hardening_xxe_doctype_rejected_in_saml_xml() -> None:
    from incident_triage_agent import PqcAuditError

    xxe_xml = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
    with pytest.raises(PqcAuditError, match="DOCTYPE or ENTITY"):
        PQCAuditor.parse_saml_xml(xxe_xml)


def test_hardening_malformed_inputs_raise_pqc_audit_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from incident_triage_agent import PqcAuditError

    bad_jwt = tmp_path / "bad.jwt"
    bad_jwt.write_text("not-a-jwt", encoding="utf-8")
    with pytest.raises(PqcAuditError):
        PQCAuditor.audit_file(bad_jwt)

    bad_pem = tmp_path / "bad.pem"
    bad_pem.write_text("not-a-pem", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["--pqc-audit", "--file", str(bad_pem)])
    assert exc.value.code == 2
    assert "[ERROR]" in capsys.readouterr().err


def test_hardening_pem_chain_and_expired_cert(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.example.com")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=400))
        .not_valid_after(now - dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    root = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.example.com")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=10))
        .not_valid_after(now + dt.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    chain_path = tmp_path / "bundle.pem"
    chain_path.write_bytes(
        leaf.public_bytes(serialization.Encoding.PEM) + root.public_bytes(serialization.Encoding.PEM)
    )
    report = PQCAuditor.audit_file(chain_path)
    assert report.total_assets == 2
    assert report.findings[0].priority == MigrationPriority.CRITICAL
    assert any("EXPIRED" in note for note in report.findings[0].agility_notes)


def test_hardening_undersized_rsa_ssh_pubkey_code_signing_and_empty_metadata(tmp_path: Path) -> None:
    weak_rsa = PQCAuditor.audit_asset(
        CryptoAssetMetadata(
            asset_id="RSA-WEAK",
            name="Legacy 1536-bit Key",
            kind=CryptoAssetKind.X509_CERT,
            signature_algorithm="RSA-1536-SHA256",
        )
    )
    assert weak_rsa.threat_vector == QuantumThreatVector.CLASSICAL_WEAK
    assert "RSA-1536" in weak_rsa.vulnerable_primitives

    pub_path = tmp_path / "id_rsa.pub"
    pub_path.write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7 user@host\n", encoding="utf-8")
    pub_report = PQCAuditor.audit_file(pub_path)
    assert pub_report.findings[0].kind == CryptoAssetKind.SSH_ENDPOINT
    assert pub_report.findings[0].threat_vector == QuantumThreatVector.CLASSICAL_WEAK

    cosign = PQCAuditor.audit_asset(
        CryptoAssetMetadata(
            asset_id="SIGN-01",
            name="Container Cosign Key",
            kind=CryptoAssetKind.CODE_SIGNING,
            signature_algorithm="ECDSA-P256",
        )
    )
    assert cosign.threat_vector == QuantumThreatVector.SHOR_ASYMMETRIC
    assert "ML-DSA" in cosign.recommended_target

    empty = PQCAuditor.audit_asset(
        CryptoAssetMetadata(asset_id="EMPTY-01", name="Empty Asset", kind=CryptoAssetKind.X509_CERT)
    )
    assert empty.threat_vector == QuantumThreatVector.NONE
    assert "Insufficient cryptographic metadata" in empty.rationale
