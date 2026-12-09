"""Tests for Milestone 6 Post-Quantum Cryptography (PQC) & Crypto-Agility Audit."""

import json
from pathlib import Path

import pytest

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
    )
    finding = PQCAuditor.audit_asset(asset)

    assert finding.threat_vector == QuantumThreatVector.CLASSICAL_WEAK
    assert finding.priority == MigrationPriority.CRITICAL
    assert finding.hndl_exposed is False
    assert "SHA-1" in finding.vulnerable_primitives
    assert "ML-DSA" in finding.recommended_target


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


def test_default_inventory_and_markdown_rendering() -> None:
    report = PQCAuditor.audit_inventory(PQCAuditor.DEFAULT_SAMPLE_ASSETS)

    assert report.total_assets == 5
    assert report.hndl_exposed_count == 1
    assert report.hybrid_count == 1
    assert report.quantum_safe_count == 1
    assert report.vulnerable_count == 3
    assert report.readiness_score_pct == 30.0
    assert len(report.migration_plan) == 4

    md = PQCAuditor.render_markdown(report)
    assert "# Post-Quantum Cryptography (PQC) & Crypto-Agility Audit" in md
    assert "Prioritized NIST PQC Migration Plan" in md
    assert "AST-TLS-01" in md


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
