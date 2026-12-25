import pytest

from release_signature.verifier import (
    ReleaseSignatureVerifier,
    sign_manifest,
    canonicalize_manifest,
    UntrustedKeyError,
    RevokedKeyError,
    SignatureMismatchError,
)


def sample_manifest():
    return {
        "version": "2.3.1",
        "files": {
            "app.whl": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "requirements.txt": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
    }


def test_valid_signature_from_trusted_key_passes():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci", "segredo-do-pipeline")

    manifest = sample_manifest()
    signature = sign_manifest("segredo-do-pipeline", manifest)

    verifier.verify_manifest("chave-ci", manifest, signature)  # nao deve levantar


def test_untrusted_key_raises():
    verifier = ReleaseSignatureVerifier()
    manifest = sample_manifest()
    signature = sign_manifest("segredo-qualquer", manifest)

    with pytest.raises(UntrustedKeyError):
        verifier.verify_manifest("chave-desconhecida", manifest, signature)


def test_revoked_key_raises_even_if_signature_is_otherwise_valid():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci", "segredo-do-pipeline")
    verifier.revoke_key("chave-ci")

    manifest = sample_manifest()
    signature = sign_manifest("segredo-do-pipeline", manifest)

    with pytest.raises(RevokedKeyError):
        verifier.verify_manifest("chave-ci", manifest, signature)


def test_tampered_manifest_fails_verification():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci", "segredo-do-pipeline")

    manifest = sample_manifest()
    signature = sign_manifest("segredo-do-pipeline", manifest)

    manifest_alterado = sample_manifest()
    manifest_alterado["files"]["app.whl"] = "hash-malicioso-trocado"

    with pytest.raises(SignatureMismatchError):
        verifier.verify_manifest("chave-ci", manifest_alterado, signature)


def test_wrong_secret_fails_verification():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci", "segredo-correto")

    manifest = sample_manifest()
    signature = sign_manifest("segredo-errado", manifest)

    with pytest.raises(SignatureMismatchError):
        verifier.verify_manifest("chave-ci", manifest, signature)


def test_re_adding_a_key_clears_its_revocation():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci", "segredo")
    verifier.revoke_key("chave-ci")
    assert verifier.is_revoked("chave-ci") is True

    verifier.add_trusted_key("chave-ci", "segredo-novo")  # rotacao da chave
    assert verifier.is_revoked("chave-ci") is False


def test_canonicalize_manifest_is_order_independent():
    manifest_a = {"b": 2, "a": 1}
    manifest_b = {"a": 1, "b": 2}
    assert canonicalize_manifest(manifest_a) == canonicalize_manifest(manifest_b)


def test_signature_is_deterministic_for_same_manifest_and_secret():
    manifest = sample_manifest()
    signature_1 = sign_manifest("segredo", manifest)
    signature_2 = sign_manifest("segredo", manifest)
    assert signature_1 == signature_2


def test_different_manifests_produce_different_signatures():
    manifest_a = sample_manifest()
    manifest_b = sample_manifest()
    manifest_b["version"] = "2.3.2"

    signature_a = sign_manifest("segredo", manifest_a)
    signature_b = sign_manifest("segredo", manifest_b)
    assert signature_a != signature_b


def test_multiple_trusted_keys_can_coexist():
    verifier = ReleaseSignatureVerifier()
    verifier.add_trusted_key("chave-ci-producao", "segredo-producao")
    verifier.add_trusted_key("chave-ci-staging", "segredo-staging")

    manifest = sample_manifest()
    signature_producao = sign_manifest("segredo-producao", manifest)
    signature_staging = sign_manifest("segredo-staging", manifest)

    verifier.verify_manifest("chave-ci-producao", manifest, signature_producao)
    verifier.verify_manifest("chave-ci-staging", manifest, signature_staging)
