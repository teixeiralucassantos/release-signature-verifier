import hashlib
import hmac
import json
from typing import Dict


class UntrustedKeyError(Exception):
    pass


class RevokedKeyError(Exception):
    pass


class SignatureMismatchError(Exception):
    pass


def canonicalize_manifest(manifest: Dict) -> bytes:
    """Serializa um manifesto de release (nome do arquivo -> hash
    sha256 do conteudo, mais metadados como versao) de forma
    deterministica (chaves ordenadas, sem espacos), para que a mesma
    estrutura de dados sempre produza os mesmos bytes a assinar,
    independente da ordem em que os campos foram inseridos no dicionario
    em memoria."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(secret: str, manifest: Dict) -> str:
    canonical = canonicalize_manifest(manifest)
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


class ReleaseSignatureVerifier:
    """Verifica a integridade e a autenticidade de um manifesto de
    release de software (a lista de arquivos do pacote e seus hashes de
    conteudo, mais metadados como versao) assinado por uma chave
    conhecida -- o mesmo tipo de verificacao usado por pipelines de CI/CD
    para garantir que um artefato de build publicado nao foi alterado
    entre a etapa de build e a etapa de deploy, e que foi de fato
    assinado por um processo de build autorizado (nao por alguem que
    comprometeu o repositorio de artefatos).

    Mantem um "trust store" (`key_id -> segredo`) de chaves conhecidas; a
    verificacao falha se a chave usada para assinar nao for conhecida
    (`UntrustedKeyError`), se tiver sido revogada (`RevokedKeyError`,
    ex: apos um vazamento de chave suspeito) ou se a assinatura nao
    corresponder ao manifesto (`SignatureMismatchError`, indicando que o
    manifesto foi alterado apos ser assinado, ou que a assinatura e
    simplesmente invalida).
    """

    def __init__(self):
        self._trusted_keys: Dict[str, str] = {}
        self._revoked_key_ids: set = set()

    def add_trusted_key(self, key_id: str, secret: str) -> None:
        self._trusted_keys[key_id] = secret
        self._revoked_key_ids.discard(key_id)

    def revoke_key(self, key_id: str) -> None:
        self._revoked_key_ids.add(key_id)

    def is_revoked(self, key_id: str) -> bool:
        return key_id in self._revoked_key_ids

    def verify_manifest(self, key_id: str, manifest: Dict, signature: str) -> None:
        """Levanta uma excecao se a verificacao falhar por qualquer
        motivo; nao levanta nada (retorna normalmente) se o manifesto
        for autentico e integro."""
        if key_id in self._revoked_key_ids:
            raise RevokedKeyError(f"a chave '{key_id}' foi revogada e nao e mais confiavel")

        if key_id not in self._trusted_keys:
            raise UntrustedKeyError(f"chave desconhecida: '{key_id}' nao esta no trust store")

        secret = self._trusted_keys[key_id]
        expected_signature = sign_manifest(secret, manifest)

        if not hmac.compare_digest(expected_signature, signature):
            raise SignatureMismatchError(
                "a assinatura nao corresponde ao manifesto: ele pode ter sido alterado apos ser assinado"
            )
