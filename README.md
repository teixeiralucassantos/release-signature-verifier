# Release Signature Verifier

Verifica a integridade e a autenticidade de um manifesto de release de
software (a lista de arquivos do pacote e seus hashes de conteudo, mais
metadados como versao) assinado por uma chave conhecida — o mesmo tipo
de verificacao usado por pipelines de CI/CD para garantir que um
artefato publicado nao foi alterado entre o build e o deploy.

## Funcionalidades

- `sign_manifest(segredo, manifesto)`: assina um manifesto (serializado
  de forma canonica e deterministica) com HMAC-SHA256.
- `ReleaseSignatureVerifier.add_trusted_key(key_id, segredo)`: registra
  uma chave confiavel no trust store.
- `revoke_key(key_id)`: revoga uma chave (ex: apos suspeita de
  vazamento), fazendo qualquer verificacao com ela falhar mesmo que a
  assinatura em si seja valida.
- `verify_manifest(key_id, manifesto, assinatura)`: levanta
  `UntrustedKeyError` (chave desconhecida), `RevokedKeyError` (chave
  revogada) ou `SignatureMismatchError` (manifesto alterado ou
  assinatura invalida); nao levanta nada se tudo for autentico.

## Problema resolvido

Em um pipeline de CI/CD, o artefato de build (ex: um pacote `.whl`, uma
imagem de container) passa por varias etapas antes de chegar a producao
— cada etapa intermediaria (um repositorio de artefatos, uma fila de
deploy) e uma oportunidade para o artefato ser substituido por algo
malicioso, seja por um atacante que comprometeu essa etapa, seja por um
erro de pipeline que publicou a versao errada. Assinar o manifesto do
release logo apos o build, com uma chave que so o processo de build
legitimo possui, permite que qualquer etapa posterior (o deploy em
producao) verifique que o manifesto — e portanto os hashes dos arquivos
que ele lista — nao foi alterado desde entao. Manter um trust store com
MULTIPLAS chaves (uma por ambiente ou pipeline) e a capacidade de
revogar uma chave especifica permite reagir a um vazamento sem invalidar
releases legitimos assinados por outras chaves.

## Arquitetura

- `src/release_signature/verifier.py` — `canonicalize_manifest` serializa
  o manifesto com chaves ordenadas para que a assinatura seja
  deterministica independente da ordem de insercao no dicionario;
  `ReleaseSignatureVerifier` mantem o trust store e a lista de chaves
  revogadas, usando `hmac.compare_digest` para a comparacao da
  assinatura (resistente a timing attack).

## Instalacao

```powershell
pip install -r requirements.txt
```

## Uso

```python
from release_signature.verifier import ReleaseSignatureVerifier, sign_manifest

manifesto = {"version": "2.3.1", "files": {"app.whl": "9f86d08..."}}

# na etapa de build:
assinatura = sign_manifest(segredo="segredo-do-pipeline-de-build", manifest=manifesto)

# na etapa de deploy:
verifier = ReleaseSignatureVerifier()
verifier.add_trusted_key("chave-ci", "segredo-do-pipeline-de-build")
verifier.verify_manifest("chave-ci", manifesto, assinatura)  # levanta excecao se algo estiver errado
```

## Testes

```powershell
pytest -v
```

10 testes cobrindo assinatura valida, chave desconhecida, chave
revogada (mesmo com assinatura valida), manifesto adulterado, segredo
errado, rotacao de chave apos revogacao, canonicalizacao independente
da ordem dos campos, determinismo da assinatura e coexistencia de
multiplas chaves confiaveis.

## Limitacoes conhecidas

- Usa HMAC (chave simetrica compartilhada) em vez de assinatura
  assimetrica de chave publica/privada; isso exige que quem verifica
  tambem conheca o segredo, adequado para pipelines internos mas nao
  para distribuicao publica de releases (onde um esquema de chave
  publica, como o Sigstore, seria mais apropriado).
- Nao implementa expiracao automatica de chaves por tempo, apenas
  revogacao manual explicita.

## Licenca

MIT
