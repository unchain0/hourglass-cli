# hourglass (Rust)

CLI Rust do Hourglass: client tipado gerado a partir do catálogo de 343
endpoints do site, fluxo de passkey (WebAuthn) com a credencial existente,
rejeições/notificações e o gate de paridade.

## Gerar e verificar

```bash
cargo xtask parity scan    # baixa o cliente, regrava parity/endpoints.json + contracts.json + report.md
cargo xtask parity gen     # regrava src/api/*.rs a partir do catálogo
cargo xtask parity check   # exit 1 se um artefato divergir dos inputs (offline)
bash ../scripts/parity/ci.sh   # drift + relatório de paridade
```

Inputs versionados: `parity/endpoints.json` (superfície medida) e
`parity/contracts.json` (params/query/body e tipo de resposta derivados dos
módulos `src/api/*.ts` originais). Os módulos TS não são versionados (código de
terceiros); só o contrato derivado é. O scan aceita `--sources-dir` para rodar
offline sobre módulos já recuperados e `--cache` para guardar chunks e fontes.

`parity/report.md` traz a contagem por método/recurso, a cobertura por comando,
os símbolos Go já existentes e as rotas cujo módulo de página não faz chamada
de API direta.

## Uso

```bash
export HOURGLASS_URL=https://app.hourglass-app.com
export WEBAUTHN_CREDENTIALS_PATH=$HOME/.hourglass-rpa/webauthn-credentials.json
export WEBAUTHN_TOKENS_PATH=$HOME/.hourglass-rpa/auth-tokens.json

hourglass auth webauthn              # fluxo de passkey (hand-written)
hourglass auth status
hourglass notifications --from 2026-01-01 --to 2026-01-31
hourglass rejections --from 2026-01-01 --to 2026-01-31

hourglass scheduling                 # lista as 174 ações do recurso
hourglass fsreport get-users         # GET executa direto
hourglass scheduling save-put-1 --param id=9 --body @body.json
                                     # write: dry-run por padrão
hourglass scheduling save-put-1 --param id=9 --body @body.json --yes
                                     # executa de verdade
hourglass api auth delete-passkey --param pkId=7 --yes
hourglass parity --json
```

Regras do client gerado:

- `--param key=value` preenche o placeholder `{key}` do path e é obrigatório;
  chave desconhecida ou faltante falha antes de abrir socket.
- `--query key=value` é validado contra as chaves que o módulo TS lê quando
  elas são conhecidas.
- `--body` aceita JSON literal ou `@arquivo`.
- GET roda direto; POST/PUT/DELETE/PATCH imprimem o plano e só executam com
  `--yes`. `--dry-run` força o plano em qualquer método.
- `--json` devolve o plano ou `{status, body}`.

## Gates

```bash
cargo fmt --all --check                        exit 0
cargo clippy --all-targets -- -D warnings      exit 0
cargo nextest run                              exit 0 · 50/50
cargo xtask parity check                       exit 0
cargo run -q -- parity                         exit 0 · conformant 343/343, verified 0/343
```

`parity` separa **mapped** (comando existe; 343), **conformant** (o comando
produz método/path/query/body do módulo TS; 343, medido offline) e **verified**
(fixture gravada do site; 0). O exit é 1 quando `conformant < 343`; `verified`
é publicado à parte e nunca é inflado por `mapped`. Fixtures ficam em
`crates/hourglass/fixtures/<id>.json` e são exigidas pelo teste
`verified_ids_have_replayable_fixtures`.

Escritas nascem dry-run e só rodam com `--yes`; antes de qualquer socket o
path, a query e o body são validados contra `contracts.json`. Base URL fora de
`app.hourglass-app.com` (ou loopback do harness), cookie de outro host, `rpId`
estranho, arquivo de credencial aberto e segredo em saída são recusados — ver
`PARITY.md`.
