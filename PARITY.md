# Paridade Hourglass — site → API → CLI (10/12/2026)

## Resultado

O cliente web do Hourglass não publica OpenAPI nem documentação (`/openapi.json`,
`/swagger.json`, `/api/v0.2` respondem 404). A superfície foi recuperada do que o
navegador realmente carrega: **343 endpoints** em `/api/v0.2`, distribuídos em 6
recursos, e cada um tem **um comando no CLI**.

O pipeline é um binário Rust do próprio repositório, sem Python:

```bash
cargo xtask parity scan    # baixa o cliente, extrai a superfície, regrava tudo
cargo xtask parity gen     # regrava crates/hourglass/src/api/*.rs a partir do catálogo
cargo xtask parity check   # gate offline de drift + forma do catálogo
```

O gate de paridade separa quatro contadores:

```
$ cargo run -q -p hourglass --bin hourglass -- parity
endpoints=343 mapped=343 conformant=343 verified=0 missing=0 unverified=343
mapped=100.0% conformant=100.0% verified=0.0%
exit=0
```

- **mapped** — existe comando gerado para o endpoint.
- **conformant** — o comando produz exatamente método, path, query e body que o
  módulo TS do site produz, provado offline contra o registro e contra um mock
  local (nada sai para a rede).
- **verified** — existe fixture gravada do site, reproduzida por teste. Só o
  dono autoriza a gravação; por isso segue 0.
- **missing** — endpoint sem comando. O `parity` sai 1 se houver qualquer um.

## Contrato de escrita

- **`--param` só existe onde há placeholder.** O gerador exige exatamente as
  variáveis do path; nenhum argumento de assinatura TS vira valor descartado.
  `smpw delete-user` não pede mais um `--param user` que não entrava na URL.
- **Um valor por segmento.** O extrator nomeia placeholders repetidos pela
  expressão de origem: `/reports/{userId}/{id}`, não `/{id}/{id}`. O gerador e o
  cliente recusam template com placeholder repetido.
- **Verbo medido, não adivinhado.** O par `url`/`method` do ternário é resolvido
  nos dois ramos; as escritas `save` ganham o path de criação no POST e o de
  atualização no PUT. Verbo que não puder ser medido aborta o scan.
- **Body validado antes do socket.** Com campos declarados, o corpo precisa ser
  exatamente esses campos; com `body_required` e sem campos (escritas que enviam
  um objeto opaco), o corpo é obrigatório mas livre; nas demais, corpo é
  recusado. `assistant chat` não sai mais vazio.

## Guarda-corpos de segurança

- Base URL só em `https://app.hourglass-app.com` (ou loopback HTTP para o
  harness); userinfo, path, query e host parecido são recusados.
- Cookie é gravado com `origin` e recusado se o arquivo for de outro host ou não
  tiver origem; `auth webauthn` regrava com origem.
- `rpId` precisa ser `hourglass-app.com` e igual ao da credencial; a origem da
  asserção é a constante `WEB_ORIGIN`, nunca a resposta `begin`.
- Arquivos de credencial/token são escritos e lidos como `0600`; modo aberto
  falha antes do parse.
- `--json`, dry-run, `Debug` de plano e corpo de erro passam por redação de
  senha/token/XSRF/cookie/chave.
- Redirect não é seguido e URL absoluta é recusada na sessão.

## Método (reproduzível)

`cargo xtask parity scan` faz, em ordem:

1. baixa o shell (`https://app.hourglass-app.com/`) e os assets JS;
2. segue imports de chunk recursivamente (`assets/x.js` e `./x.js`) — **34
   chunks, 13 MB**;
3. baixa os source maps públicos — **33 maps** úteis (1 recebe 403 e é
   dispensável: `rolldown-runtime`); guarda os módulos de `sourcesContent`;
4. resolve `api.get/post/put/delete/patch` e os builders
   `fsReportPath`/`schedulingPath`/`smpwPath`/`circuitPath`, incluindo bases de
   classe, campos estáticos e o par `url`/`method` de um ternário, resolvido
   **por ramo**;
5. grava `parity/endpoints.json`, `parity/contracts.json` e
   `parity/report.md`.

Cada linha do catálogo tem:

| campo | conteúdo |
| --- | --- |
| `id` | `hg-NNN`, determinístico pela ordem `(path, method)` |
| `action` | primeiro símbolo TS que emite a chamada |
| `ui_route` | rota do SPA cujo módulo importa o recurso, quando há evidência |
| `method`, `path_template` | verbo e template com `{nome}` |
| `auth` | `session` ou `webauthn` (os três passos que o cliente chama sem sessão) |
| `request_fields` | `params` (só placeholders do path), `query`, `body` |
| `response_type`, `response_fields` | tipo de retorno TS e campos do `interface` declarado |
| `evidence` | `file`, `offset` em bytes e o literal que gerou a linha |
| `go_symbol` | proveniência histórica do método Go que cobria o endpoint, quando a anotação `// Endpoint:` casava |
| `cli_command` | comando exato (`hourglass <recurso> <slug>`) |
| `status` | `covered`, `missing` ou `unresolved` |
| `module`, `symbols`, `resource`, `scope` | proveniência e classificação |

`parity/endpoints.json` também traz `ui_actions`: rotas cujo módulo de página
(componente do router → import lazy → imports relativos) não chega a um módulo
`api/`. É uma lista de candidatas, não prova de ausência de endpoint: um filho
mais profundo pode chamar a API. Hoje são 3 (`/docs/scheduling`,
`/docs/territories`, `/whatsnew`); rotas cujo alvo lazy não está no source map
ficam de fora em vez de virarem falso `no_api`.

O scan aceita `--sources-dir` (roda offline sobre módulos já recuperados),
`--cache` (guarda chunks, maps e módulos) e `--check` (compara o catálogo
reconstruído com o versionado). Com os mesmos módulos ele reproduz 343
endpoints idênticos, método e path, sem rede.

Âncoras de auditoria (10/12/2026):

| item | valor |
| --- | --- |
| shell | redireciona para `/v2/page/app/` |
| chunk de entrada | `index-EnQ7sKzo.js`, sha256 `cbfa611aa179d62a0619465a5da4c173c4b9e4f0a93e06e2e951a8aecf16d7e8` |
| chunks / maps / módulos api | 34 / 33 / 41 |
| fonte da superfície | 2.673 módulos em `sourcesContent` |
| endpoints | 343 |

## Inventário

| método | endpoints |
| --- | ---: |
| GET | 116 |
| POST | 86 |
| PUT | 82 |
| DELETE | 57 |
| PATCH | 2 |
| **total** | **343** |

| recurso | endpoints | o que cobre |
| --- | ---: | --- |
| `scheduling` | 174 | escalas, reuniões, territórios, testemunho público, manutenção, SMPW-zone |
| `fsreport` | 85 | relatórios, usuários, congregação, assistência, transferências |
| `smpw` | 53 | zonas, turnos, pareamentos, relatórios SMPW |
| `auth` | 20 | login, senha, 2FA, passkeys/WebAuthn |
| `circuit` | 10 | circuito, co-reg, códigos |
| `assistant` | 1 | chat do assistente (fetch direto, não usa o client `ky`) |

A antiga árvore Go foi substituída pela implementação Rust. O catálogo preserva
a proveniência histórica de 5 endpoints casados pela anotação `// Endpoint:`
(`GetUsers`, `GetAVAttendants`, `SaveAVAttendantAssignee`, `GetMeetings`,
`GetNotifications`); todos os 343 comandos agora vivem no CLI Rust.

## Geração determinística

`cargo xtask parity gen` lê `parity/endpoints.json` + `parity/contracts.json`
(params de rota, chaves de query, campos de body e tipo de resposta extraídos
dos módulos TS) e emite:

- `crates/hourglass/src/api/<recurso>.rs` — uma tabela `EndpointSpec` por
  recurso, com id, ação, slug, método, path, params, query, body e escopo;
- `crates/hourglass/src/api/mod.rs` — `Method`, `Scope`, `EndpointSpec`,
  `RESOURCES`, `find(resource, slug)`, `by_id(id)` e o sha256 dos inputs.

Regras:

- nenhum path é escrito à mão; todos vêm do catálogo;
- slug é o `action` em kebab-case, com sufixo de método/índice só quando há
  colisão dentro do recurso (determinístico pela ordem de id);
- os arquivos gerados têm `#[rustfmt::skip]` e são byte-idênticos ao que o
  gerador emite;
- `cargo xtask parity check` regenera em memória e falha se um arquivo divergir,
  se um endpoint perder o comando ou se o histograma de método/recurso mudar;
- os módulos TS originais não são versionados (código de terceiros); o contrato
  derivado é, e reproduz byte a byte a partir das mesmas fontes.

## Comandos e segurança

O client (`crates/hourglass/src/client.rs`) valida o plano antes de abrir socket:

- `--param` obrigatório para cada `{placeholder}`; chave desconhecida falha;
- `--query` é rejeitada quando o módulo TS declara as chaves e a chave não está
  entre elas;
- `--body` aceita JSON literal ou `@arquivo`; GET com body falha;
- POST/PUT/DELETE/PATCH são **dry-run por padrão** e exigem `--yes`; `--dry-run`
  força o plano em qualquer método. As 227 escritas nascem bloqueadas.

Comandos hand-written continuam disponíveis: `auth webauthn` (asserção P-256
com a credencial existente, layout verificado byte a byte), `auth status`,
`rejections` e `notifications`.

## Harness de contrato offline e o contador `conformant`

`crates/hourglass/src/conform.rs` constrói a requisição esperada **sem olhar o registro gerado**:
método e path vêm de `parity/endpoints.json`, chaves de query e de body vêm de
`parity/contracts.json`. O observado vem do plano do próprio client (contador do
`parity`) e, nos testes, dos bytes capturados na rede
(`tests/conformance.rs`). Como as duas pontas não compartilham fonte, um typo de
um caractere em `crates/hourglass/src/api/*.rs` aparece como divergência.

- `tests/conformance.rs` sobe um mock em `127.0.0.1` com `wiremock`, responde
  `200 {}` a tudo, executa os **343 comandos** e compara método, path, query
  (ordem irrelevante, valores decodificados) e body (igualdade JSON). Zero rede
  externa.
- O mock roda com `confirmed = true` **em processo**, contra loopback: é o
  harness que confirma, não um `--yes` de CLI. Nenhuma escrita chega ao site.
- Prova de sensibilidade: `one_character_path_mutation_is_caught_on_the_wire`
  troca `passkeys` por `passkeyz` em uma cópia do `EndpointSpec`, envia, e exige
  que a comparação falhe apontando o path esperado e o observado.
- No gate: a mesma mutação aplicada ao arquivo gerado derruba
  `conformant=340` e o `parity` sai 1.

## Fixtures e o contador `verified`

`crates/hourglass/verified.json` lista ids verificados. Um id só conta se
existir `crates/hourglass/fixtures/<id>.json` com `request.method`,
`request.path`, `response.status` e `recorded_at`, e o teste
`verified_ids_have_replayable_fixtures` passa. Sem fixture, sem contagem. Hoje a
lista está vazia: gravar fixtures exige sessão autorizada contra o site.

## Gates

```
cargo xtask parity check                       exit 0
bash scripts/parity/ci.sh                      exit 0 (mapped=343 conformant=343 verified=0 exit=0)
cargo fmt --all --check                        exit 0
cargo clippy --all-targets -- -D warnings      exit 0
cargo nextest run                              exit 0 · 50/50
cargo run -q -p hourglass --bin hourglass -- parity            exit 0 · conformant 343/343, verified 0/343
```

O `ci.sh` falha se houver drift, se `mapped` cair de 343, se
`conformance.len() != total - conformant`, ou se o exit code do `parity`
divergir do próprio `conformant`.
