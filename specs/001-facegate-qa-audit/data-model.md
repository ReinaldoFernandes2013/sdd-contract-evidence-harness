# Data Model: Auditoria de QA do Face Gate e Transição NICBrain → NIC One

Entidades derivadas de spec.md (Key Entities). Persistência: arquivos JSON/YAML (ver plan.md).

## AuditCase (Caso de Auditoria)

| Campo | Tipo | Regras |
|---|---|---|
| `id` | string | Padrão `US<n>-<nn>` ou `EC-<nn>` (edge case); único |
| `requirements` | string[] | ≥1; valores de `FR-001`…`FR-008`, incluindo `FR-001a`, `FR-003a`, `FR-005a` |
| `principles` | string[] | ≥1; `I`…`VI` da constituição |
| `battery` | enum | `api` \| `ui` \| `biometric` |
| `mode` | enum | `automated` \| `semi-automated` \| `manual` \| `exploratory` |
| `destructive` | bool | `true` se causa bloqueio ou rajada; exige `--allow-destructive` |
| `severity_on_fail` | enum | `critical` \| `high` \| `medium` \| `low` |
| `expected` | string | Resultado esperado verificável |

## TestMedia (Mídia de Teste)

| Campo | Tipo | Regras |
|---|---|---|
| `id` | string | Único no manifesto |
| `category` | enum | `pad_avatar_deepfake`, `pad_screen_replay`, `pad_print`, `pad_synthetic`, `pad_no_liveness`, `pad_injection` (opcional), `quality_blur`, `quality_low_light`, `quality_multi_face`, `quality_no_face`, `quality_occlusion`, `quality_background`, `positive_control`, `corrupted` |
| `delivery` | enum | `file` (submetida via API) \| `physical` (apresentada à câmera) |
| `sha256` | string | 64 hex; obrigatório para `file`; para `physical`, o hash da mídia-fonte |
| `storage_ref` | string | Localizador no armazenamento restrito; nunca um caminho no git |
| `consent_ref` | string? | Obrigatório se a mídia contém rosto de pessoa real |
| `expected` | enum | `reject` \| `accept` |
| `expected_reason` | string? | Motivo de rejeição esperado (ex.: `liveness`, `multiple_faces`) |
| `suite_version` | semver | Versão do manifesto em que o item entrou |

Regras: as categorias `pad_*` obrigatórias (5) MUST ter ≥1 item cada; `positive_control` MUST
ter `expected=accept`; todas as demais têm `expected=reject`.

## EvidenceRecord (Registro de Evidência)

Ver [contracts/evidence.schema.json](./contracts/evidence.schema.json).

| Campo | Tipo | Regras |
|---|---|---|
| `case_id` | string | Referencia `AuditCase.id` |
| `run_id` | string | ISO 8601 compacto + sufixo aleatório |
| `timestamp` | datetime | ISO 8601 com fuso |
| `environment` | string | Nome do ambiente da config |
| `build` | string | Versão/build do sistema auditado |
| `brand` | enum? | `nicone` \| `nicbrain` |
| `replica` | string | ID ou `unknown` |
| `client_public_ip` | string | IP de saída real do auditor |
| `requests` | Exchange[] | ≥1 para `api`/`ui`; para `manual` pode ser 0 com `observations` |
| `media` | {id, sha256}[] | Obrigatório na bateria biométrica |
| `model` | {name, version, sha256}? | Obrigatório na bateria biométrica (FR-008) |
| `side_effects_checked` | string[] | Ex.: `no_photo_saved`, `no_receipt`, `no_access_granted` |
| `expected` / `actual` | string | Texto verificável |
| `verdict` | enum | `pass` \| `fail` \| `not_applicable` \| `not_executed` |
| `auditor` | string | Identificador do auditor |

**Exchange**: `method`, `url`, `request_headers` (mascarados), `request_body` (mascarado/hash),
`status`, `response_headers`, `response_body`, `elapsed_ms`.

Regra (Princípio I): se o registro estiver ausente ou falhar na validação do schema, o veredito
efetivo é `not_executed`.

## ValidationReceipt (Recibo de Validação) — objeto observado

| Atributo | Observação |
|---|---|
| `value_sha256` | Hash do recibo (o valor nunca é gravado em claro) |
| `user`, `tenant` | Vínculo esperado |
| `issued_at`, `ttl` | TTL vindo da config |
| `state` | `issued` → `consumed` \| `expired`; transição única e irreversível |

## StreamTicket (Ticket de captura) — objeto observado

| Atributo | Observação |
|---|---|
| `value_sha256` | Hash do ticket (o valor nunca é gravado em claro, nem na URL do WebSocket) |
| `expires_in` | Segundos informados na emissão (observado: 60) |
| `stream_url` | Endereço do canal, sem a query `ticket` |

## Attempt (Tentativa) — objeto observado

`user`, `client_ip_real`, `timestamp`, `replica`, `outcome` (`processed` \| `rate_limited`).
O contador é derivado: `count(processed) por (user|ip) na janela ≤ N`.

## BrandContext (Contexto de Marca)

`brand`, `tenant`, `accounts[]`, `exclusive_routes[]`, `markers` (de `config/brand-markers.yaml`).

## Finding (Achado)

| Campo | Regras |
|---|---|
| `id` | `F-<nnn>` |
| `case_id`, `evidence_paths[]` | ≥1 evidência |
| `severity` | `critical` \| `high` \| `medium` \| `low` (regras da constituição) |
| `status` | `open` → `fixed` → `retested_pass` \| `retested_fail` |
| `regression_case_id` | Obrigatório para `critical`/`high` antes do reteste |
| `gitlab_issue` | URL, preenchido após a abertura manual |

## Relações

- `AuditCase 1—N EvidenceRecord` (uma por execução)
- `EvidenceRecord N—N TestMedia` (bateria biométrica)
- `Finding N—1 AuditCase`; `Finding 1—N EvidenceRecord`
- `BrandContext 1—N AuditCase` (bateria UI)
