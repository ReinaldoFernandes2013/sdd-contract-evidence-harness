# Implementation Plan: Auditoria de QA do Face Gate e da Transição NICBrain → NIC One

**Branch**: `001-facegate-qa-audit` | **Date**: 2026-12-23 | **Spec**: [spec.md](./spec.md)

**Note**: This template is filled in by the `/speckit-plan` command; its definition describes the execution workflow.

## Summary

Montar um repositório de auditoria que executa três baterias de teste contra o Face Gate e
contra os portais NIC One/NICBrain, e que grava um pacote de evidência padronizado para cada
caso:

- **API, concorrência e segurança** (FR-003, FR-003a, FR-004, FR-006): pytest + httpx assíncrono.
- **UI, sessão e isolamento de marcas** (FR-005, FR-005a): Playwright para Python, com testes
  automatizados e roteiros exploratórios.
- **Biometria e anti-spoofing** (FR-001, FR-001a, FR-002, FR-008): execução manual ou
  semi-automatizada, guiada por uma CLI que calcula o SHA-256 de cada mídia, confere o hash do
  modelo ONNX e grava a evidência.

Um gravador de evidência comum (FR-007) produz `request.json`, `response.json`, `meta.json` e um
resumo `summary.md`, pronto para anexar em issues do GitLab.

## Technical Context

**Language/Version**: Python 3.12

**Primary Dependencies**: pytest, pytest-asyncio, httpx (HTTP/1.1 e HTTP/2), requests (para
chamadas pontuais simples), Playwright para Python + pytest-playwright, PyYAML, jsonschema,
pydantic v2 (modelos de evidência/config), typer (CLI da bateria biométrica), websocket-client
(handshake do Fluxo A)

**Storage**: Arquivos locais. A evidência fica em `evidence/` (fora do git, exceto o
`.gitkeep`). O manifesto da suíte de mídias fica em `media/manifest.yaml`, versionado. As mídias
biométricas ficam em um armazenamento restrito, fora do repositório, referenciadas apenas por
hash.

**Testing**: pytest como executor único das três baterias. Marcadores: `api`, `ui`, `biometric`,
`destructive` (rajadas/bloqueios) e `manual`.

**Target Platform**: Estação do auditor (Windows 11/Linux) ou runner de CI do GitLab, contra o
ambiente de homologação com ≥2 réplicas atrás da Cloudflare.

**Project Type**: Suíte de testes/auditoria (CLI + testes), sem código de produto.

**Performance Goals**: A rajada de 3×N requisições precisa ser disparada em uma janela menor
que 1 s, para de fato competir pelo contador. O gatilho com barreira (`asyncio.Event`) é
descrito em research.md.

**Constraints**:
- Nenhum segredo ou biometria crua na evidência ou no git; tokens e cookies são mascarados
  automaticamente.
- Os testes `destructive` só rodam com a flag `--allow-destructive` e nunca contra produção.
- Os identificadores de endpoint, as contas de teste e os valores de N/janela/validade do recibo
  vêm do arquivo de configuração do ambiente, não do código.
- Os dois fluxos de autenticação (research R10) não compartilham credenciais: Fluxo A usa a sessão do
  portal (variável `JWT`); Fluxo B usa `client_id`/`client_secret` por conta.

**Scale/Scope**: ~70 casos de auditoria (6 user stories, 13 edge cases), 2 marcas, ≥2 réplicas,
suíte biométrica com ≥5 categorias de PAD + 6 de qualidade, e um controle positivo com 10
participantes × 3 capturas.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Princípio | Como o plano atende | Status |
|---|---|---|
| I. Evidência objetiva | Gravador de evidência obrigatório como fixture `autouse`; caso sem `meta.json` válido = "não executado" ([contracts/evidence.schema.json](./contracts/evidence.schema.json)) | ✅ |
| II. Anti-Spoofing/Liveness | Manifesto versionado com as 5 categorias obrigatórias; um aceite indevido marca o Gate Biométrico como bloqueado | ✅ |
| III. Rastreabilidade de modelo | Passo `model-check` da CLI biométrica registra e confere o SHA-256 do ONNX antes da suíte (FR-008) | ✅ |
| IV. Isolamento de marcas | Bateria UI cruzada NIC One × NICBrain + varredura de marcadores de marca + acesso direto a rotas | ✅ |
| V. Sessão/acesso | Rajada concorrente multi-réplica, recibo (ausente/forjado/reuso/IDOR), sessão em 100 req entre réplicas | ✅ |
| VI. Erros estruturados | Asserção comum `assert_structured_4xx` validada contra [contracts/error-response.schema.json](./contracts/error-response.schema.json) | ✅ |

Nenhuma violação. A verificação foi refeita após a Fase 1 e o resultado se mantém: os contratos
e o modelo de dados cobrem todos os campos de evidência exigidos pela constituição.

**Revisão de 2026-12-28**: o ✅ acima vale para o desenho, não para a execução. Seguem sem comprovação:

- Princípio I: US4-08 e EC-13 (Fluxo A) geram evidência, mas ainda não rodaram no ambiente real.
- Princípio II: a API só documenta prova de vida no canal de captura ao vivo; `run-media` por arquivo não
  a comprova (T068).
- Princípio III: `model_registry` vazio; o Gate de Modelo não pode ser aprovado (T071).
- Princípio V: login do Fluxo B com 401, e o contrato 0.4.0 não tem recibo nem gravação de foto (T069, T070).

## Project Structure

### Documentation (this feature)

```text
specs/001-facegate-qa-audit/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md        # Phase 1 output (/speckit-plan command)
├── quickstart.md        # Phase 1 output (/speckit-plan command)
├── contracts/           # Phase 1 output (/speckit-plan command)
│   ├── evidence.schema.json
│   ├── error-response.schema.json
│   ├── environment-config.schema.json
│   └── media-manifest.schema.json
└── tasks.md             # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

### Source Code (repository root)

```text
audit/
├── core/
│   ├── config.py            # carrega e valida config/<env>.yaml
│   ├── evidence.py          # gravador de evidência + mascaramento
│   ├── http.py              # cliente httpx instrumentado (captura req/resp, réplica)
│   ├── stream.py            # Fluxo A: ticket do portal + canal WebSocket
│   ├── assertions.py        # assert_structured_4xx, assert_no_side_effect
│   └── hashing.py           # SHA-256 de mídias e modelos
├── biometric/
│   └── cli.py               # typer: model-check, run-media, positive-control
└── reporting/
    └── gitlab.py            # gera summary.md / pacote para issue

tests/
├── api/
│   ├── test_attempt_limit.py      # FR-003 (sequencial, rajada 3×N, janela)
│   ├── test_receipt.py            # FR-003a (ausente, forjado, expirado, reuso, IDOR)
│   ├── test_stream_ticket_smoke.py # US4-08, EC-13 (Fluxo A: ticket + WebSocket)
│   ├── test_real_ip.py            # FR-004 (XFF, CF-Connecting-IP, origem direta)
│   └── test_structured_errors.py  # FR-006 (payload, mídia corrompida, enumeração)
├── ui/
│   ├── test_brand_isolation.py    # FR-005
│   ├── test_shared_login.py       # FR-005a
│   └── exploratory/               # roteiros Markdown para sessões exploratórias
├── biometric/
│   └── test_media_suite.py        # FR-001/001a/002 dirigido pelo manifesto
└── conftest.py                    # fixtures: env, evidence, clients, brand contexts

config/
├── homolog.example.yaml           # modelo; o real fica fora do git
└── brand-markers.yaml             # logotipos, textos e cores que identificam cada marca

media/
└── manifest.yaml                  # suíte versionada (hash, categoria, esperado)

evidence/                          # gerado; ignorado pelo git
```

**Structure Decision**: Um projeto único, Python, com o núcleo compartilhado em `audit/core` e
os testes separados por bateria em `tests/<bateria>`. As três baterias reaproveitam o mesmo
gravador de evidência e a mesma configuração, o que garante formato uniforme de evidência entre
API, UI e biometria.

## Complexity Tracking

Não aplicável: o Constitution Check não tem violações.
