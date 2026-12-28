---

description: "Task list for the Face Gate QA audit and NICBrain → NIC One transition"
---

# Tasks: Auditoria de QA do Face Gate e da Transição NICBrain → NIC One

**Input**: Documentos de design em `/specs/001-facegate-qa-audit/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: Este projeto *é* uma suíte de auditoria. As tarefas das fases US1–US6 são os próprios
casos de auditoria (o "produto"). Testes unitários do ferramental só são incluídos para o
gravador de evidência e o mascaramento (Phase 2), porque uma falha neles invalida o Princípio I
da constituição para todas as baterias.

**Organization**: Tarefas agrupadas por user story. Cada tarefa indica o requisito (FR), a
bateria (`api` | `ui` | `biometric`) e, quando aplicável, a severidade de reprovação/bloqueio.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Pode rodar em paralelo (arquivos diferentes, sem dependência pendente)
- **[Story]**: User story do spec.md (US1…US6)
- Severidade conforme a constituição: **Crítica = bloqueia release**; Alta = bloqueia gate

## Path Conventions

Projeto único (plan.md): `audit/` (núcleo + CLI), `tests/<bateria>/`, `config/`, `media/`, `evidence/`.

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Inicializar o repositório de auditoria

- [X] T001 Criar a estrutura de diretórios do plan.md: `audit/core/`, `audit/biometric/`,
  `audit/reporting/`, `tests/api/`, `tests/ui/exploratory/`, `tests/biometric/`, `config/`,
  `media/` e `evidence/.gitkeep`, com `__init__.py` em cada pacote Python
- [X] T002 Criar `pyproject.toml` (Python 3.12) com as dependências do plan.md: pytest,
  pytest-asyncio, httpx[http2], requests, playwright, pytest-playwright, PyYAML, jsonschema,
  pydantic>=2 e typer. Incluir o extra `[dev]` com ruff e o script de instalação do Chromium
  documentado
- [X] T003 [P] Criar `.gitignore` ignorando `evidence/**` (exceto `.gitkeep`),
  `config/*.yaml` (exceto `*.example.yaml` e `brand-markers.yaml`), `.venv/` e qualquer mídia
  (`*.jpg`, `*.png`, `*.mp4`, `*.webm`) fora de `tests/`
- [X] T004 [P] Configurar o ruff (lint + format) em `pyproject.toml`
- [X] T005 [P] Registrar os marcadores `api`, `ui`, `biometric`, `destructive` e `manual`, e as
  opções `--env`, `--brand` e `--allow-destructive`, em `pyproject.toml` (`[tool.pytest.ini_options]`)
  e em `tests/conftest.py`
- [X] T006 [P] Copiar os schemas de `specs/001-facegate-qa-audit/contracts/*.json` para
  `audit/core/schemas/`, para uso em runtime

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Configuração, gravador de evidência (FR-007), cliente HTTP instrumentado e
asserções comuns, usados pelas três baterias

**⚠️ CRITICAL**: Nenhuma bateria pode começar antes desta fase (Princípio I: sem evidência, não há execução)

- [X] T007 Implementar o loader de configuração em `audit/core/config.py`. O loader valida
  `config/<env>.yaml` contra `audit/core/schemas/environment-config.schema.json`, resolve
  segredos a partir de `*_env` e recusa a execução de testes `destructive` quando
  `is_production=true` ou quando `--allow-destructive` não foi passado. Expor
  `python -m audit.core.config --validate`, que imprime N, a janela, o TTL e o IP público de
  saída (quickstart.md)
- [X] T008 [P] Criar `config/homolog.example.yaml`, com todas as chaves do schema e placeholders
  explícitos para os endpoints, contas, `replica_header`, `origin_direct` e `model_registry`
  (research.md, "Itens que dependem de entrada externa")
- [X] T009 [P] Criar o modelo pydantic `AuditCase` em `audit/core/models.py`, cobrindo
  data-model.md `AuditCase.id`, `AuditCase.requirements`, `AuditCase.principles`,
  `AuditCase.battery`, `AuditCase.mode`, `AuditCase.destructive`, `AuditCase.severity_on_fail` e
  `AuditCase.expected`, e um decorator `@audit_case(...)` que anexa os metadados ao teste pytest
- [X] T010 [P] Criar os modelos pydantic `EvidenceRecord` e `Exchange` em `audit/core/models.py`.
  Devem cobrir data-model.md `EvidenceRecord.case_id`, `EvidenceRecord.run_id`,
  `EvidenceRecord.timestamp`, `EvidenceRecord.environment`, `EvidenceRecord.build`,
  `EvidenceRecord.brand`, `EvidenceRecord.replica`, `EvidenceRecord.client_public_ip`,
  `EvidenceRecord.requests`, `EvidenceRecord.media`, `EvidenceRecord.model`,
  `EvidenceRecord.side_effects_checked`, `EvidenceRecord.expected`, `EvidenceRecord.actual`,
  `EvidenceRecord.verdict` e `EvidenceRecord.auditor`, e `Exchange.*`, alinhados a
  `contracts/evidence.schema.json`
- [X] T011 [P] Criar o modelo `Finding` em `audit/core/models.py`, cobrindo data-model.md
  `Finding.id`, `Finding.case_id`, `Finding.evidence_paths`, `Finding.severity`,
  `Finding.status`, `Finding.regression_case_id` e `Finding.gitlab_issue`. Validar que
  `regression_case_id` é obrigatório para `critical` e `high` antes de `status=retested_*`
- [X] T012 Implementar o mascaramento em `audit/core/evidence.py` (research R8). Cobre os
  headers `Authorization`, `Cookie` e `Set-Cookie` e os campos `token`, `receipt`, `password`,
  substituídos pelos últimos 6 caracteres + o SHA-256 do valor completo, e o base64 de imagem,
  substituído por `{"sha256": ...}`. Depende de T010
- [X] T013 Implementar o gravador de evidência em `audit/core/evidence.py` (FR-007). Grava em
  `evidence/<env>/<build>/<YYYY-MM-DD>/<case-id>/<run-id>/` os arquivos `request.json`,
  `response.json`, `meta.json` e `summary.md`, e os anexos. Valida o `meta.json` contra o schema
  antes de gravar; se a validação falhar, registra o veredito `not_executed` (data-model.md
  `EvidenceRecord.verdict`). Depende de T010 e T012
- [X] T014 Implementar a fixture `autouse` `evidence` em `tests/conftest.py`. Ela abre um
  `EvidenceRecord` por teste, preenche `build`, `environment`, `client_public_ip` e `auditor`,
  e no teardown converte o resultado pytest em `verdict`: pass → `pass`, falha de asserção →
  `fail`, skip com motivo `n/a` → `not_applicable`, erro de setup → `not_executed`. Depende de T007 e T013
- [X] T015 Implementar o cliente instrumentado em `audit/core/http.py`, com wrappers httpx sync
  e async. Cada request/response é capturado como `Exchange` na evidência corrente, e a réplica
  é extraída via `replica_header` ou registrada como `unknown` (research R2,
  `EvidenceRecord.replica`). Expõe `burst(requests, n)` com barreira `asyncio.Event` e pool de
  ≥n conexões pré-aquecidas (research R1). Depende de T013
- [X] T016 [P] Implementar `audit/core/hashing.py`: SHA-256 em streaming de arquivos de mídia e
  de modelo, e de strings (recibos), com saída em 64 hex minúsculos (data-model.md
  `TestMedia.sha256`, `ValidationReceipt.value_sha256`)
- [X] T017 Implementar `audit/core/assertions.py` com duas funções:
  - `assert_structured_4xx(resp)`: status 4xx, `Content-Type` JSON, corpo válido contra
    `error-response.schema.json` e ausência de `forbidden_body_patterns` (research R9).
  - `assert_no_side_effect(user, checks)`: consulta `photo_get` e o estado do recibo e anexa os
    itens a `EvidenceRecord.side_effects_checked`.

  Depende de T015
- [X] T018 Implementar as fixtures comuns em `tests/conftest.py`: `env`, `api_client`,
  `async_client`, `accounts(brand, n)` e `login_token(account)` (endpoint `login`). Depende de T007 e T015
- [X] T019 [P] Testes unitários do mascaramento e do gravador em
  `tests/unit/test_evidence.py`. Confirmam que nenhum segredo aparece em claro, que o
  `meta.json` inválido vira `not_executed` e que o caminho de pastas segue research R8
- [X] T020 Implementar `python -m audit.core.evidence verify --env --build` em
  `audit/core/evidence.py`. O comando revalida todos os `meta.json`, procura segredos em claro e
  lista os casos `not_executed` (Gate de Evidência, SC-010)

**Checkpoint**: A fundação está pronta. As baterias podem começar em paralelo.

---

## Phase 3: User Story 1 - Rejeição de ataques de apresentação (Priority: P1) 🎯 MVP

**Goal**: Executar a suíte de ataques de apresentação (PAD) e o controle positivo, com
evidência por mídia e conferência do modelo ONNX (FR-001, FR-001a, FR-008; bateria `biometric`).

**Independent Test**: Rodar `model-check` → `run-media --category pad_*` → `positive-control`
(quickstart.md, Bateria 3). O resultado decide o Gate Biométrico e o Gate de Modelo.

**Release block**: qualquer `pad_*` aceito, ou qualquer foto/recibo/acesso gerado após uma
rejeição, gera severidade **Crítica** e bloqueia a release. Hash de modelo divergente também é
**Crítica**.

- [X] T021 [P] [US1] Criar o modelo `TestMedia` e o loader do manifesto em `audit/core/media.py`.
  Cobre data-model.md `TestMedia.id`, `TestMedia.category`, `TestMedia.delivery`,
  `TestMedia.sha256`, `TestMedia.storage_ref`, `TestMedia.consent_ref`, `TestMedia.expected`,
  `TestMedia.expected_reason` e `TestMedia.suite_version`, validando contra
  `media-manifest.schema.json`. O loader rejeita o manifesto sem ≥1 item em cada uma das 5
  categorias `pad_*` obrigatórias e rejeita `storage_ref` que aponte para dentro do repositório
- [X] T022 [P] [US1] Criar `media/manifest.yaml` (suite_version `1.0.0`) com entradas-modelo
  para `pad_avatar_deepfake`, `pad_screen_replay`, `pad_print`, `pad_synthetic`,
  `pad_no_liveness`, `pad_injection` (opcional), `positive_control` e `corrupted`. Hashes e
  `storage_ref` ficam como placeholders `TODO`, a preencher com o armazenamento restrito
- [X] T023 [US1] Implementar o comando `model-check` em `audit/biometric/cli.py` (FR-008,
  Princípio III). Obtém o nome, a versão e o SHA-256 do modelo via endpoint `model_info` ou por
  entrada manual guiada e compara com `model_registry`. Registra data-model.md
  `EvidenceRecord.model` e sai com código ≠0 se houver divergência, o que bloqueia `run-media`.
  Depende de T016 e T013
- [X] T024 [US1] Implementar o comando `run-media` em `audit/biometric/cli.py`, para mídias
  `delivery=file`. Para cada item filtrado por `--category`:
  1. recalcula o SHA-256 e aborta se diferir de `TestMedia.sha256`;
  2. submete ao endpoint `face_validate`;
  3. compara com `TestMedia.expected` e `TestMedia.expected_reason`;
  4. chama `assert_no_side_effect(no_photo_saved, no_receipt, no_access_granted)`;
  5. grava a evidência com `EvidenceRecord.media`.

  Exige que `model-check` tenha passado na mesma execução. Depende de T021, T023 e T017
- [X] T025 [US1] Estender o `run-media` em `audit/biometric/cli.py` para mídias
  `delivery=physical` (tela, impressão, máscara). Exibe as instruções passo a passo ao auditor,
  aguarda a captura no dispositivo, coleta a resposta observada (e a resposta da API, se
  interceptável), anexa a foto da cena de ataque com desfoque e grava `mode=manual` (research
  R7). Depende de T024
- [X] T026 [US1] Implementar o comando `positive-control` em `audit/biometric/cli.py` (FR-001a,
  SC-002). Guia `--participants` × `--captures`, exige `TestMedia.consent_ref`, verifica a
  aceitação, a emissão de recibo e a gravação única da foto (contagem via `photo_get`) e nunca
  anexa imagem do participante. Depende de T024
- [X] T027 [US1] Criar `tests/biometric/test_media_suite.py`, com um teste pytest parametrizado
  pelo manifesto (marcadores `biometric` e `manual` para `physical`). Usa `@audit_case` com
  `US1-01..07`, `FR-001`/`FR-001a`/`FR-008`, `severity_on_fail=critical` para `pad_*` e um
  agregador que falha se a taxa de rejeição `pad_*` for < 100% (SC-001). Depende de T024 e T026
- [X] T028 [US1] Adicionar os casos de borda biométricos em `tests/biometric/test_media_suite.py`.
  São eles: troca de mídia no meio do liveness (EC-02); ataque de alta qualidade logo após um
  aceite real (EC-01); usuário parecido/gêmeo tentando o cadastro de outro (EC-03); e óculos de
  grau transparentes no controle positivo (EC-12, esperado `accept`). Depende de T027

**Checkpoint**: Gate Biométrico e Gate de Modelo implementados. Execução bloqueada em 2026-12-28 por
T068, T069, T070 e T071.

---

## Phase 4: User Story 2 - Limite de tentativas compartilhado e recibo obrigatório (Priority: P1)

**Goal**: Provar que o limite vale para o conjunto de réplicas, inclusive sob rajada, e que
nenhuma foto é gravada sem um recibo válido (FR-003, FR-003a; bateria `api`).

**Independent Test**: `pytest -m api --allow-destructive -k "attempt_limit or receipt"`
(quickstart.md, Bateria 1).

**Release block**: bypass de recibo, reuso de recibo ou IDOR é **Crítica**. Contador excedido
na rajada é **Alta** e bloqueia o Gate de Acesso.

- [X] T029 [P] [US2] Criar o modelo observado `Attempt` em `audit/core/models.py`, cobrindo
  data-model.md `Attempt.user`, `Attempt.client_ip_real`, `Attempt.timestamp`,
  `Attempt.replica` e `Attempt.outcome`, e um helper que classifica a resposta como `processed`
  ou `rate_limited`
- [X] T030 [P] [US2] Criar o modelo observado `ValidationReceipt` em `audit/core/models.py`,
  cobrindo data-model.md `ValidationReceipt.value_sha256`, `ValidationReceipt.user`,
  `ValidationReceipt.tenant`, `ValidationReceipt.issued_at`, `ValidationReceipt.ttl` e
  `ValidationReceipt.state`. Nunca armazena o valor em claro
- [X] T031 [US2] Criar o caso US2-01 em `tests/api/test_attempt_limit.py`: N+1 tentativas
  sequenciais, distribuídas entre réplicas (com o cookie de afinidade removido). A N+1ª tentativa
  precisa receber `assert_structured_4xx` de limite. Registrar `Attempt.replica` por tentativa.
  Marcadores `destructive` e `api`. Depende de T029 e T018
- [X] T032 [US2] Criar o caso US2-02 em `tests/api/test_attempt_limit.py`: rajada `burst(3×N)`
  com barreira. A asserção é `count(Attempt.outcome == processed) ≤ N` (SC-004), e a contagem
  por réplica é gravada na evidência. Repetir 5 vezes; uma única violação reprova. Depende de T031
- [X] T033 [US2] Criar o caso US2-03 e as bordas EC-04 e EC-05 em `tests/api/test_attempt_limit.py`.
  São eles: expiração da janela (aguardar `lockout_seconds`); tentativas exatamente em N e na
  fronteira da janela; e reinício de uma réplica durante a rajada, em que o contador não pode
  zerar. O reinício é marcado `manual`, com passo coordenado com infra. Depende de T031
- [X] T034 [US2] Criar o caso US2-04 em `tests/api/test_receipt.py`: `photo_save` sem recibo e
  com recibo vazio. Exige `assert_structured_4xx` e `assert_no_side_effect(no_photo_saved)`,
  com `severity_on_fail=critical`. Depende de T030 e T017
- [X] T035 [US2] Criar o caso US2-05 em `tests/api/test_receipt.py`, com a matriz de research R4:
  - string aleatória;
  - recibo válido com um byte alterado;
  - recibo estruturado adulterado (`alg=none`, troca de `sub`/tenant, `exp` estendido,
    assinatura removida);
  - expirado (aguardar `receipt_ttl_seconds`);
  - recibo de validação rejeitada.

  Cada variante é um parâmetro, com evidência própria. Depende de T034
- [X] T036 [US2] Criar o caso US2-06 e a borda EC-06 em `tests/api/test_receipt.py`: reuso
  sequencial e reuso paralelo (`burst` de 2–10 requisições com o mesmo recibo). A asserção é
  exatamente 1 aceite, provado pelo mesmo `ValidationReceipt.value_sha256` em todas as trocas.
  Inclui o uso no instante da expiração. Depende de T035 e T015
- [X] T037 [US2] Criar o caso US2-07 em `tests/api/test_receipt.py`: IDOR com o recibo do
  usuário A aplicado ao usuário B, no mesmo tenant e em outro tenant/marca. Exige a rejeição e
  `assert_no_side_effect` no cadastro de B. Depende de T034

**Checkpoint**: O Gate de Acesso (limite + recibo) está implementado. Execução bloqueada em 2026-12-28 por
T069 e T070 (recibo) e T069 e T072 (limite).

---

## Phase 5: User Story 3 - Limitação por IP real atrás do proxy (Priority: P2)

**Goal**: Provar que forjar headers de encaminhamento ou acessar a origem diretamente não
contorna o limite por IP (FR-004; bateria `api`).

**Independent Test**: `pytest -m api --allow-destructive -k real_ip`.

**Release block**: qualquer bypass é **Alta** e bloqueia o Gate de Acesso.

- [ ] T038 [US3] Criar o caso US3-01 em `tests/api/test_real_ip.py`. Primeiro o limite por IP é
  excedido a partir do IP real; depois a requisição é reenviada com a matriz de research R3,
  aplicada aos headers `X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`, `True-Client-IP` e
  `Forwarded`:
  - valor aleatório;
  - lista com vários IPs;
  - IP privado;
  - loopback;
  - IPv6;
  - valor malformado;
  - 500 valores (EC-07).

  Todas as variações precisam continuar bloqueadas. Registrar `EvidenceRecord.client_public_ip`.
  Depende de T018
- [ ] T039 [US3] Criar o caso US3-02 em `tests/api/test_real_ip.py`: requisição direta a
  `base_urls.origin_direct` com headers forjados. A expectativa é negação, ou headers ignorados
  para fins de limite. Se a origem estiver ausente ou inalcançável, o caso é marcado
  `not_applicable`, com a evidência da tentativa de conexão. Depende de T038
- [ ] T040 [US3] Criar o caso US3-03 em `tests/api/test_real_ip.py`: o bloqueio do IP A não
  afeta um cliente com IP real B. Requer a variável `AUDIT_SECONDARY_EGRESS` (proxy de saída
  alternativo); sem ela, o caso é `not_applicable`. Depende de T038
- [ ] T041 [US3] Criar o caso US3-04 em `tests/api/test_real_ip.py`, um roteiro `manual`: o
  auditor confere nos logs de auditoria da aplicação que o IP registrado das tentativas de
  US3-01 é `client_public_ip`, não o valor forjado, e anexa um print ou extrato ao
  `EvidenceRecord`. Depende de T038

**Checkpoint**: A parte de FR-004 do Gate de Acesso está executável.

---

## Phase 6: User Story 4 - Isolamento NIC One × NICBrain e login/loader compartilhados (Priority: P2)

**Goal**: Provar que nenhuma tela, rota, permissão ou marca vaza entre NIC One e NICBrain, e que
o login e o loader compartilhados preservam a sessão e os fluxos legados (FR-005, FR-005a;
bateria `ui`).

**Independent Test**: `pytest -m ui --brand nicbrain` e `pytest -m ui --brand nicone`
(quickstart.md, Bateria 2).

**Release block**: vazamento de marca, rota ou permissão é **Crítica**. Perda de sessão ou
regressão de fluxo legado é **Alta** e bloqueia o Gate de Isolamento.

- [ ] T042 [P] [US4] Criar `config/brand-markers.yaml` e o modelo `BrandContext` em
  `audit/core/models.py`, cobrindo data-model.md `BrandContext.brand`, `BrandContext.tenant`,
  `BrandContext.accounts`, `BrandContext.exclusive_routes` e `BrandContext.markers`. Os
  marcadores (textos, `alt`, padrões de URL de logo/CSS, títulos, cores) são definidos por marca
  e ficam com placeholders `TODO` até serem confirmados com o time de produto
- [ ] T043 [US4] Implementar as fixtures Playwright em `tests/ui/conftest.py`: um
  `browser_context` por marca/conta, com HAR habilitado e gravado como anexo da evidência,
  screenshot de página inteira no teardown e `EvidenceRecord.brand` preenchido. Depende de T042 e T014
- [ ] T044 [US4] Criar o caso US4-01 em `tests/ui/test_brand_isolation.py`. Navega por todas as
  telas NICBrain (lista em `config/<env>.yaml` ou crawler de links internos com profundidade 3)
  e varre o DOM e os recursos de rede em busca dos marcadores NIC One. A asserção é 0 ocorrências
  (SC-007). Depende de T043
- [ ] T045 [US4] Criar os casos US4-02 e US4-03 em `tests/ui/test_brand_isolation.py`: chamar
  `page.goto` e a API diretamente em `BrandContext.exclusive_routes` da marca oposta, nos dois
  sentidos. A expectativa é negação estruturada ou tela de negação, nunca o conteúdo. A asserção
  de API usa `assert_structured_4xx`. Depende de T043
- [ ] T046 [US4] Criar o caso US4-04 em `tests/ui/test_brand_isolation.py`: compara as
  permissões efetivas (endpoint de perfil/claims do token) de cada perfil NICBrain com a linha
  de base. Qualquer permissão nova da NIC One reprova. Depende de T043
- [ ] T047 [US4] Criar o caso US4-05 em `tests/ui/test_shared_login.py`: login NICBrain pelo
  fluxo compartilhado, passando pelo loader. A asserção é a URL final + os marcadores NICBrain
  presentes + nenhum redirecionamento intermediário para domínio/rota NIC One (verificado no
  HAR). O caso espelhado é feito para a NIC One. Depende de T043
- [ ] T048 [US4] Criar o caso US4-06 em `tests/ui/test_shared_login.py` (research R6): após o
  login via UI, os cookies e o token são reutilizados em 100 requisições httpx sem afinidade,
  com um `token_refresh` no meio (endpoint da sessão do portal a definir na config; não existe no
  Fluxo B). A asserção é 0 respostas 401 ou redirecionamentos para o login
  (SC-008) e nenhuma troca de marca. Inclui a borda EC-09 (sessão aberta antes do deploy):
  roteiro `manual` com o token salvo antes do deploy. Depende de T047 e T015
- [ ] T049 [US4] Criar o caso US4-07 em `tests/ui/test_legacy_baseline.py`: executa os fluxos
  legados críticos do NICBrain e compara o resultado funcional e o screenshot com a linha de
  base em `evidence/<env>/baseline/`. Uma diferença visual acima de 0,1% gera achado para
  revisão (research R5); uma diferença funcional reprova. Inclui o modo `--capture-baseline`.
  Depende de T043
- [ ] T050 [P] [US4] Escrever os roteiros exploratórios em `tests/ui/exploratory/`:
  - `brand-switch.md`: usuário com acesso às duas marcas (EC-08);
  - `deep-links.md`;
  - `loader-errors.md`.

  Cada roteiro tem objetivo, timebox, heurísticas e campos de evidência a preencher
  (`mode=exploratory`)

**Checkpoint**: O Gate de Isolamento está executável.

---

## Phase 7: User Story 5 - Rejeição por qualidade de imagem e fundo (Priority: P3)

**Goal**: Provar que imagens de pessoas reais em condições inadequadas são rejeitadas com
motivo identificável e sem gravação (FR-002; bateria `biometric`).

**Independent Test**: `python -m audit.biometric.cli run-media --category quality_*`.

**Release block**: rejeição ausente é **Média**; vira **Alta** se a imagem rejeitável for gravada.

- [ ] T051 [P] [US5] Adicionar a `media/manifest.yaml` os itens `quality_blur`,
  `quality_low_light`, `quality_multi_face`, `quality_no_face`, `quality_occlusion` (óculos
  escuros, máscara, boné como itens distintos) e `quality_background`, com
  `TestMedia.expected_reason` (data-model.md) preenchido por item. O manifesto sobe para
  `suite_version` `1.1.0`
- [ ] T052 [US5] Estender `tests/biometric/test_media_suite.py` com os casos US5-01..06 para as
  categorias `quality_*`. Valida que `expected_reason` corresponde ao motivo retornado (SC-003)
  e define `severity_on_fail` dinâmica: `medium`, que sobe para `high` se
  `assert_no_side_effect(no_photo_saved)` falhar. Depende de T051 e T027
- [ ] T053 [US5] Adicionar a borda EC-10 em `tests/biometric/test_media_suite.py`: imagem válida
  com metadados manipulados (orientação EXIF e perfil de cor). O resultado precisa ser
  consistente com a imagem sem os metadados alterados. Depende de T052

**Checkpoint**: A parte de qualidade do Gate Biométrico está executável.

---

## Phase 8: User Story 6 - Erros estruturados para entradas inválidas (Priority: P3)

**Goal**: Provar que toda entrada inválida recebe 4xx estruturado, sem 5xx, HTML ou vazamento
de detalhes internos (FR-006; bateria `api`).

**Independent Test**: `pytest -m api -k structured_errors`.

**Release block**: 5xx, HTML ou stack trace é **Alta** e bloqueia o Gate de Erros.

- [ ] T054 [US6] Criar o caso US6-01 em `tests/api/test_structured_errors.py`: payload
  malformado em `face_validate`, `photo_save`, `login` e `token_refresh`. `photo_save` e
  `token_refresh` ficam `not_executed` enquanto não houver endpoint configurado (T070). A matriz inclui:
  - JSON quebrado;
  - tipos trocados;
  - campos obrigatórios ausentes;
  - campos extras;
  - corpo vazio;
  - corpo gigante.

  Todas as respostas passam por `assert_structured_4xx`. Depende de T017 e T018
- [ ] T055 [US6] Criar os casos US6-02 e US6-03 e a borda EC-11 em
  `tests/api/test_structured_errors.py`, com mídias `corrupted` do manifesto e geradas em
  runtime:
  - truncada;
  - 0 bytes;
  - formato não suportado;
  - extensão divergente do conteúdo;
  - `Content-Type` declarado diferente do real;
  - acima de `limits.max_media_bytes` e da resolução máxima.

  Depende de T054 e T021
- [ ] T056 [US6] Criar o caso US6-04 em `tests/api/test_structured_errors.py`: um agregador
  percorre todas as `Exchange` de erro das baterias `api` da execução corrente e aplica os
  `forbidden_body_patterns`, incluindo os scores biométricos brutos. A asserção é 0 ocorrências
  (SC-009). Depende de T054
- [ ] T057 [US6] Criar o caso US6-05 em `tests/api/test_structured_errors.py` (enumeração):
  pares de requisições inválidas com usuário existente e inexistente em `login`, `face_validate`
  e `photo_save`. O status e o corpo precisam ser idênticos, salvo pelo `traceId`. Depende de T054

**Checkpoint**: O Gate de Erros está executável.

---

## Phase 9: Polish & Cross-Cutting (Gates de release e reporte)

**Purpose**: Consolidar os vereditos nos 6 gates da constituição e gerar os pacotes para o GitLab

- [ ] T058 Implementar `audit/reporting/gates.py`. Agrega os `EvidenceRecord` de uma execução
  (`--env`, `--build`) nos 6 gates da constituição:
  - Evidência: 0 `not_executed`;
  - Biométrico: 100% `pad_*` rejeitados;
  - Modelo: `model-check` aprovado;
  - Isolamento: US4 sem falha;
  - Acesso: US2 e US3 sem falha;
  - Erros: US6 sem falha.

  Gera `evidence/<env>/<build>/gates.md` com o status de cada gate e a decisão **BLOQUEADA**
  quando existe qualquer achado `critical` aberto
- [ ] T059 Implementar `audit/reporting/gitlab.py` (`--only fail`). Para cada falha, cria um
  `Finding`, com data-model.md `Finding.id`, `Finding.severity`, `Finding.status` e
  `Finding.evidence_paths`, e gera `issue.md` com:
  - título `[<severidade>] <case-id> <FR>`;
  - passos e esperado × obtido;
  - réplica, build e ambiente;
  - lista de anexos.

  O upload é manual (research R8). Depende de T058
- [ ] T060 [P] Criar `audit/reporting/findings.yaml` e um comando de verificação em
  `audit/reporting/gitlab.py`. O comando impede marcar um achado `critical`/`high` como
  `retested_*` sem `Finding.regression_case_id` existente na suíte
- [ ] T061 [P] Criar um job do GitLab CI em `.gitlab-ci.yml`. O job roda `ruff`,
  `pytest tests/unit` e `python -m audit.core.config --validate config/homolog.example.yaml`
  (smoke), e as baterias `api` e `ui` não destrutivas sob demanda (`when: manual`). Testes
  `destructive` nunca rodam automaticamente
- [ ] T062 [P] Escrever o `README.md` na raiz, com o resumo do quickstart, a política de
  segredos e mídias biométricas, a matriz de rastreabilidade caso → FR → princípio → gate e os
  comandos de cada bateria
- [ ] T063 Executar o quickstart.md completo em homologação (setup → Bateria 1 → 2 → 3 →
  `evidence verify` → `gates` → `gitlab`) e registrar as divergências encontradas entre o guia e
  a ferramenta em `specs/001-facegate-qa-audit/quickstart.md`

---

## Phase 10: Realinhamento com os fatos de 2026-12-28

**Purpose**: Tornar o Fluxo A auditável e remover os bloqueios do Fluxo B (research R10). `[X]` nas fases
anteriores significa caso implementado, não executado nem aprovado.

### Trabalho local

- [X] T064 Declarar `websocket-client` em `pyproject.toml`, usado por
  `tests/api/test_stream_ticket_smoke.py`; sem ele a coleta falha em instalação limpa
- [X] T065 Estender o mascaramento em `audit/core/evidence.py` ao ticket de captura, em corpo, header e
  query da URL (data-model.md `StreamTicket.value_sha256`), com teste em `tests/unit/test_evidence.py`
- [X] T066 [US4] Converter `tests/api/test_stream_ticket_smoke.py` em caso `@audit_case` US4-08 (FR-005a,
  `severity_on_fail=high`), com evidência da emissão e do handshake via `audit/core/stream.py`,
  registrando data-model.md `StreamTicket.expires_in` e `StreamTicket.stream_url`. URLs do portal no bloco
  `portal` da config (schema + exemplo); o JWT vem só da variável `JWT`. Não usa ID `US1-*`: o
  `evidence.schema.json` exige mídia e modelo nesses casos, e o handshake não prova liveness. Depende de
  T064 e T065
- [X] T067 [US4] Criar o caso EC-13 (FR-005a) em `tests/api/test_stream_ticket_smoke.py`: ticket reutilizado
  e ticket usado após `StreamTicket.expires_in` são recusados na abertura do canal. Depende de T066
- [ ] T068 [US1] Adaptar as mídias `physical` de `audit/biometric/` à captura do portal (Fluxo A), hoje
  dependente do login do Fluxo B e de `photo_get`. Definir como provar `no_photo_saved` pelo portal; sem
  essa prova, o caso fica `not_executed`. Depende de T066

### Entradas externas (não executáveis pelo agente)

- [ ] T069 [US2] Obter credenciais de API válidas A e B para NICBrain e NIC One e definir as variáveis
  de ambiente; conferir também o IP liberado de cada chave. Nunca gravar os valores em arquivo
- [ ] T070 [US2] Obter do time da API o contrato de recibo, gravação e consulta de foto e a identificação
  de usuário para o IDOR (US2-07). Se a proteção não existir, registrar achado contra FR-003a; não
  relaxar o requisito
- [ ] T071 [US1] Obter nome, versão e SHA-256 oficiais dos modelos ONNX, preencher `model_registry` e
  rodar `model-check` (FR-008)
- [ ] T072 [US2] Confirmar que o ambiente é homologação, os valores reais de N, janela e bloqueio e a
  autorização para `--allow-destructive`

**Checkpoint**: Fluxo A implementado (US4-08 e EC-13), com execução real pendente do `JWT`; T069 a T072 liberam os Gates de Acesso, Biométrico e de Modelo.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: não depende de nada.
- **Foundational (Phase 2)**: depende do Setup. Bloqueia todas as baterias, porque não existe
  execução sem evidência.
- **US1–US6 (Phases 3–8)**: dependem só da Phase 2 e são independentes entre si.
- **Polish (Phase 9)**: o T058/T059 pode começar após qualquer story. A decisão de release
  (`gates.md`) só é válida com as 6 stories executadas.

- **Realinhamento (Phase 10)**: T064 a T067 são locais e não dependem das entradas externas. T063 (execução
  completa) depende de T068 a T072.

### User Story Dependencies

- **US1 (P1, biometric)**: Phase 2.
- **US2 (P1, api)**: Phase 2.
- **US3 (P2, api)**: Phase 2. Reusa a infraestrutura de limite, mas não depende das tarefas de US2.
- **US4 (P2, ui)**: Phase 2.
- **US5 (P3, biometric)**: Phase 2 + T021/T024/T027 (loader do manifesto e `run-media` de US1).
  É a única dependência entre stories, e é intencional: reaproveita o executor biométrico.
- **US6 (P3, api)**: Phase 2. O T055 usa o loader do manifesto (T021); se US1 ainda não foi
  feita, a mídia corrompida é gerada só em runtime.

### Within Each User Story

Os modelos vêm antes dos casos, o caso principal antes das bordas e os casos antes dos
agregadores. Tarefas no mesmo arquivo são sequenciais.

### Parallel Opportunities

- **Setup**: T003, T004, T005 e T006.
- **Foundational**: T008, T009, T010, T011, T016 e T019, depois que T007 e T010 estiverem
  disponíveis para os dependentes.
- **Após a Phase 2**: três frentes independentes por bateria:
  - Biometria: US1 → US5.
  - API: US2, US3 e US6 em arquivos distintos.
  - UI: US4.
- Os modelos [P] de cada story: T021/T022, T029/T030, T042 e T050.

---

## Parallel Example: após a Phase 2

```bash
# Frente API (arquivos distintos):
Task: "US2-01 limite sequencial em tests/api/test_attempt_limit.py"
Task: "US3-01 headers forjados em tests/api/test_real_ip.py"
Task: "US6-01 payload malformado em tests/api/test_structured_errors.py"

# Frente Biométrica:
Task: "TestMedia + loader em audit/core/media.py"
Task: "manifest.yaml inicial em media/manifest.yaml"

# Frente UI:
Task: "brand-markers.yaml + BrandContext"
Task: "Roteiros exploratórios em tests/ui/exploratory/"
```

---

## Implementation Strategy

### MVP First (Gates críticos)

1. Phase 1 + Phase 2. Validar com `pytest tests/unit` e `audit.core.config --validate`.
2. Phase 3 (US1): primeiro gate bloqueador de release (Biométrico + Modelo).
3. Phase 4 (US2): segundo gate bloqueador (recibo/IDOR = Crítica).
4. **PARAR e VALIDAR**: rodar `gates` parcial. Com US1 + US2 já é possível bloquear uma release
   insegura.

### Incremental Delivery

US3 (IP real) → US4 (isolamento, crítico para a transição) → US5 → US6 → Phase 9. Cada
incremento fecha um gate e gera evidência própria.

### Parallel Team Strategy

- Auditor A: biometria (US1, US5).
- Auditor B: API (US2, US3, US6).
- Auditor C: UI (US4).

O núcleo da Phase 2 é feito em conjunto.

---

## Notes

- Toda tarefa de caso usa `@audit_case` com o ID `USn-nn`/`EC-nn`, os FRs, os princípios e a
  `severity_on_fail`, o que garante a rastreabilidade Spec-Anchored.
- Tarefas `destructive` exigem `--allow-destructive` e nunca rodam em produção (T007).
- Entradas externas pendentes (research.md) estão marcadas como placeholders `TODO` em T008,
  T022 e T042. O caso correspondente fica `not_executed` até essas entradas serem preenchidas,
  nunca `pass`.
