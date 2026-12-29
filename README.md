# Auditoria de QA Biométrica — Serviço de Validação Biométrica (Fail-Closed, SDD)

![Status](https://img.shields.io/badge/Status-Fail--Closed_Active-critical)
![Evidence Records](https://img.shields.io/badge/Evidence_Records-326-blue)
![Unit Tests](https://img.shields.io/badge/Unit_Tests-50_Passed-success)
![Spec](https://img.shields.io/badge/Spec-SDD_Frozen-informational)

> Auditoria de QA e segurança do **Serviço de Validação Biométrica** e da transição **Plataforma Legada → Plataforma Alvo**, conduzida sob
> metodologia **Spec-Driven Development (SDD)** com postura **fail-closed**. Este documento reporta
> **apenas** o que está gravado em `evidence/` (excluídos `evidence/local_mock/**`) e no código do repositório.
> Nenhuma métrica é simulada: o que não foi executado aparece como `not_executed` ou `N/A`.

---

## 1. Hipótese / Objetivo & Princípio Fail-Closed

**Objetivo.** Verificar, por evidência reproduzível, se o Serviço de Validação Biométrica cumpre seus requisitos de segurança
biométrica e de contrato de API no ambiente `homolog`, sem afrouxar o gate com base em texto/tabela
fornecidos pela equipe — **a evidência válida é a execução real e o artefato verificável**.

**Invariante de segurança (fail-closed).** Na dúvida, reprova. Em particular:

- Um **alerta de liveness/anti-fraude sem bloqueio efetivo** (`warnings.possible_spoof` presente **sem**
  `hard_fails.spoof_detected`) é tratado como **FALHA DE BLOQUEIO ANTIFRAUDE**, nunca como aprovação.
- Um gate que **não pode ser comprovado** (modelo sem artefato `.onnx`/`/v1/runtime`, ticket cujo ponto de validação é desconhecido) permanece **reprovado/bloqueado** até haver prova — não se presume sucesso.
- Vereditos conclusivos são `pass` / `fail` / `not_applicable`; tudo que não executou é `not_executed`
  (NotVerifiable / ConfigError incluídos), com motivo registrado.

**Papel do SDD.** A especificação (`specs/001-sdd-biometric-audit/`) é **congelada**: requisitos (FR-###),
histórias (US#) e tarefas (T###) governam a suíte. O relatório é derivado do contrato, não o inverso.

---

## 2. Arquitetura de Auditoria

```mermaid
flowchart LR
    subgraph FA["Fluxo A — Captura ao vivo (HTTPS/WSS)"]
        P[Portal JWT] --> TK["POST /api/face-gate/ticket<br/>(ticket uso único + expiração)"]
        TK --> WS["WS /v1/stream<br/>GATE FR-005a"]
    end
    subgraph FB["Fluxo B — Validação de foto (OAuth client_credentials)"]
        OA["POST /v1/auth/token"] --> VAL["POST /v1/photos/validate<br/>GATE FR-002 / FR-006 / FR-008"]
        VAL --> RC["Receipt JWT<br/>(uso único, exp, jti)"]
        RC --> SAVE["POST /v1/photos/{user_id}<br/>GATE FR-003 / FR-003a"]
        SAVE --> GET["GET /v1/photos/{user_id}<br/>(prova no_photo_saved)"]
    end
    MC["GET /v1/runtime<br/>model-check · GATE FR-008"] -.-> VAL

    classDef gate fill:#fde2e2,stroke:#c0392b,color:#7b241c;
    class WS,VAL,SAVE,MC gate;
```

| Gate                       | Requisito                                                            | Onde atua                |
| -------------------------- | -------------------------------------------------------------------- | ------------------------ |
| **FR-002**           | Rejeição de imagem sem rosto / inválida                           | `/v1/photos/validate`  |
| **FR-003 / FR-003a** | Recibo de uso único, limites e anti-replay                          | `/v1/photos/{user_id}` |
| **FR-005a**          | Validação de ticket (uso único + expiração) no handshake        | WS `/v1/stream`        |
| **FR-006**           | Contrato de erro estruturado (`{code,message}` / `problem+json`) | `/v1/photos/validate`  |
| **FR-008**           | Model-check: `name/version/sha256` vs. registro                    | `/v1/runtime`          |

---

## 3. Resultados Reais em `homolog` (execuções de 2026-12-28)

### 3.1 Distribuição dos 326 registros de evidência

```mermaid
%%{init: {"theme": "base", "themeVariables": {"pie1": "#d9480f", "pie2": "#c0392b", "pie3": "#1f9d55", "pie4": "#6c757d", "pieStrokeColor": "#ffffff", "pieStrokeWidth": "2px", "pieOuterStrokeColor": "#ffffff", "pieTitleTextColor": "#e9ecef", "pieSectionTextColor": "#ffffff", "pieLegendTextColor": "#adb5bd", "pieSectionTextSize": "15px", "pieLegendTextSize": "14px"}}}%%
pie showData title Vereditos gravados em evidence/ (exceto local_mock)
    "not_executed" : 315
    "fail" : 9
    "pass" : 1
    "not_applicable" : 1
```

### 3.2 Top bloqueios entre os 315 `not_executed`

```mermaid
xychart-beta
    title "Motivos de not_executed (contagem por registro)"
    x-axis ["Cred", "401", "Destr", "Rec", "Mod", "429", "403", "Strm", "PGet", "IDs", "Res", "Info"]
    y-axis "Registros" 0 --> 170
    bar [166, 58, 24, 22, 9, 9, 9, 6, 6, 4, 1, 1]
```

**Legenda (sigla → motivo → contagem):**

| Sigla     | Motivo exato                                                      | Qtd. |
| --------- | ----------------------------------------------------------------- | ---: |
| `Cred`  | Sem credenciais QA (`*_CLIENT_ID`/`*_CLIENT_SECRET` ausentes) |  166 |
| `401`   | Login `Plataforma A/a` falhou HTTP 401                              |   58 |
| `Destr` | Exige `--allow-destructive` (baterias de limite)                |   24 |
| `Rec`   | Sem fonte de recibo válido (`receipt_source`)                  |   22 |
| `Mod`   | `model-check` não executado para o build                       |    9 |
| `429`   | Login `Plataforma A/a` falhou HTTP 429                              |    9 |
| `403`   | Login `Plataforma A/a` falhou HTTP 403                              |    9 |
| `Strm`  | Stream inconclusivo (ticket forjado também abre o canal)         |    6 |
| `PGet`  | `photo_get` não configurado (não prova `no_photo_saved`)    |    6 |
| `IDs`   | IDs de usuário A/B ausentes ou iguais                            |    4 |
| `Res`   | `limits.max_resolution` não configurado                        |    1 |
| `Info`  | `model_info` retornou 401 (gate de modelo)                      |    1 |

### 3.3 Por build

| Build (rótulo gravado)                                        |        pass |        fail | not_applicable |  not_executed |         total |
| -------------------------------------------------------------- | ----------: | ----------: | -------------: | ------------: | ------------: |
| `homolog-2026-12-28` (referência)                           |           0 |           6 |              1 |            65 |            72 |
| `openapi-0.4.0` (default da config; `AUDIT_BUILD` ausente) |           1 |           2 |              0 |           146 |           149 |
| `<build implantado em homolog>` (placeholder literal)        |           0 |           0 |              0 |            84 |            84 |
| `<build de homolog>` (placeholder literal)                   |           0 |           1 |              0 |            20 |            21 |
| **Totais**                                               | **1** | **9** |    **1** | **315** | **326** |

> Os dois rótulos `<build ...>` são **placeholders literais** (variável `AUDIT_BUILD` não preenchida),
> não identificadores de build válidos. O build auditado de referência é **`homolog-2026-12-28`**.

**Suíte unitária (offline):** `50 passed` — reproduzível sem API externa (ver §6). Registro adicional fora do
layout de evidência (`evidence/2026-12-28_12-18/run_summary.yaml`): `unit_tests: 27 passed`, `stream_smoke: 1 passed`
— **não** conta para o Gate de Evidência.

---

## 4. Análise de Achados & Limitações Científicas

### 4.1 FR-006 — desvio de contrato de erro (`homolog-2026-12-28`)

Seis casos reprovados em `/v1/photos/validate`:

- **4× HTTP 400 fora do schema** (`US6-02/truncada`, `zero_bytes`, `formato_nao_suportado`; `US6-03/acima_max_bytes`):
  corpo `{"detail": ...}` em vez de `{code,message}` ou `application/problem+json`.
- **2× HTTP 200 em vez de 4xx** (`EC-11` content-type divergente; `US6-02/extensao_divergente`):
  `accepted:false` com motivo `covered_face` — tratado como rejeição de negócio, não como erro de entrada.

**Caracterização:** nenhum caso apresentou **5xx**, **HTML/stack trace** ou `accepted:true` — o desvio é de
**forma do erro** (status/corpo), sem aceite indevido de mídia inválida nem vazamento.

### 4.2 FR-005a — inconsistência crítica do handshake `/v1/stream`

O comportamento do ticket **diverge entre execuções**, e em ambos os casos o handshake **não valida o ticket de
forma confiável**:

- `openapi-0.4.0`: **ticket reutilizado e ticket expirado ACEITOS** (canal WS abriu, HTTP 101) → `fail` (EC-13).
- `homolog-2026-12-28`: **ticket forjado também abriu** o canal → controle negativo não discrimina → `not_executed`
  (inconclusivo, 6 registros).

O ponto exato de validação do ticket no servidor permanece **desconhecido** → bloqueio aberto (**T073**).

### 4.3 FR-008 — gate de modelo bloqueado

- `GET /v1/runtime` (`model_info`) retorna **401** e não expõe `name/version/sha256` → `model-check` não roda
  pela API em `homolog` (`US1-00` = `not_executed`). **Nenhum** modelo foi conferido por evidência gravada.
- Modelos **`birefnet-portrait`, `u2net`, `u2netp`** (`rembg-v0.0.0`) seguem **sem o artefato `.onnx`** para
  recomputar o SHA-256 → **Brecha B aberta** (fail-closed mantido).

### 4.4 Notas de integridade científica

- **Replay / spoof:** **zero registros** em `evidence/` com `replay`, `spoof` ou `possible_spoof`. Portanto,
  **não há evidência executada** desses vetores — não se afirma ausência nem presença de vulnerabilidade;
  apenas que o teste não consta como executado.
- **US2-05 divergente:** imagem neutra sem rosto foi **aceita** num build placeholder (`fail`, FR-002), mas o
  **mesmo caso** no build de referência resultou `not_applicable` ("sistema não emite recibo em validação
  rejeitada"). O aceite precisa de **reteste controlado** antes de ser afirmado como achado estável.
- **FAR / FRR / AUC / EER:** **N/A** — nenhuma métrica biométrica de desempenho foi medida ou gravada.

---

## 5. Como Reproduzir Localmente (Windows PowerShell)

Suíte unitária offline (não depende da API externa):

```powershell
Set-Location C:\qa-auditoria-facegate
$env:PYTHONPATH = "."
python -m pytest tests/unit -p no:cacheprovider --basetemp="C:\qa-media\.pytest-tmp" -q
# esperado: 50 passed
```

As suítes `tests/api` e `tests/biometric` contra a API real exigem `--env` e credenciais QA
(`*_CLIENT_ID` / `*_CLIENT_SECRET`); sem elas permanecem `not_executed` por fail-closed (ver §3.2).

---

## 6. Roadmap de Desbloqueio

| Prioridade   | Item                                                                             | Ação para desbloquear                                                                                 |
| ------------ | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| **P0** | Credenciais QA ausentes (166 `not_executed` + 58/9/9 por login 401/429/403)    | Prover chaves A/B por marca via variáveis de ambiente (nunca em arquivo)                               |
| **P0** | Protocolo de validação do ticket `/v1/stream` (T073)                         | Definir e comprovar onde o servidor valida uso único/expiração; recusar forjado/reutilizado/expirado |
| **P1** | Artefatos `.onnx` de `birefnet-portrait` / `u2net` / `u2netp` (Brecha B) | Disponibilizar `.onnx` e reconferir SHA-256 via `--onnx-file`; ou expor `/v1/runtime` autenticado |
| **P1** | `GET /v1/photos/{user_id}` não configurado (6 `not_executed`)               | Configurar `photo_get` para provar `no_photo_saved` em rejeições                                  |
| **P2** | Padronização do contrato de erro (FR-006)                                      | Normalizar 4xx + corpo `{code,message}`/`problem+json` nos casos de entrada inválida               |

---

<sub>Relatório derivado exclusivamente de  (exceto ) e do código do repositório, em 2026-12-29. Sem alteração de ,  ou código-fonte. Postura fail-closed mantida.</sub>
