# Relatório Técnico — Evidências de Execução Real (Serviço de Validação Biométrica · homolog)

- **Compilado em:** 2026-12-29
- **Fonte:** exclusivamente os registros gravados em `evidence/` (layout Princípio I: `meta.json` por execução).
- **Escopo excluído:** `evidence/local_mock/**` (testes de estudo contra o mock local) — **não** entram neste relatório.
- **Execuções cobertas:** 326 registros, todos de **2026-12-28**, ambiente `homolog`.

> Observação de integridade: entre os 326 registros há dois "builds" cujo rótulo é um **placeholder literal**
> (`<build implantado em homolog>`, `<build de homolog>`) — vêm de execuções em que `AUDIT_BUILD` ficou com o
> texto-modelo em vez do build real. Não são identificadores de build válidos; o build auditado de referência
> é **`homolog-2026-12-28`**. Abaixo cada achado indica em qual rótulo foi gravado.

---

## 1. Resumo quantitativo (por build)

| Build (rótulo gravado) | pass | fail | not_applicable | not_executed | total |
|---|---:|---:|---:|---:|---:|
| `homolog-2026-12-28` (referência) | 0 | **6** | 1 | 65 | 72 |
| `openapi-0.4.0` (AUDIT_BUILD ausente → default da config) | **1** | **2** | 0 | 146 | 149 |
| `<build implantado em homolog>` (placeholder) | 0 | 0 | 0 | 84 | 84 |
| `<build de homolog>` (placeholder) | 0 | **1** | 0 | 20 | 21 |
| **Totais** | **1** | **9** | **1** | **315** | **326** |

Execução adicional, **fora do layout de evidência (R8)**, em `evidence/2026-12-28_12-18/run_summary.yaml`:
`status: partial_pass` · `unit_tests: 27 passed` · `stream_smoke: 1 passed`. Por não seguir o layout, **não conta
para o Gate de Evidência**; registrada aqui apenas como contexto.

---

## 2. Artefatos / modelos validados (com SHA-256 conferido)

**Nenhum artefato/modelo foi validado por evidência gravada.** O único registro do gate de modelo
(`US1-00`, build `homolog-2026-12-28`) ficou **`not_executed`** com o motivo:

> `model_info retornou 401`

Ou seja, o endpoint `GET /v1/runtime` exige autenticação de equipe e não expõe `name/version/sha256`, então o
`model-check` não pôde conferir nenhum artefato contra o registro **pela via da API em homolog**. Não há, em
`evidence/`, nenhum `model-check` com veredito `pass` nem nenhum SHA-256 de modelo conferido contra artefato
implantado.

> *(Contexto, fora de `evidence/`):* a conferência local de SHA-256 de `helmet.onnx`/`mask.onnx` feita em
> 2026-12-29 foi uma verificação direta de arquivo, **não** gravada como evidência de execução — por isso não é
> contabilizada nesta seção.

---

## 3. O que falhou (execução real)

### 3.1 Gate de Erros estruturados — FR-006 (build `homolog-2026-12-28`, severidade **alta**)

Seis casos reprovados em `/v1/photos/validate`. Dois padrões distintos:

| Caso / variante | Resultado observado | Por que reprova (FR-006) |
|---|---|---|
| `US6-02/truncada` | HTTP **400**, corpo `{"detail": "imagem invalida ou formato nao suportado", "accepted": false, "reasons": [...]}` | 400 correto, mas **corpo fora do contrato de erro** (não é `{code,message}` nem `problem+json`) |
| `US6-02/zero_bytes` | HTTP **400**, corpo `{"detail": "imagem invalida ou formato nao suportado"}` | corpo fora do contrato |
| `US6-02/formato_nao_suportado` | HTTP **400**, corpo `{"detail": ...}` | corpo fora do contrato |
| `US6-03/acima_max_bytes` | HTTP **400**, corpo `{"detail": ...}` | corpo fora do contrato |
| `US6-02/extensao_divergente` | HTTP **200**, `accepted:false`, motivo `covered_face` | deveria ser **4xx** (tratado como rejeição no app, não erro de entrada) |
| `EC-11` (content-type divergente) | HTTP **200**, `accepted:false`, motivo `covered_face` | deveria ser **4xx** |

**Caracterização (importante para severidade):** em nenhum desses casos houve **5xx**, **HTML/stack trace** ou
`accepted:true`. Ou seja, não há falha crítica de validação nem vazamento — o desvio é de **contrato de erro**
(status/corpo) e não de aceite indevido de mídia inválida.

### 3.2 Stream / ticket de captura — FR-005a (build `openapi-0.4.0`, severidade **alta**)

| Caso / variante | Resultado observado |
|---|---|
| `EC-13/reutilizado` | **ticket reutilizado ACEITO** — canal WebSocket abriu (HTTP 101) no 2º uso |
| `EC-13/expirado` | **ticket expirado ACEITO** — canal abriu (HTTP 101) após `expires_in` |

Isto indica que, nessa execução, o handshake do `/v1/stream` **não impôs uso único nem expiração** do ticket.
(Ver também §5 sobre a inconsistência do handshake entre execuções.)

### 3.3 Validação facial de imagem neutra — FR-002 (build placeholder `<build de homolog>`, severidade **crítica no caso**)

| Caso / variante | Resultado observado |
|---|---|
| `US2-05/de_validacao_rejeitada` | **imagem neutra sem rosto foi ACEITA** por `/v1/photos/validate` |

Registrado como falha numa execução de rótulo placeholder. Na execução de referência (`homolog-2026-12-28`), o
**mesmo caso** resultou `not_applicable` ("sistema não emite recibo em validação rejeitada (comportamento
correto)") — ou seja, **comportamentos divergentes entre execuções**; o aceite de imagem sem rosto precisa de
reteste controlado antes de ser afirmado como achado estável.

### 3.4 Replay / spoof

**Não consta** em `evidence/` nenhum registro com `replay`, `spoof`, `possible_spoof`/`possibleSpoof`. Portanto,
conforme a regra deste relatório (somente o gravado), **não há evidência de execução de um achado de replay/spoof**
a reportar aqui.

---

## 4. O que passou (execução real)

| Caso | Build | Resultado |
|---|---|---|
| `US4-08` (emissão de ticket + handshake WebSocket, FR-005a) | `openapi-0.4.0` | ticket emitido (`expires_in=60s`), **canal aberto (HTTP 101)** e ticket forjado recusado (controle negativo discriminou) |

Adicional, fora do layout de evidência: `unit_tests: 27 passed` e `stream_smoke: 1 passed`
(`evidence/2026-12-28_12-18/run_summary.yaml`) — ver §1.

---

## 5. Pendências bloqueadas (não executado / inconclusivo)

Dos 315 registros `not_executed`, os motivos agrupados:

| Motivo | Registros |
|---|---:|
| Sem credenciais QA (`*_CLIENT_ID`/`*_CLIENT_SECRET` não definidas) | 166 |
| Login `Plataforma A/a` falhou **HTTP 401** | 58 |
| Exige `--allow-destructive` (baterias de limite) | 24 |
| Sem fonte de recibo válido (`receipt_source.media_id`/`pool_env`) | 22 |
| `model-check` não executado para o build (pré-requisito biométrico) | 9 |
| Login `Plataforma A/a` falhou **HTTP 429** | 9 |
| Login `Plataforma A/a` falhou **HTTP 403** | 9 |
| **Stream inconclusivo**: ticket forjado **também** abre o canal (handshake não prova validação do ticket) | 6 |
| `photo_get` não configurado → impossível provar `no_photo_saved` | 6 |
| IDs de usuário A/B ausentes ou iguais (`accounts[].user_id`) | 4 |
| `limits.max_resolution` não configurado (US6-03 `acima_resolucao`) | 1 |
| `model_info` 401 (gate de modelo) | 1 |

### Bloqueios estruturais destacados

1. **Protocolo de validação do ticket em `/v1/stream` (T073) — não resolvido.** As execuções são **inconsistentes**:
   em `homolog-2026-12-28`, o ticket **forjado também abriu** o canal (6× `not_executed`, controle negativo
   inconclusivo); em `openapi-0.4.0`, o forjado foi recusado mas **reutilizado/expirado foram aceitos** (§3.2).
   Em ambos os casos, **o handshake não valida o ticket de forma confiável** — o ponto exato de validação no
   servidor segue desconhecido e bloqueia a conclusão da bateria de stream.

2. **Gate de Modelo (FR-008) bloqueado em homolog.** `model_info`/`/v1/runtime` retorna **401** e não expõe
   `name/version/sha256` → o `model-check` não roda pela API. A conferência precisa de `--onnx-file` contra os
   artefatos implantados. Os modelos **`birefnet-portrait`, `u2net`, `u2netp` (`rembg-v0.0.0`)** seguem **sem o
   `.onnx` disponível** para recomputar o SHA-256 — pendência aberta, sem evidência de validação.

3. **Prova de ausência de efeito colateral (`no_photo_saved`) indisponível.** `photo_get` não está configurado em
   homolog (6 casos `not_executed`), então rejeições não puderam ser confirmadas como "sem gravação de foto".

4. **Baterias autenticadas não executadas por falta de credenciais QA** (166 + 58/429/403 por login). Sem as
   chaves A/B das marcas, recibos (FR-003a), limites (FR-003) e grande parte do biométrico ficam `not_executed`.

---

## 6. Conclusão

- **Execução real com veredito conclusivo:** 1 `pass`, 9 `fail`, 1 `not_applicable`; o restante (315) **não chegou a
  executar** por pré-condições ausentes (credenciais, model-check, recibo, `photo_get`, `--allow-destructive`).
- **Achados reais confirmados por evidência:** desvio de **contrato de erro FR-006** (status/corpo em
  `/v1/photos/validate`, sem 5xx/HTML/aceite indevido) e **aceite de ticket reutilizado/expirado no `/v1/stream`**.
- **Sem evidência gravada** de: validação de artefato/modelo com SHA-256, e de qualquer achado de **replay/spoof**.
- **Bloqueios que impedem fechar o veredito geral:** protocolo do `/v1/stream` (T073), gate de modelo via artefato
  (`.onnx` dos `rembg`), `photo_get` ausente e credenciais QA.
