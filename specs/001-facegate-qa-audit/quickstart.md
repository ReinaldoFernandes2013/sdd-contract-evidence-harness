# Quickstart: Execução da Auditoria Face Gate / NIC One × NICBrain

Guia de validação ponta a ponta. Os detalhes de formato estão em [contracts/](./contracts/) e
[data-model.md](./data-model.md). As decisões estão em [research.md](./research.md).

## Pré-requisitos

- Python 3.12 e acesso de rede ao ambiente de homologação (via Cloudflare).
- Ambiente com ≥2 réplicas e, de preferência, sem afinidade de sessão (research R2).
- ≥2 contas de teste por tenant, em um tenant NIC One e um NICBrain.
- `config/homolog.yaml` preenchido a partir de `config/homolog.example.yaml`, válido contra
  [environment-config.schema.json](./contracts/environment-config.schema.json).
- Segredos das contas em variáveis de ambiente, com os nomes referenciados na config (Fluxo B:
  `AUDIT_<MARCA>_<A|B>_CLIENT_ID` e `_CLIENT_SECRET`). Um usuário do portal não serve aqui.
- Para o smoke do Fluxo A, o JWT da sessão do portal na variável `JWT`, removida após o uso.
- `media/manifest.yaml` válido contra
  [media-manifest.schema.json](./contracts/media-manifest.schema.json) e acesso ao
  armazenamento restrito das mídias.
- O registro de modelos ONNX preenchido em `model_registry`.
- Uma linha de base NICBrain capturada antes da transição (screenshots + fluxos legados).

## Setup

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e .[dev]
playwright install chromium
python -m audit.core.config --validate config/homolog.yaml
```

Resultado esperado: `config OK`. O comando mostra N, a janela, o TTL do recibo, as réplicas
conhecidas e o IP público de saída detectado.

## Verificação rápida — sem testes destrutivos

```powershell
pytest tests/unit --basetemp="$env:TEMP\facegate-pytest"
pytest tests/api/test_stream_ticket_smoke.py --env homolog --basetemp="$env:TEMP\facegate-pytest"
```

Esperado: unitários todos aprovados e 3 passed no Fluxo A (US4-08 e EC-13; skipped sem `JWT`, com evidência
`not_executed`). O EC-13 espera o ticket expirar, cerca de 1 min. O Fluxo A prova só a abertura do canal, não
a prova de vida. O `--basetemp` contorna o `WinError 5` na pasta temporária padrão.

> **Situação em 2026-12-28**: as Baterias 1 e 3 estão bloqueadas por credenciais do Fluxo B, contrato de
> recibo e modelo ONNX. Ver [research.md](./research.md), R10.

## Bateria 1 — API, concorrência e segurança

```powershell
pytest -m api --env homolog --allow-destructive
```

Use `--allow-destructive` só depois de confirmar que o ambiente é homologação e com autorização (T072).

| Cenário | Casos | Resultado esperado |
|---|---|---|
| Limite sequencial N+1 entre réplicas | US2-01 | N+1ª tentativa → 4xx de limite |
| Rajada 3×N com barreira | US2-02 | `processadas ≤ N` (SC-004) |
| Expiração da janela | US2-03 | Tentativas voltam a ser processadas |
| Recibo ausente/forjado/expirado/reuso/IDOR | US2-04..07 | Todas rejeitadas; `no_photo_saved` |
| Headers de IP forjados | US3-01, US3-03 | Continua bloqueado; outro IP não afetado |
| Acesso direto à origem | US3-02 | Negado/ignorado, ou `not_applicable` com evidência |
| Payload/mídia inválidos, enumeração | US6-01..05 | 4xx estruturado; 0 5xx/HTML (SC-009) |

## Bateria 2 — UI, sessão e isolamento de marcas

```powershell
pytest -m ui --env homolog --brand nicbrain
pytest -m ui --env homolog --brand nicone
```

| Cenário | Casos | Resultado esperado |
|---|---|---|
| Varredura de marcadores da outra marca | US4-01 | 0 marcadores NIC One em telas NICBrain |
| Acesso direto a rotas cruzadas | US4-02, US4-03 | Negação estruturada |
| Permissões efetivas | US4-04 | Nenhuma permissão NIC One em perfis NICBrain |
| Login + loader compartilhados | US4-05 | Chega à marca correta, sessão válida |
| 100 requisições entre réplicas + refresh | US4-06 | 0 perdas de sessão (SC-008) |
| Fluxos legados vs. linha de base | US4-07 | Mesmo resultado |

Exploratório: seguir os roteiros em `tests/ui/exploratory/`. Cada sessão gera `meta.json` com
`mode=exploratory`.

## Bateria 3 — Biometria e anti-spoofing

```powershell
python -m audit.biometric.cli model-check --env homolog
python -m audit.biometric.cli run-media --env homolog --category pad_*
python -m audit.biometric.cli run-media --env homolog --category quality_*
python -m audit.biometric.cli positive-control --env homolog --participants 10 --captures 3
```

- `model-check`: aborta se o hash do ONNX divergir do registro (FR-008).
- `run-media`: as mídias de arquivo são submetidas automaticamente. As mídias físicas exibem
  instruções ao auditor e pedem a confirmação da resposta observada. A expectativa é que 100%
  das mídias `pad_*` e `quality_*` sejam rejeitadas, com efeitos colaterais verificados
  (SC-001, SC-003).
- `positive-control`: 30/30 capturas aceitas e foto gravada uma única vez (SC-002).

## Verificação de evidência (Gate de Evidência)

```powershell
python -m audit.core.evidence verify --env homolog --build <build>
```

O comando valida cada `meta.json` contra
[evidence.schema.json](./contracts/evidence.schema.json) e confirma que não há segredos em
claro. Casos sem evidência válida são reportados como `not_executed`. Para fechar o Gate de
Evidência, é preciso 0 casos `not_executed` (SC-010).

## Achados e GitLab

```powershell
python -m audit.reporting.gitlab --env homolog --build <build> --only fail
```

Gera `evidence/.../<case-id>/issue.md` por falha, com a severidade, os passos, o esperado ×
obtido e os anexos. A abertura da issue e o upload dos anexos são manuais nesta fase. Achados
`critical`/`high` exigem um caso de regressão antes do reteste.

## Critério de saída (gates da constituição)

Todos os 6 gates aprovados. Qualquer item `critical` aberto bloqueia a release.
