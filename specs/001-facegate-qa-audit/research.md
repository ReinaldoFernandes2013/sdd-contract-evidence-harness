# Research: Auditoria de QA do Face Gate e Transição NICBrain → NIC One

Cada item segue o formato: Decisão / Racional / Alternativas consideradas.

## R1. Disparo de rajada concorrente 3×N (FR-003)

- **Decisão**: httpx `AsyncClient` com conexões pré-aquecidas. As 3×N corrotinas são criadas e
  aguardam um `asyncio.Event` antes de enviar; o evento é liberado de uma vez. Usa-se um pool
  com ≥3×N conexões, para que nenhuma requisição fique esperando socket livre. Opcionalmente, um
  modo "last-byte sync" (corpo enviado menos o último byte, liberado em conjunto) é usado para
  apertar a janela de corrida.
- **Racional**: as requisições chegam ao balanceador praticamente juntas, o que expõe corridas
  de leitura e escrita no contador compartilhado. É reproduzível e não exige ferramenta externa.
- **Alternativas**: `ThreadPoolExecutor` + requests (jitter maior, por causa do GIL e da criação
  de conexão); ferramentas de carga como k6/Locust (focam em vazão, não em simultaneidade
  precisa, e geram outro formato de evidência); Turbo Intruder (bom, mas fora do pytest).
- **Asserção**: conta as respostas "processadas" (sucesso ou falha de validação) contra as de
  "limite excedido". A regra é `processadas ≤ N` (SC-004). A contagem também é registrada
  agrupada por réplica.

## R2. Identificação da réplica que atendeu

- **Decisão**: em ordem de preferência: (1) um header de resposta que identifique a instância,
  se existir (nome configurável em `replica_header`); (2) acesso direto a cada réplica por
  host/porta de homologação, se a rede permitir; (3) sem identificação, distribuir por volume
  (≥3×N) e registrar a réplica como `unknown`.
- **Racional**: o SC-004 vale independentemente da réplica, mas saber qual réplica atendeu
  fortalece a evidência de que o contador é de fato compartilhado.
- **Alternativas**: exigir afinidade de sessão desligada (é dependência do time de infra, e fica
  registrada como pré-condição desejável); ler logs do servidor (mais lento e exige acesso extra).
- **Pendência de entrada**: confirmar com o time de infra se existe header de instância.

## R3. Testes de IP real atrás da Cloudflare (FR-004)

- **Decisão**: matriz de variações aplicada a `X-Forwarded-For`, `CF-Connecting-IP`,
  `X-Real-IP`, `True-Client-IP` e `Forwarded`:
  - valor aleatório;
  - lista com vários IPs;
  - IP privado (10/8, 192.168/16);
  - loopback;
  - IPv6;
  - valor malformado;
  - 500 valores.

  Primeiro o limite é excedido a partir do IP real; depois cada variação é reenviada, e a
  expectativa é continuar bloqueado. Separadamente, é feita uma tentativa de acesso direto à
  origem, com o IP de origem obtido do inventário de infra ou pela resolução DNS do host de
  homologação sem proxy.
- **Racional**: atrás da Cloudflare, o `CF-Connecting-IP` é sobrescrito na borda. O bypass
  realista acontece por (a) a aplicação confiar em `X-Forwarded-For` vindo do cliente, quando a
  lista de proxies/redes conhecidos está errada ou vazia, ou (b) a origem ser alcançável
  diretamente, quando qualquer header é aceito.
- **Alternativas**: testar só `X-Forwarded-For` (cobertura insuficiente). Para (b), se a origem
  não for alcançável, o caso US3-2 é marcado "não aplicável" com evidência da tentativa.
- **Verificação adicional**: conferir nos logs de auditoria da aplicação (US3-4) que o IP
  registrado é o de saída real do auditor. O IP público de saída é capturado no início da
  execução e gravado em `meta.json`.

## R4. Testes de recibo (FR-003a)

- **Decisão**: matriz com estes recibos:
  - ausente;
  - vazio;
  - string aleatória;
  - recibo válido com um byte alterado;
  - recibo com payload decodificado e alterado (se for token estruturado, por exemplo JWT:
    `alg=none`, troca de `sub`/tenant, `exp` estendido, assinatura removida);
  - expirado (gerado e aguardado o TTL configurado);
  - recibo de validação rejeitada (se o sistema emitir algum);
  - de outro usuário;
  - de outro tenant;
  - reuso sequencial;
  - reuso em paralelo (2–10 simultâneos com barreira, como em R1).

  Para cada caso, `assert_no_side_effect` consulta o cadastro do usuário e confirma que nenhuma
  foto nova foi gravada.
- **Racional**: cobre forja, replay e IDOR, que a constituição classifica como críticos.
- **Alternativas**: testar só ausência de recibo (não detecta uso duplo nem IDOR).

## R5. Ferramenta de UI e isolamento de marca (FR-005/005a)

- **Decisão**: Playwright para Python com pytest-playwright, com um contexto de navegador por
  marca/conta. As verificações são estas:
  - varredura do DOM e dos recursos carregados contra `config/brand-markers.yaml` (textos,
    `alt`, URLs de logotipo, nomes de arquivo CSS e títulos);
  - screenshot de página inteira por tela;
  - `page.goto` direto em rotas da outra marca, esperando negação (status 401/403/404
    estruturado ou redirecionamento para tela de negação, nunca o conteúdo);
  - captura de HAR por teste, como evidência.
- **Racional**: o mesmo executor (pytest) e o mesmo gravador de evidência das outras baterias.
  O HAR dá request/response completos da UI, o que satisfaz o Princípio I.
- **Alternativas**: Cypress (é JS, exigiria duplicar a configuração e a evidência); Selenium
  (mais verboso, sem HAR nativo); só inspeção manual (não é reprodutível).
- **Regressão visual**: comparar screenshots NICBrain com a linha de base capturada antes da
  transição. Uma diferença acima de 0,1% dos pixels gera um achado para revisão manual, e não
  reprovação automática.

## R6. Sessão entre réplicas (FR-005a, SC-008)

- **Decisão**: após o login via UI, os cookies e o token são extraídos do contexto Playwright e
  reutilizados em 100 requisições autenticadas via httpx, sem afinidade de sessão (cookie de
  afinidade removido, se houver). O teste inclui uma renovação de token no meio da bateria e
  conta respostas 401 ou redirecionamentos para o login. A expectativa é 0.
- **Racional**: o volume força a distribuição entre réplicas e detecta chave de proteção de
  dados ou cache de sessão não compartilhados.
- **Alternativas**: só navegar pela UI (volume baixo, não força réplicas distintas).

## R7. Bateria biométrica semi-automatizada (FR-001/001a/002/008)

- **Decisão**: uma CLI `typer` com três comandos:
  1. `model-check`: obtém a identificação e o hash do ONNX em uso (via endpoint de diagnóstico,
     se existir, ou por coleta manual com o time de infra) e compara com o registro de modelos.
     Se houver divergência, a bateria aborta.
  2. `run-media`: para cada item de `media/manifest.yaml`, confere o SHA-256 do arquivo, submete
     pela API de validação quando a mídia é arquivo (foto/vídeo), ou guia o auditor, passo a
     passo, para ataques físicos (tela, impressão, máscara) diante da câmera, registrando a
     resposta e capturando uma foto da cena de ataque.
  3. `positive-control`: guia 10 participantes × 3 capturas.
- **Racional**: ataques físicos (replay em tela, impressão) não podem ser 100% automatizados
  pela API, porque exigem câmera real e o fluxo de liveness ativo. A CLI garante o mesmo formato
  de evidência e de hash.
- **Alternativas**: tudo manual em planilha (viola a padronização de evidência); injeção de
  câmera virtual (útil como ataque extra de injeção, fica como item opcional da suíte, categoria
  `injection`).
- **Privacidade**: as mídias ficam no armazenamento restrito; a evidência guarda só hash,
  categoria e uma miniatura desfocada da cena de ataque, nunca do participante do controle
  positivo.

## R8. Padrão de evidência e integração GitLab (FR-007)

- **Decisão**: o caminho é
  `evidence/<env>/<build>/<YYYY-MM-DD>/<case-id>/<run-timestamp>/`, com estes arquivos:
  - `request.json`;
  - `response.json`;
  - `meta.json` (validado contra o schema);
  - `summary.md`;
  - anexos opcionais (`*.har`, `*.png`, `*.webm`).

  O mascaramento de `Authorization`, `Cookie`, `Set-Cookie`, campos `token`/`receipt` (só os
  últimos 6 caracteres visíveis + o SHA-256 do valor completo) e base64 de imagem (substituído
  por hash) é feito antes de gravar. `audit/reporting/gitlab.py` gera, por achado, um
  `issue.md` com a severidade, os passos, o esperado × obtido e uma lista de anexos. O upload
  para o GitLab é manual nesta fase.
- **Racional**: a estrutura é legível por humanos e diffável, e o hash do segredo permite
  provar o reuso de um mesmo recibo sem expô-lo.
- **Alternativas**: um banco de evidências ou o Allure (mais pesados; o Allure pode ser
  adicionado depois, lendo o mesmo `meta.json`); upload automático via API do GitLab (adiado:
  exige token com escopo de escrita, que deve ser aprovado à parte).

## R9. Detecção de erro não estruturado (FR-006)

- **Decisão**: a função `assert_structured_4xx(resp)` exige estas quatro condições:
  - `400 ≤ status < 500`;
  - `Content-Type` `application/json` ou `application/problem+json`;
  - corpo válido contra o schema de erro;
  - ausência de padrões proibidos (`Exception`, `at `, `   at System.`, `Traceback`,
    `<html`, caminhos `C:\`/`/app/`, versões de componentes).

  Para enumeração, compara corpo e status entre usuário existente e inexistente; eles precisam
  ser idênticos, salvo pelo `traceId`.
- **Racional**: o Princípio VI exige forma (4xx + JSON) e conteúdo (sem detalhes internos).
- **Alternativas**: checar só o status (não pega HTML com 400 nem vazamento de stack).

## R10. Dois fluxos de autenticação: portal × API REST (FR-001, FR-003a)

- **Status (2026-12-28)**: `partial_pass`. É o resumo da execução, não um veredito de caso nem a
  aprovação de um gate.
- **Decisão**: tratar os fluxos como contratos separados, com credenciais que não se substituem.
  Um usuário do portal (role `MORADOR`) não autentica em `POST /v1/auth/token`.

| | Fluxo A: portal → stream | Fluxo B: auditoria REST multi-tenant |
|---|---|---|
| Credencial | JWT da sessão do portal | `client_id`/`client_secret` por conta (`client_credentials`) |
| Entrada | `POST https://dwa.nicbrain.com.br/api/face-gate/ticket` | `POST https://face-gate-api.beltec.ai/v1/auth/token` |
| Uso | `wss://face-gate-api.beltec.ai/v1/stream?ticket=<ticket>` (`expiresIn`: 60) | rotas REST `/v1/*` com Bearer |
| Teste | `tests/api/test_stream_ticket_smoke.py` | `tests/api/test_receipt.py` |
| Situação | Validado: ticket `200` e handshake WebSocket | **Bloqueado** |

- **Fluxo A**: a emissão do ticket exige `Origin` e `Referer` do portal
  (`https://devportal.nicbrain.com.br`) e `User-Agent`; sem eles, o WAF responde 403. O teste lê o
  JWT da variável `JWT` e prova só a conexão: não cobre liveness nem anti-spoofing (US1). A
  captura na UI fica em `VC` → `Meus Dados` → `Minha Unidade` (aba `Eu`) → lápis no avatar →
  `Galeria` ou `Câmera`.
- **Casos do Fluxo A**: US4-08 (emissão e abertura) e EC-13 (ticket reutilizado e expirado), em FR-005a. A
  validação acima foi feita com o smoke original; os casos novos ainda não rodaram no ambiente real.
- **Fluxo B**: o login de `nicbrain/a` em `/v1/auth/token` responde 401. Afeta os 18 testes de
  `test_receipt.py` e 4 de `test_media_suite.py`, todos `not_executed`. Faltam credenciais válidas em
  `AUDIT_{NICBRAIN,NICONE}_{A,B}_CLIENT_ID` e `_CLIENT_SECRET`.
  Só elas não liberam o IDOR (US2-07): o `openapi.json` 0.4.0 não tem recibo, `photo_save` nem
  `photo_get`, e a chave de API não identifica usuário (`accounts[].user_id`). Até lá, US2-04..07 e
  EC-06 ficam `not_executed`, nunca aprovados.
- **Modelo ONNX**: `model_registry` está vazio (`[]`), sem hash nem artefato oficial. O
  `model-check` não passa e `run-media` não prossegue (FR-008, R7); `test_pad_rejection_rate` (US1-06)
  fica `not_executed`.
- **Limite de tentativas**: os 8 testes de `test_attempt_limit.py` estão `not_executed` pela trava
  `--allow-destructive`, que permanece. N, janela e bloqueio na config são valores do modelo, e o
  contrato não documenta resposta 429.
- **Evidência**: `evidence/2026-12-28_12-18/run_summary.yaml` (`tests/unit`: 27 passed; smoke: 1
  passed). Está fora do layout de R8 e não conta para o Gate de Evidência.
- **Para desbloquear**: (1) credenciais A/B das duas marcas; (2) definição do time da API sobre
  recibo, gravação e leitura de foto; (3) nome, versão e SHA-256 oficiais dos modelos ONNX.

## Itens que dependem de entrada externa (não bloqueiam o plano)

- Lista de endpoints (validação facial, emissão/consumo de recibo, gravação de foto, login,
  rotas por marca): preenchida em `config/<env>.yaml` a partir da documentação da API.
- Contas de teste: ≥2 usuários por tenant e ≥1 tenant por marca.
- Header de identificação de réplica e o IP de origem (R2, R3).
- O registro oficial de modelos ONNX para o `model-check` (R7).
