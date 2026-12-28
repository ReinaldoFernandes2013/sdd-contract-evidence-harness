<!--
Sync Impact Report
- Version change: (template, sem versão) → 1.0.0
- Princípios definidos (primeira ratificação):
  - [PRINCIPLE_1_NAME] → I. Nenhuma Aprovação sem Evidência Objetiva
  - [PRINCIPLE_2_NAME] → II. Segurança Biométrica: Anti-Spoofing e Liveness
  - [PRINCIPLE_3_NAME] → III. Rastreabilidade de Modelos de IA
  - [PRINCIPLE_4_NAME] → IV. Isolamento entre Ambientes e Marcas
  - [PRINCIPLE_5_NAME] → V. Sessão, Login e Controle de Acesso
  - Adicionado: VI. Erros Estruturados (template tinha 5 slots; usuário definiu 6)
- Seções adicionadas:
  - Padrões de Evidência e Critérios de Reprovação (SECTION_2)
  - Fluxo de Auditoria e Quality Gates (SECTION_3)
  - Governance
- Seções removidas: nenhuma
- Templates dependentes: não modificados por este comando (leem a constituição em runtime)
- TODOs adiados:
  - Limiares numéricos de FAR/FRR por ambiente não definidos aqui; devem ser fixados na spec
    de cada modelo (Princípio III).
-->

# Constituição da Auditoria de QA — Face Gate e Transição NICBrain → NIC One

Nível de aderência: **Spec-Anchored** — toda verificação é ancorada em uma especificação
versionada; nenhum veredito existe fora de uma spec, um critério de aceite e uma evidência.

## Core Principles

### I. Nenhuma Aprovação sem Evidência Objetiva (NON-NEGOTIABLE)

- Todo caso de teste executado, **aprovado ou reprovado**, MUST registrar:
  request completo (método, URL, headers relevantes, corpo), response completo,
  status HTTP, payload ou mídia utilizada (arquivo ou hash SHA-256) e o resultado
  observado do sistema.
- Cada evidência MUST conter data/hora (ISO 8601), ambiente, build/versão testada e o
  identificador do caso de teste e do requisito da spec que ele cobre.
- Segredos, tokens e dados biométricos reais MUST ser mascarados ou referenciados por hash
  nas evidências; a mídia original fica em armazenamento de acesso restrito.
- Um caso sem evidência anexada é considerado **não executado**, nunca aprovado.

**Racional**: auditoria sem evidência é opinião. A evidência permite reprodução, contestação e
revisão independente do veredito.

### II. Segurança Biométrica: Anti-Spoofing e Liveness (NON-NEGOTIABLE)

- O Face Gate MUST rejeitar, no mínimo: vídeos de avatar/deepfake, fotos exibidas em tela,
  impressões em papel (incluindo recortes e máscaras impressas), imagens sintéticas geradas
  por IA e qualquer rosto sem prova de vida.
- A suíte de auditoria MUST manter um conjunto versionado de ataques de apresentação (PAD)
  cobrindo cada categoria acima, e MUST executá-lo em toda mudança de modelo, pipeline de
  captura, limiar de decisão ou SDK de câmera.
- Uma única aceitação indevida de ataque de apresentação em categoria obrigatória MUST
  bloquear a aprovação da release.
- Rejeições de ataque MUST ser verificadas tanto na resposta da API quanto no efeito
  colateral (nenhuma liberação de acesso, nenhum registro de presença válido).

**Racional**: o Face Gate é controle de acesso físico/lógico; uma falha de liveness equivale a
uma credencial clonável.

### III. Rastreabilidade de Modelos de IA

- Todo modelo ONNX em uso MUST ter registrados, antes de produção: origem (fornecedor ou
  repositório e licença), versão e hash SHA-256 do artefato, dataset de validação
  (identificação, tamanho, composição demográfica quando disponível) e métricas de erro
  conhecidas — FAR e FRR no limiar operacional configurado.
- O limiar operacional e as metas de FAR/FRR MUST estar definidos na spec do modelo; uma
  métrica medida fora da meta bloqueia a promoção.
- O hash do modelo implantado MUST ser conferido contra o registro em cada ambiente auditado;
  divergência é reprovação imediata.
- Modelo sem registro completo MUST NOT ir para produção, independentemente de desempenho
  observado em testes manuais.

**Racional**: sem proveniência e métricas conhecidas não é possível estimar risco de falso
aceite, nem reproduzir ou reverter um comportamento.

### IV. Isolamento entre Ambientes e Marcas

- Nenhuma tela, rota, permissão, asset de marca, texto ou configuração da NIC One MUST
  aparecer para clientes legados NICBrain, e vice-versa.
- Toda mudança na transição MUST ser auditada nos dois contextos (NIC One e NICBrain) com
  evidência de que o contexto oposto permanece inalterado.
- Ambientes (dev, homologação, produção) MUST NOT compartilhar credenciais, bases de dados
  biométricos ou tokens; dados de produção MUST NOT ser usados em ambientes inferiores sem
  anonimização documentada.
- Acesso direto a rotas da outra marca (por URL, deep link ou chamada de API) MUST retornar
  negação estruturada, nunca o conteúdo.

**Racional**: vazamento entre marcas quebra contratos com clientes legados e expõe
funcionalidades não homologadas.

### V. Sessão, Login e Controle de Acesso

- Alterações em login, loader, emissão/renovação/revogação de tokens e limites de tentativa
  MUST ser validadas em cenário multi-réplica (mínimo duas instâncias atrás do balanceador).
- A validação MUST cobrir, no mínimo: perda ou duplicação de sessão entre réplicas,
  consistência do contador de tentativas compartilhado (sem bypass por troca de réplica),
  IDOR (acesso a recursos de outro usuário/tenant trocando identificadores) e bypass de
  recibo (obter comprovante ou liberação sem a etapa de verificação concluída).
- Tokens expirados, revogados ou de outro tenant MUST ser rejeitados com erro estruturado.
- Qualquer IDOR ou bypass confirmado é severidade crítica e bloqueia a release.

**Racional**: estado compartilhado entre réplicas é a origem mais comum de falhas de sessão
intermitentes e de contornos de limite de tentativa.

### VI. Erros Estruturados

- Entradas inválidas, payloads malformados, mídias corrompidas ou falhas de validação MUST
  retornar erro HTTP 4xx com corpo estruturado (JSON com, no mínimo, código de erro estável e
  mensagem) e `Content-Type` correspondente.
- Respostas 500, stack traces, HTML solto ou páginas padrão de servidor para erros de
  entrada do cliente são **reprovação**.
- Mensagens de erro MUST NOT revelar detalhes internos (caminhos, versões de bibliotecas,
  consultas, scores biométricos brutos) nem permitir enumeração de usuários.

**Racional**: erros previsíveis e estruturados permitem tratamento correto pelos clientes e
reduzem a superfície de reconhecimento para atacantes.

## Padrões de Evidência e Critérios de Reprovação

- Formato mínimo de evidência: registro por caso de teste contendo ID do caso, ID do
  requisito, ambiente, versão, timestamp, request, response, status HTTP, mídia/payload
  (ou hash), resultado esperado, resultado obtido e veredito.
- Severidades:
  - **Crítica** (bloqueia release): aceite de ataque de apresentação, IDOR, bypass de recibo,
    vazamento entre marcas, modelo sem rastreabilidade ou com hash divergente.
  - **Alta**: perda de sessão entre réplicas, contador de tentativas inconsistente,
    resposta 500/HTML para entrada inválida, FAR/FRR fora da meta.
  - **Média/Baixa**: demais desvios da spec sem impacto de segurança.
- Achados críticos e altos MUST ter caso de regressão adicionado à suíte antes do reteste.

## Fluxo de Auditoria e Quality Gates

1. Toda frente de auditoria começa por uma spec (`/speckit-specify`) com critérios de aceite
   mensuráveis ligados aos princípios desta constituição.
2. O plano e as tarefas MUST indicar quais princípios cada caso de teste verifica.
3. Gates de aprovação de release:
   - Gate de Evidência: 100% dos casos executados com evidência completa (Princípio I).
   - Gate Biométrico: suíte PAD completa sem aceite indevido (Princípio II).
   - Gate de Modelo: registro de modelo completo e hash conferido (Princípio III).
   - Gate de Isolamento: verificação cruzada NIC One/NICBrain (Princípio IV).
   - Gate de Acesso: cenários multi-réplica, IDOR e recibo aprovados (Princípio V).
   - Gate de Erros: varredura de entradas inválidas sem 5xx/HTML (Princípio VI).
4. Nenhum gate pode ser dispensado sem registro formal de exceção (ver Governance).

## Governance

- Esta constituição prevalece sobre qualquer prática, checklist ou acordo informal de QA do
  projeto. Specs, planos e tarefas que a contrariem MUST ser corrigidos.
- Emendas exigem: proposta escrita com justificativa, análise de impacto nas specs ativas,
  aprovação do responsável pela auditoria e registro no Sync Impact Report.
- Exceções a um princípio MUST ser registradas com escopo, prazo de expiração, risco aceito
  e aprovador; princípios marcados NON-NEGOTIABLE (I e II) não admitem exceção para release
  de produção.
- Versionamento semântico: MAJOR para remoção ou redefinição incompatível de princípio;
  MINOR para novo princípio/seção ou ampliação material; PATCH para clarificações.
- Revisão de conformidade: toda execução de `/speckit-analyze` e toda revisão de release MUST
  verificar aderência a esta constituição; revisão completa do documento a cada trimestre ou
  a cada marco da transição NICBrain → NIC One.

**Version**: 1.0.0 | **Ratified**: 2026-12-23 | **Last Amended**: 2026-12-23
