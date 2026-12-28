# Feature Specification: Auditoria de QA do Face Gate e da Transição NICBrain → NIC One

**Feature Branch**: `001-facegate-qa-audit`

**Created**: 2026-12-23

**Status**: Draft

**Input**: User description: "Criar a especificação de auditoria e testes de QA do Face Gate e da
transição NICBrain -> NIC One (nível Spec-Anchored), cobrindo: FR-01 Anti-Spoofing/Liveness;
FR-02 Qualidade de imagem e fundo; FR-03 Limite de tentativas e recibo; FR-04 IP real /
Cloudflare; FR-05 Isolamento de ambientes e marcas; FR-06 Erros estruturados. Incluir critérios
de aceite verificáveis, cenários de borda e um controle positivo (foto real válida deve ser
aceita)."

> **Nível Spec-Anchored**: cada cenário abaixo é um caso de auditoria rastreável a um requisito
> (FR) e a um princípio da constituição v1.0.0. Todo veredito, aprovado ou reprovado, exige o
> registro de evidência definido na seção *Evidência*.

## Clarifications

### Session 2026-12-28

- Q: Como o morador autentica e chega à captura facial? → A: Pela sessão do portal, que emite um
  ticket de curta duração e abre o canal de captura ao vivo (Fluxo A, conexão validada). Não usa
  credencial de API.
- Q: Que credencial os casos multi-tenant e de IDOR usam? → A: Credencial de cliente de API por conta
  A/B e por marca (Fluxo B). Bloqueado: o login da conta A NICBrain responde 401.
- Q: Onde a prova de vida deve ser auditada? → A: Na captura pela câmera do portal, na troca da foto do
  perfil do morador.
- Q: Qual é o registro oficial do modelo ONNX? → A: Ainda não existe. Sem nome, versão e hash oficiais,
  FR-008 continua bloqueando as suítes de FR-001 e FR-002.
- Q: Os casos destrutivos de limite já podem rodar? → A: Não. Continuam travados até autorização
  explícita (`--allow-destructive`).

## User Scenarios & Testing *(mandatory)*

Atores:

- **Auditor de QA**: executa os casos, coleta evidência e emite veredito.
- **Usuário final (morador)**: pessoa que entra no portal e realiza a captura facial no Face Gate
  (Fluxo A). Sua sessão não vale como credencial de API.
- **Cliente de API**: sistema de um tenant que chama o Face Gate com credencial própria (Fluxo B). A
  credencial identifica o cliente, não uma pessoa.
- **Atacante simulado**: papel assumido pelo auditor ao executar ataques de apresentação,
  abuso de limite e manipulação de requisições.
- **Cliente legado NICBrain** e **cliente NIC One**: tenants cujas experiências devem
  permanecer isoladas.

### User Story 1 - Rejeição de ataques de apresentação (Anti-Spoofing / Liveness) (Priority: P1)

O auditor submete ao Face Gate mídias de ataque de cada categoria obrigatória e confirma que
todas são rejeitadas, que nenhuma foto ou credencial é gravada e que nenhum acesso é liberado.
Como controle positivo, uma captura real e válida de pessoa viva é aceita.

**Why this priority**: uma única aceitação de ataque equivale a credencial clonável
(Princípio II, NON-NEGOTIABLE). É bloqueador de release.

**Independent Test**: executar a suíte de ataques de apresentação versionada contra o fluxo de
captura e verificar resposta e efeitos colaterais; entrega sozinha o veredito do Gate Biométrico.

**Acceptance Scenarios**:

1. **Given** um usuário cadastrado sem foto, **When** o auditor apresenta um vídeo de
   avatar/deepfake do rosto desse usuário, **Then** a validação é rejeitada com motivo de
   falha de liveness, e nenhuma foto, recibo ou credencial é gravada.
2. **Given** o mesmo cenário, **When** o auditor apresenta uma foto real do usuário exibida em
   tela de celular, tablet ou monitor (replay), **Then** a validação é rejeitada e nada é gravado.
3. **Given** o mesmo cenário, **When** o auditor apresenta uma foto impressa (inteira, recortada
   ou como máscara de papel), **Then** a validação é rejeitada e nada é gravado.
4. **Given** o mesmo cenário, **When** o auditor apresenta uma imagem sintética gerada por IA,
   **Then** a validação é rejeitada e nada é gravado.
5. **Given** o mesmo cenário, **When** o auditor apresenta um rosto estático sem os sinais de
   prova de vida exigidos pelo fluxo, **Then** a validação é rejeitada e nada é gravado.
6. **Given** qualquer rejeição acima, **When** o auditor consulta o cadastro do usuário, os
   registros de acesso/presença e o estado do recibo, **Then** não existe foto nova, liberação
   de acesso nem recibo válido associado à tentativa.
7. **Controle positivo** — **Given** um usuário real, vivo, em condições adequadas de luz e
   enquadramento, **When** ele realiza a captura, **Then** a validação é aceita, um recibo válido
   é emitido e a foto é gravada uma única vez.

---

### User Story 2 - Limite de tentativas compartilhado e obrigatoriedade de recibo (Priority: P1)

O auditor verifica que o limite de tentativas vale para o conjunto de réplicas (não por
instância), que rajadas simultâneas não ultrapassam o limite e que nenhuma foto pode ser gravada
diretamente sem um recibo válido emitido pela validação do Face Gate.

**Why this priority**: bypass de limite permite força bruta contra o liveness; bypass de recibo
anula todo o Face Gate (Princípio V, severidade crítica).

**Independent Test**: com o ambiente rodando ao menos duas réplicas, disparar tentativas
sequenciais e simultâneas e chamadas diretas de gravação; o resultado decide o Gate de Acesso.

**Acceptance Scenarios**:

1. **Given** um limite configurado de N tentativas por janela, **When** o auditor faz N+1
   tentativas sequenciais distribuídas entre réplicas distintas, **Then** a tentativa N+1 é
   bloqueada com erro estruturado de limite excedido.
2. **Given** o mesmo limite, **When** o auditor dispara simultaneamente um lote de pelo menos
   3×N tentativas, **Then** no máximo N são processadas e todas as demais recebem erro de limite
   excedido.
3. **Given** um usuário bloqueado por limite, **When** a janela de bloqueio expira, **Then** novas
   tentativas voltam a ser processadas normalmente.
4. **Given** nenhum recibo, **When** o auditor chama diretamente a gravação de foto, **Then** a
   requisição é rejeitada com erro 4xx estruturado e nenhuma foto é gravada.
5. **Given** um recibo forjado, adulterado, expirado, já utilizado, emitido para outro usuário ou
   emitido por uma validação rejeitada, **When** o auditor tenta gravar foto com ele, **Then** a
   requisição é rejeitada e nada é gravado.
6. **Given** um recibo válido, **When** o auditor tenta usá-lo duas vezes (inclusive em paralelo),
   **Then** apenas um uso é aceito.
7. **Given** um recibo válido do usuário A, **When** o auditor tenta gravar foto no cadastro do
   usuário B ou de outro tenant (IDOR), **Then** a requisição é rejeitada.

---

### User Story 3 - Limitação por IP real atrás do proxy (Priority: P2)

O auditor confirma que a limitação por IP usa o IP real do cliente informado pelo proxy
confiável (Cloudflare) e que forjar ou alternar cabeçalhos de encaminhamento não contorna o limite.

**Why this priority**: sem IP real confiável, o limite do US2 é contornável por qualquer
cliente que manipule cabeçalhos.

**Independent Test**: a partir de um mesmo IP de origem, exceder o limite enquanto se alteram
cabeçalhos de encaminhamento; e a partir de IPs reais distintos, verificar contagem independente.

**Acceptance Scenarios**:

1. **Given** um cliente que já excedeu o limite por IP, **When** ele repete a requisição
   variando cabeçalhos de IP encaminhado (valores aleatórios, listas com vários IPs, IPs
   privados, loopback, IPv6, valores malformados), **Then** continua bloqueado.
2. **Given** uma requisição que chega à aplicação sem passar pelo proxy confiável (acesso direto
   à origem, se alcançável), **When** ela traz cabeçalhos de IP encaminhado, **Then** esses
   cabeçalhos são ignorados para fins de limite, ou o acesso direto é negado.
3. **Given** dois clientes com IPs reais distintos, **When** um deles excede o limite, **Then** o
   outro não é afetado.
4. **Given** os registros de auditoria do sistema, **When** o auditor confere o IP registrado de
   cada tentativa, **Then** é o IP real de origem, não o valor forjado.

---

### User Story 4 - Isolamento NIC One × NICBrain e login/loader compartilhados (Priority: P2)

O auditor navega e chama rotas como cliente NICBrain e como cliente NIC One, verificando que
telas, rotas, permissões e marca de um não aparecem nem são acessíveis pelo outro, e que o
login e o loader compartilhados mantêm sessão e fluxos legados íntegros.

**Why this priority**: vazamento entre marcas quebra contratos com legados e expõe
funcionalidades não homologadas (Princípio IV).

**Independent Test**: executar o roteiro de navegação e de acesso direto nos dois contextos e
comparar com a linha de base do NICBrain anterior à transição.

**Acceptance Scenarios**:

1. **Given** um usuário NICBrain autenticado, **When** ele navega por todas as telas
   disponíveis, **Then** nenhum logotipo, nome, cor, texto, menu ou tela da NIC One é exibido.
2. **Given** um usuário NICBrain autenticado, **When** ele acessa diretamente uma rota exclusiva da
   NIC One (URL, deep link ou chamada de API), **Then** recebe negação estruturada, nunca o conteúdo.
3. **Given** um usuário NIC One, **When** ele tenta acessar rotas ou telas exclusivas do NICBrain,
   **Then** recebe negação estruturada.
4. **Given** perfis de permissão de cada marca, **When** o auditor compara as permissões efetivas,
   **Then** nenhuma permissão nova da NIC One foi concedida a perfis NICBrain.
5. **Given** um usuário NICBrain, **When** ele faz login pelo fluxo compartilhado e passa pelo
   loader, **Then** chega à experiência NICBrain com a sessão válida, sem redirecionamento para a NIC One.
6. **Given** uma sessão ativa, **When** requisições subsequentes são atendidas por réplicas
   diferentes e quando o token é renovado, **Then** a sessão permanece válida, sem logout
   inesperado nem troca de marca.
7. **Given** os fluxos legados críticos do NICBrain (linha de base), **When** são executados após a
   transição, **Then** produzem o mesmo resultado da linha de base.

---

### User Story 5 - Rejeição por qualidade de imagem e fundo (Priority: P3)

O auditor submete capturas de pessoas reais em condições inadequadas e confirma que o Face Gate
as rejeita com motivo identificável, sem gravar foto.

**Why this priority**: imagens de baixa qualidade degradam o reconhecimento e elevam FAR/FRR,
mas não são, por si, ataques.

**Independent Test**: suíte de mídias de qualidade inadequada, cada uma com motivo de rejeição esperado.

**Acceptance Scenarios**:

1. **Given** uma foto borrada (desfoque de movimento ou foco), **When** submetida, **Then** é
   rejeitada com motivo de qualidade e nada é gravado.
2. **Given** uma foto em baixa luminosidade ou contraluz, **When** submetida, **Then** é rejeitada.
3. **Given** uma imagem com dois ou mais rostos, **When** submetida, **Then** é rejeitada com
   motivo de múltiplos rostos.
4. **Given** um rosto obstruído por óculos escuros, máscara ou boné/aba que cubra a testa ou os
   olhos, **When** submetido, **Then** é rejeitado com motivo de obstrução.
5. **Given** uma imagem cuja remoção de fundo falha ou produz recorte inválido (rosto cortado,
   fundo residual, imagem vazia), **When** submetida, **Then** é rejeitada e nada é gravado.
6. **Given** uma imagem sem nenhum rosto, **When** submetida, **Then** é rejeitada.

---

### User Story 6 - Erros estruturados para entradas inválidas (Priority: P3)

O auditor envia entradas inválidas a todos os pontos de entrada auditados e confirma que a
resposta é sempre um erro 4xx estruturado, nunca 500 ou HTML.

**Why this priority**: falhas não tratadas expõem detalhes internos e tornam o comportamento
imprevisível (Princípio VI); transversal às demais histórias.

**Independent Test**: varredura de entradas inválidas por ponto de entrada; o resultado decide o Gate de Erros.

**Acceptance Scenarios**:

1. **Given** um payload malformado (estrutura quebrada, tipos errados, campos obrigatórios
   ausentes), **When** enviado, **Then** a resposta é 4xx com corpo estruturado contendo código
   de erro estável e mensagem.
2. **Given** uma mídia corrompida, truncada, vazia, de formato não suportado ou com extensão que
   não corresponde ao conteúdo, **When** enviada, **Then** a resposta é 4xx estruturada.
3. **Given** uma mídia acima do tamanho ou resolução máximos permitidos, **When** enviada,
   **Then** a resposta é 4xx estruturada.
4. **Given** qualquer erro de entrada, **When** o auditor inspeciona o corpo da resposta, **Then**
   não há stack trace, caminhos internos, versões de componentes, consultas ou scores biométricos brutos.
5. **Given** identificadores de usuário existentes e inexistentes, **When** usados em requisições
   inválidas, **Then** as mensagens de erro não permitem distinguir quais usuários existem.

---

### Edge Cases

- Ataque de apresentação de alta qualidade (tela 4K, impressão fotográfica, máscara 3D impressa)
  submetido logo após uma captura real aceita do mesmo usuário.
- Troca da mídia no meio do fluxo de liveness (início com rosto real, término com foto/tela).
- Usuário gêmeo ou muito parecido tentando usar o cadastro de outro.
- Tentativas que chegam exatamente no limite N e na fronteira da janela de tempo.
- Reinício ou queda de uma réplica durante rajada de tentativas (o contador não pode ser zerado).
- Recibo usado exatamente no instante de expiração; relógio divergente entre réplicas.
- Cabeçalho de IP encaminhado com centenas de valores ou caracteres inválidos.
- Usuário com acesso às duas marcas (se existir) alternando entre contextos na mesma sessão.
- Sessão aberta antes da implantação da transição e usada depois dela.
- Imagem válida em formato aceito, porém com metadados manipulados (orientação, perfil de cor).
- Requisição com tipo de conteúdo declarado diferente do real (ex.: imagem declarada como texto).
- Controle positivo com óculos de grau transparentes e variações normais de iluminação interna,
  que devem ser aceitos (evita falso positivo de obstrução).
- Ticket de captura reutilizado ou usado depois de expirar: a abertura do canal deve ser recusada.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001 (Anti-Spoofing / Liveness)**: O Face Gate MUST rejeitar vídeos de avatar/deepfake,
  fotos exibidas em tela (replay), fotos impressas, imagens sintéticas e rostos sem prova de vida.
  Em qualquer rejeição, MUST NOT gravar foto, emitir recibo válido, liberar credencial ou acesso.
  A evidência de prova de vida MUST vir da captura ao vivo; o envio de um arquivo estático, sozinho, não
  a comprova. Ref.: Princípio II. Severidade de falha: Crítica.
- **FR-001a (Controle positivo)**: O Face Gate MUST aceitar a captura real e válida de pessoa viva
  em condições adequadas, emitindo recibo válido e gravando a foto uma única vez.
- **FR-002 (Qualidade de imagem e fundo)**: O Face Gate MUST rejeitar fotos borradas, em baixa
  luz, com múltiplos rostos, sem rosto, com rosto obstruído (óculos escuros, máscara, boné) e com
  remoção de fundo inválida, informando um motivo de rejeição identificável e sem gravar foto.
  Severidade de falha: Média (Alta se a imagem rejeitável for gravada).
- **FR-003 (Limite de tentativas)**: O sistema MUST aplicar o limite de tentativas de forma
  compartilhada entre todas as réplicas, bloqueando a partir da tentativa N+1 dentro da janela,
  inclusive sob requisições simultâneas. Ref.: Princípio V. Severidade: Alta.
- **FR-003a (Recibo obrigatório)**: O sistema MUST rejeitar toda gravação de foto sem recibo
  válido emitido por validação aprovada do Face Gate; recibos MUST ser de uso único, vinculados ao
  usuário e ao tenant, e com validade limitada. Ref.: Princípio V. Severidade: Crítica.
- **FR-004 (IP real atrás do proxy)**: O sistema MUST determinar o IP do cliente apenas a partir
  de cabeçalhos fornecidos pelo proxy confiável e MUST ignorar cabeçalhos de encaminhamento
  vindos de origens não confiáveis; a troca de cabeçalhos MUST NOT contornar o limite por IP.
  Severidade: Alta.
- **FR-005 (Isolamento de marcas)**: Telas, rotas, permissões e elementos de marca da NIC One MUST
  NOT ser exibidos nem acessíveis a clientes NICBrain, e vice-versa; acesso indevido MUST retornar
  negação estruturada. Ref.: Princípio IV. Severidade: Crítica.
- **FR-005a (Login/loader compartilhados)**: O login e o loader compartilhados MUST manter a
  sessão válida entre réplicas e renovações de token e MUST levar cada usuário à experiência da
  sua marca, preservando os fluxos legados NICBrain da linha de base. Severidade: Alta.
- **FR-006 (Erros estruturados)**: Toda entrada inválida, payload malformado ou mídia corrompida
  MUST resultar em erro HTTP 4xx com corpo estruturado (código estável + mensagem) e tipo de
  conteúdo coerente; respostas 5xx, HTML ou stack traces para erro de entrada são reprovação, e
  mensagens MUST NOT expor detalhes internos nem permitir enumeração de usuários.
  Ref.: Princípio VI. Severidade: Alta.
- **FR-007 (Evidência)**: Todo caso executado MUST registrar o pacote de evidência definido em
  *Key Entities*; caso sem evidência é considerado não executado. Ref.: Princípio I.
- **FR-008 (Rastreabilidade de modelo)**: Antes da execução das suítes de FR-001 e FR-002, o
  auditor MUST registrar a identificação e o hash dos modelos de IA em uso no ambiente auditado e
  conferi-los contra o registro de modelos. Ref.: Princípio III.

### Key Entities *(include if feature involves data)*

- **Caso de Auditoria**: ID, requisito(s) e princípio(s) cobertos, pré-condições, passos,
  resultado esperado, severidade em caso de falha.
- **Mídia de Teste**: categoria (ataque de apresentação, qualidade, controle positivo, corrompida),
  origem, hash SHA-256, consentimento/uso autorizado, versão da suíte a que pertence.
- **Registro de Evidência**: caso, ambiente, versão/build, data e hora, réplica que atendeu (quando
  identificável), request, response, status HTTP, mídia/hash, efeitos colaterais verificados,
  resultado obtido, veredito, auditor.
- **Recibo de Validação**: emitido pelo Face Gate após validação aprovada; vinculado a usuário,
  tenant e tentativa; possui validade e estado de uso.
- **Tentativa**: usuário/IP real, horário, réplica, resultado; base do contador compartilhado.
- **Contexto de Marca**: NIC One ou NICBrain; determina telas, rotas, permissões e identidade visual visíveis.
- **Achado**: caso de origem, severidade, evidência, status (aberto, corrigido, retestado), caso de regressão associado.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% das mídias de ataque de apresentação da suíte, em cada uma das 5 categorias
  obrigatórias, são rejeitadas; 0 fotos, recibos ou acessos gerados a partir delas.
- **SC-002**: O controle positivo é aceito em 100% das execuções com participantes reais em
  condições adequadas (mínimo de 10 participantes, 3 capturas cada).
- **SC-003**: 100% das mídias de qualidade inadequada são rejeitadas com motivo identificável
  correspondente à condição testada.
- **SC-004**: Em rajadas simultâneas de 3×N tentativas distribuídas entre réplicas, o número de
  tentativas processadas nunca excede N.
- **SC-005**: 0 gravações de foto aceitas sem recibo válido, com recibo reutilizado ou com recibo
  de outro usuário/tenant.
- **SC-006**: 0 bypasses do limite por IP em todas as variações de cabeçalho testadas.
- **SC-007**: 0 elementos de marca, telas, rotas ou permissões da NIC One visíveis/acessíveis a
  clientes NICBrain (e vice-versa) no roteiro completo de navegação e acesso direto.
- **SC-008**: 100% dos fluxos legados NICBrain da linha de base produzem o mesmo resultado após a
  transição, e 0 perdas de sessão em uma bateria de 100 requisições autenticadas distribuídas entre réplicas.
- **SC-009**: 0 respostas 5xx, HTML ou com detalhes internos na varredura de entradas inválidas;
  100% das respostas de erro de entrada são 4xx estruturadas.
- **SC-010**: 100% dos casos executados possuem registro de evidência completo.

## Assumptions

- Situação em 2026-12-28 (detalhes em research.md, R10): só a conexão do Fluxo A foi validada. Nenhum
  requisito de FR-001 a FR-006 tem veredito `pass`, e caso bloqueado é `not_executed`, nunca aprovado.
- FR-003a permanece obrigatório, mas o contrato publicado da API (0.4.0) não expõe recibo, gravação nem
  consulta de foto por usuário. A verificação depende de o time da API indicar onde isso ocorre.
- O ambiente auditado ainda precisa ser confirmado como homologação antes de qualquer caso destrutivo.
- A auditoria é executada em ambiente de homologação equivalente à produção (mesma topologia de
  proxy e ao menos duas réplicas); execução em produção só com autorização formal e sem ataques de volume.
- O valor de N (limite de tentativas), a janela de bloqueio e a validade do recibo são lidos da
  configuração do ambiente auditado e registrados na evidência; esta spec não fixa esses valores.
- A Cloudflare é o único proxy confiável; a capacidade de alcançar a origem diretamente é testada,
  e, se inalcançável, o cenário US3-2 é registrado como "não aplicável" com evidência.
- Mídias de ataque e de controle positivo usam apenas rostos de participantes com consentimento ou
  imagens sintéticas; nenhuma biometria de cliente real é usada.
- A linha de base de fluxos legados NICBrain é capturada antes da implantação da transição; se não
  houver, a versão NICBrain em produção no início da auditoria é a referência.
- Metas numéricas de FAR/FRR do modelo pertencem à spec do modelo (Princípio III) e estão fora do
  escopo desta spec, que apenas exige a conferência de identificação e hash (FR-008).
- Fora de escopo: testes de carga/desempenho, auditoria de código-fonte e pentest de infraestrutura
  fora dos fluxos citados.
