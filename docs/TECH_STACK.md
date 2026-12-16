# Especificação Técnica: Motor de Mensageria RCS e SMS de Alta Vazão em Rust

Este documento descreve a arquitetura, algoritmos, protocolos e padrões de implementação de um motor de mensageria de alta vazão, baixa latência e consumo mínimo de recursos, projetado para operar sem dependências de infraestrutura comercial proprietária.

## 1. Visão Geral e Objetivos do Projeto

### 1.1 Propósito

O objetivo central deste projeto é a concepção e implementação de um motor de mensageria agnóstico de infraestrutura, com roteamento primário via protocolo RCS (Rich Communication Services) e fallback automático para SMS (Short Message Service). O sistema é projetado para operar inteiramente de forma local e autocontida, dispensando o registro em operadoras, a posse de CNPJ ou a contratação de gateways corporativos pagos para homologação técnica e testes em larga escala. A solução é estritamente orientada a hardware com restrições de computação, tendo como alvo de implantação ambientes com 4 núcleos lógicos de CPU e até 16 GB de RAM.

### 1.2 Metas de Desempenho

O motor estabelece garantias formais de dimensionamento para o caminho crítico (*hot path*) de processamento:

- **Vazão Sustentada:** Capacidade mínima de sustentar 10.000 envios por segundo (10k+ TPS) com flutuação de throughput inferior a 3%.
- **Latência Determinística:** Latência de cauda p99 estritamente controlada abaixo de 10 ms no ciclo de ingestão, enfileiramento e durabilidade.
- **Consumo de Memória:** O núcleo da aplicação (`engine-core`) opera sob footprint de memória residente (RSS) inferior a 300 MB, mitigando variações induzidas por fragmentação do alocador.

### 1.3 Orçamento Computacional (Budget per Message)

A uma taxa contínua de 10.000 mensagens por segundo em regime saturado, o orçamento temporal global de processamento por evento é de:

$$\text{Tempo Médio Global} = \frac{1 \text{ segundo}}{10.000 \text{ mensagens}} = 100\ \mu\text{s}$$

Distribuído uniformemente sobre 4 núcleos de processamento dedicados, o orçamento computacional disponível por núcleo varia entre 400 µs e 800 µs de tempo de CPU por mensagem.

Arquiteturas corporativas tradicionais — que executam a sequência síncrona composta por `INSERT` relacional em banco de dados, `SET` em cache Redis, publicação em broker externo (Kafka, RabbitMQ) e abertura de conexão HTTP/1.1 efêmera por requisição — colapsam rotineiramente entre 1.000 e 2.000 envios/s no mesmo hardware. Esse gargalo deriva do overhead de chamadas de sistema (*syscalls*), contenção de bloqueios (*mutexes*), trocas de contexto no escalonador do sistema operacional e esperas de sincronização de disco (`fsync`).

### 1.4 Filosofia de Engenharia (Mechanical Sympathy)

O motor é modelado segundo o paradigma de *Mechanical Sympathy*, estruturando o código para operar em consonância com a física do hardware subjacente:

- **Localidade de Cache da CPU:** Manutenção dos conjuntos de dados ativos nas hierarquias L1/L2/L3 por meio de estruturas compactas em memória, minimizando *cache misses*.
- **I/O Sequencial em Armazenamento:** Substituição de gravações aleatórias por streams contínuos de escrita sequencial em disco SSD, maximizando a vida útil do controlador flash e evitando *stalls* de I/O.
- **Eliminação de Syscalls e Bloqueios:** Uso intensivo de multiplexação de I/O de rede e estruturas livres de travas (*lock-free*), eliminando a dependência de serviços externos no caminho de execução crítico.

## 2. Por que Rust e Arquitetura Thread-per-Core

### 2.1 Ausência de Garbage Collector (GC)

A manutenção de 10.000+ transações/s com retenção de centenas de milhares de timers em memória introduz uma pressão volumétrica severa sobre coletores de lixo tradicionais (Java, Go, Node.js). Pausas induzidas por varreduras de grafos de objetos (*stop-the-world*) degradam as latências p99 e p99.9 para patamares inaceitáveis (de dezenas a centenas de milissegundos). A gestão determinística de memória do Rust, baseada no sistema linear de tipos, *ownership* e escopos em tempo de compilação (RAII), garante a liberação previsível de recursos com dispersão de latência quase linear.

### 2.2 Modelo Thread-per-Core com `io_uring`

O modelo clássico de thread pooling (M:N ou 1:1 com *work stealing*) sofre com custos de migração de tarefas entre núcleos e contenção de locks globais de escalonadores. O motor implementa o paradigma *Thread-per-Core*:

- **Afinidade de CPU (CPU Pinning):** Cada thread de trabalho (*worker*) é afixada a um núcleo físico de processamento por meio da chamada `pthread_setaffinity_np`.
- **Submissão em Lote via `io_uring`:** No Linux, o subsistema `io_uring` (via runtimes como `monoio` ou `glommio`) disponibiliza *Submission Queues* (SQ) e *Completion Queues* (CQ) compartilhadas diretamente em buffers de memória mapeada (`mmap`) entre espaço de usuário e espaço de kernel. Operações de leitura e escrita em sockets e discos são emitidas em batch via uma única chamada `io_uring_enter`, reduzindo o volume de interrupções de hardware e *context switches* a zero no regime de saturação. Como abordagem alternativa suportada, utiliza-se o runtime `tokio` configurado com workers isolados e canais SPMC/MPSC sem travamento.

### 2.3 Zero-Allocation no Hot Path

A alocação dinâmica em tempo de execução via alocador padrão (`malloc`/`ptmalloc`) degrada sob alta taxa de requisições, incorrendo em contenção de heaps centrais e fragmentação do espaço virtual. O motor adota o princípio de alocação zero no caminho crítico:

- **Pools de Buffers Pré-Alocados:** Fatias contínuas de memória são reservadas durante o bootstrap da aplicação.
- **Borrowing e Lifetimes:** As cargas de rede são convertidas em referências de memória imutáveis (`&[u8]`). Nenhuma estrutura aloca novas regiões de memória heap durante a validação, roteamento e gravação preliminar.

### 2.4 Alinhamento de Cache e Prevenção de False Sharing

Em processadores multi-core modernos, a linha de cache L1/L2/L3 possui 64 bytes. Quando duas threads distintas em núcleos diferentes modificam variáveis lógicas contíguas localizadas dentro da mesma linha de cache física de 64 bytes, o protocolo de coerência de cache (MESI/MOESI) invalida constantemente a linha inteira em ambos os núcleos, provocando o fenômeno de *false sharing*.

Para mitigar a perda massiva de ciclos de CPU associada, todos os ponteiros de controle, contadores de cabeçalho e ponteiros de Ring Buffers concorrentes utilizam atributos de alinhamento forçado via Rust:

```rust
#[repr(align(64))]
pub struct CacheAlignedCursor {
    pub value: std::sync::atomic::AtomicU64,
}
```

## 3. Fluxo Ponta a Ponta do Sistema (Do Disparo ao Relatório)

O ciclo de vida completo de cada mensagem percorre 7 etapas orquestradas sequencialmente, conforme detalhado a seguir:

### Etapa 1: Ingestão, Idempotência e Rate Limit na Borda (Orçamento: < 100 µs)

1. O cliente HTTP emite uma requisição `POST /v1/messages` transportando o payload estruturado e um identificador globalmente único baseado em tempo (UUIDv7) no cabeçalho `Idempotency-Key`.
2. A camada de terminação de rede (HTTP/2) aloca a requisição em um buffer já existente.
3. O identificador UUIDv7 é injetado em um *Rotating Bloom Filter* mantido estritamente em memória RAM. Em aproximadamente 50 nanossegundos, o filtro valida a ausência do identificador. Caso haja suspeita de colisão, uma árvore local de busca rápida (LSM interna ou hash map) descarta a duplicata.
4. O *Token Bucket* thread-local valida a taxa de emissão por cliente em memória, assegurando a aderência à cota de TPS acordada sem introduzir chamadas de I/O de rede.

### Etapa 2: Roteamento Shared-Nothing e Ring Buffer Lock-Free

1. O payload validado é transformado em uma estrutura de bytes contíguos de representação binária via *zero-copy*.
2. A camada de roteamento executa uma função de hash não-criptográfica extremamente rápida (como HighwayHash ou xxHash3) sobre o número de telefone de destino (MSISDN): `worker_id = xxhash3(telefone) % num_cores`.
3. O evento é inserido diretamente no *Ring Buffer Lock-Free* exclusivo do worker determinado.
4. Como todas as requisições, eventos de entrega e confirmações direcionadas ao mesmo MSISDN convergem deterministicamente para o mesmo núcleo físico de CPU, elimina-se a necessidade de travas sincronizadas (`Mutex`, `RwLock`) entre diferentes threads (*Shared-Nothing Architecture*).

### Etapa 3: Durabilidade Imediata no WAL com Group Commit

1. O worker de destino consome a mensagem de seu Ring Buffer e a grava de forma puramente sequencial no arquivo ativo do *Write-Ahead Log* (WAL) local, aplicando compressão LZ4 bloco a bloco.
2. Um mecanismo de *Group Commit* bloqueia a necessidade de invocar chamadas de persistência física a cada registro: o sistema agrupa escritas em janelas temporais de 5 ms ou no limite de 500 mensagens acumuladas.
3. Um único comando `fsync` (ou submissão de `IORING_OP_FSYNC`) confirma a durabilidade de até 500 mensagens em uma única operação física de I/O no SSD.
4. O motor emite a resposta `HTTP 202 Accepted` contendo os identificadores operacionais ao cliente emissor.

### Etapa 4: Disparo RCS Multiplexado e Registro na Timing Wheel

1. O worker consulta a tabela hash local de capacidade de rede para certificar se o MSISDN destino possui suporte ativo ao padrão RCS Business Messaging.
2. Se compatível, o payload é codificado e transmitido por meio de um pool estático de 16 a 32 conexões persistentes HTTP/2 mantidas ativas contra o RBM Mock Server, aproveitando a compressão de payload via Zstandard pré-treinado.
3. Concomitantemente ao envio físico do frame de dados na rede, o worker insere um registro de timeout de 30 segundos na *Hierarchical Timing Wheel* local em tempo constante $\mathcal{O}(1)$.

### Etapa 5: Confirmação (ACK) ou Fallback Automático para SMS

- **Caminho Primário (RCS Confirmado):** O RBM Mock Server responde de forma assíncrona emitindo webhooks HTTP assinados com HMAC-SHA512 (`X-Goog-Signature`) contendo os status `DELIVERED` e subsequentemente `READ`. O worker valida a assinatura, atualiza a máquina de estados interna e localiza a referência na Timing Wheel, executando a anulação do timer de fallback em tempo $\mathcal{O}(1)$.
- **Caminho de Fallback (SMS via SMPP 3.4):** Se o terminal estiver desconectado da rede de dados móveis ou o ACK não for retornado antes do limiar de 30 segundos, a Timing Wheel atinge o ponteiro de expiração e dispara um sinal de callback. A máquina de estados do worker realiza a transição determinística para `FALLBACK_SMS`. Os nós do cartão rico RCS são automaticamente convertidos para representação de texto puro com quebras sanitizadas. A mensagem é enviada ao simulador SMSC utilizando um socket TCP pré-estabelecido sob o protocolo SMPP 3.4 (*Short Message Peer-to-Peer*), via *Sliding Window Pipelining*. Se um ACK tardio do RCS for recebido após o disparo do fallback, a máquina de estados detecta a invalidação da transição e descarta o webhook tardio, impedindo cobrança ou envio duplicado.

### Etapa 6: Pipeline Analítico Assíncrono

1. Cada transição de estado da mensagem (`QUEUED`, `SENT_RCS`, `DELIVERED_RCS`, `READ_RCS`, `FALLBACK_SMS`, `SENT_SMS`, `DELIVERED_SMS`, `FAILED`) gera um registro estruturado de evento enviado para um buffer assíncrono circular de telemetria em memória RAM.
2. Este pipeline de telemetria opera de modo completamente isolado do caminho crítico de despacho de telecomunicações.
3. A cada intervalo fixo de 1 segundo ou a cada lote de 10.000 eventos acumulados, uma thread dedicada executa uma inserção em massa (*Bulk Insert*) no banco analítico ClickHouse.
4. Tabelas de agregação de estado (*Materialized Views*) derivam os dados em tempo real sem degradação do subsistema OLTP.

### Etapa 7: Observabilidade e Celulares Virtuais

1. Os simuladores locais (RBM Mock e SMPP Simulator) reencaminham os eventos de recepção física por meio de conexões WebSocket duplexadas para uma interface de demonstração.
2. A tela exibe dois celulares virtuais simultâneos permitindo inspeção e interação em tempo real.
3. O painel técnico acoplado plota de forma contínua histogramas dinâmicos de alta fidelidade (via `HdrHistogram`), demonstrando os percentis p50, p95, p99 e p99.9, juntamente com o volume agregado de mensagens consultadas a partir do ClickHouse.

## 4. Algoritmos e Estruturas de Dados do Caminho Crítico

### 4.1 Hierarchical Timing Wheel (Timeouts em $\mathcal{O}(1)$)

A manutenção de 10.000 mensagens RCS por segundo com um limiar de fallback fixado em 30 segundos gera um inventário estacionário de 300.000 temporizadores ativos na memória RAM sob regime permanente.

Estruturas convencionais de ordenação temporal — tais como Heaps Binários (`std::collections::BinaryHeap`), Árvores Rubro-Negras (`BTreeMap`) ou comandos `ZADD`/`ZRANGEBYSCORE` do Redis — impõem uma complexidade de tempo de $\mathcal{O}(\log N)$ para operações de inserção, cancelamento e reordenação. Em uma escala de centenas de milhares de nós concorrentes, o custo computacional agregado de $\mathcal{O}(\log N)$ consome substanciais ciclos de CPU e satura as linhas de cache devido à constante reestruturação de nós em memória.

```text
Nível 1 (Roda de Segundos - 60 slots de 1s)
[ 0 ][ 1 ][ 2 ] ... [29][30] ... [59]
                      |
                      v  (Ao expirar o slot de 1s, transfere em cascata)
Nível 0 (Roda de Sub-segundos - 10 slots de 100ms)
[ 0 ][ 1 ][ 2 ][ 3 ][ 4 ][ 5 ][ 6 ][ 7 ][ 8 ][ 9 ]
```

A *Hierarchical Timing Wheel* (inspirada na implementação do temporizador de rede do kernel Linux e no subsistema de expiração de requisições do Apache Kafka) organiza os prazos em arranjos circulares indexados por unidades discretas de tempo (*ticks*):

- **Roda de Nível 0:** Composta por 10 buckets com granularidade de 100 ms (cobre uma janela de 0 a 1 segundo).
- **Roda de Nível 1:** Composta por 60 buckets com granularidade de 1 segundo (cobre uma janela de 1 a 60 segundos).

Ao agendar um timeout de 30 segundos, a chave é alocada diretamente no bucket correspondente da roda de nível 1 em tempo $\mathcal{O}(1)$. O avanço do ponteiro temporal da roda de nível 1 move em cascata os itens para a roda de precisão fina (nível 0) apenas quando o intervalo restante atinge frações de segundo. O cancelamento de um timeout após a recepção do ACK de entrega de rede consiste na simples remoção de um nó de lista duplamente encadeada, igualmente executado em tempo constante $\mathcal{O}(1)$, sem realocações dinâmicas.

### 4.2 Ring Buffer Lock-Free (Estilo LMAX Disruptor)

Para viabilizar a transferência de mensagens entre o loop de rede e o worker do núcleo sem paradas por disputa de mutex, o motor utiliza Ring Buffers circulares com dimensionamento estrito em potência de 2 ($N = 2^k$).

Essa configuração substitui a cara operação aritmética de módulo (`index % N`) por uma operação lógica de bitwise `AND` extremamente econômica:

$$\text{slot} = \text{index} \ \& \ (N - 1)$$

O controle de posicionamento de escrita e leitura apoia-se em ponteiros atômicos escalonados por barreiras de memória com semântica de *Acquire/Release* (`std::sync::atomic::Ordering`):

- O produtor reivindica um índice sequencial incrementando o cursor de entrada via `fetch_add(1, Ordering::AcqRel)`.
- O consumidor lê o conteúdo após garantir que o índice de escrita ultrapassou a sua posição de leitura via `Ordering::Acquire`.
- Nenhuma syscall do sistema operacional é acionada; não há preempção de thread, viabilizando transferências de mais de 25 milhões de operações por segundo entre núcleos isolados.

### 4.3 Rotating Bloom Filter para Idempotência

A validação de unicidade de chaves UUIDv7 em volumes massivos não pode depender de consultas a discos mecânicos ou tabelas relacionais. O sistema aloca pares de *Bloom Filters* rotativos em memória RAM.

A estrutura é configurada com funções de hash independentes calculadas a partir de variantes do algoritmo `murmur3` ou `wyhash`. O motor mantém em operação contínua dois filtros concorrentes:

- **Filtro Primário:** Recebe as novas chaves da janela de tempo em curso (ex.: últimos 5 minutos).
- **Filtro Secundário:** Mantém a retenção da janela de tempo imediatamente anterior (ex.: de 5 a 10 minutos atrás).

Ao decorrer do ciclo de 5 minutos, o filtro secundário é purgado por sobreposição de zeros, o filtro primário assume o papel de secundário, e uma nova área de memória é inicializada como novo filtro primário.

- **Caso Negativo (99,99% dos fluxos normais):** O filtro garante matematicamente a inexistência do ID no conjunto. A operação consome ~50 nanossegundos de CPU e o tráfego segue instantaneamente para enfileiramento sem acesso ao disco.
- **Caso Positivo:** Como filtros de Bloom possuem probabilidade controlada de falsos positivos (dimensionada para $P \le 0,001$ com 14 bits por elemento), o motor realiza uma busca de desempate no banco indexado antes de descartar a operação por duplicidade real.

### 4.4 WAL Próprio com Group Commit

Bancos de dados gerais distribuem dados em páginas esparsas gerenciadas por árvores B-Tree ou complexas estruturas LSM, demandando múltiplas operações de escrita e reordenação que esgotam o IOPS de SSDs comuns. O Write-Ahead Log proprietário implementado em Rust adota a metodologia de log estruturado *append-only* puro:

- As transações aprovadas na borda são escritas linearmente em um buffer pré-mapeado em blocos fixos de 64 KB.
- A estratégia de *Group Commit* desacopla a recepção do evento da sincronização em disco: um timer periódico de hardware dispara a cada 5 ms, ou um gatilho de capacidade acorda a rotina assim que 500 registros forem acumulados no buffer.
- Uma única chamada `fdatasync` (ou anel `io_uring` configurado com `IORING_OP_FSYNC`) grava o bloco completo de dados contíguos no meio persistente.

Com essa consolidação, a taxa de operações de sincronização em disco é reduzida de 10.000 IOPS aleatórios para apenas 200 IOPS sequenciais, elevando a durabilidade do drive de armazenamento e assegurando latências p99 inferiores a 10 ms.

### 4.5 Serialização Zero-Copy e Compressão Especializada

#### Por que evitar o Brotli no Hot Path

Embora o algoritmo Brotli atinja coeficientes de compressão elevados para arquivos estáticos na Web, ele impõe uma complexidade computacional desproporcional. A execução de compressão Brotli sob taxa de 10.000 requisições por segundo saturaria a capacidade total dos 4 núcleos da CPU apenas com a busca em janelas deslizantes e contextualização de árvores de Huffman, impedindo a execução do motor.

#### Serialização Interna Zero-Copy

O motor emprega `rkyv` (ou alternativamente `FlatBuffers`) para representação interna de mensagens. Ao contrário de formatos baseados em parse estrutural tradicional (como JSON ou Protobuf), o `rkyv` serializa os dados em um formato binário alinhado de forma idêntica à disposição de structs nativas da memória do Rust. O acesso a qualquer campo do payload consiste em um simples cálculo de deslocamento de ponteiro (*pointer offset*), sem alocações dinâmicas de memória ou instanciação de estruturas intermediárias.

#### LZ4 no Subsistema de WAL

O log de durabilidade local utiliza compressão LZ4 bloco a bloco (`lz4_flex`). O LZ4 executa operações de compressão a taxas que superam 1 GB/s por núcleo de processamento. Como a velocidade de compressão supera a taxa máxima de transferência sequencial contínua do barramento do SSD sob estresse de escrita, gravar os blocos de mensagens comprimidos com LZ4 consome menos tempo total de I/O do que gravar os dados binários puros e não comprimidos.

#### Zstandard (Zstd) com Dicionário Treinado (64 KB) para RCS

Mensagens unitárias no protocolo RCS Business Messaging possuem payloads JSON com tamanhos oscilando entre 300 e 800 bytes. Mecanismos clássicos de compressão (Gzip, Brotli, Zstd padrão) apresentam baixa eficiência ao processar fragmentos isolados desse tamanho, pois a tabela de frequência precisa ser construída a partir do próprio payload reduzido.

O sistema contorna essa limitação treinando previamente um dicionário Zstandard de 64 KB sobre uma massa de 50.000 mensagens RCS reais contendo a gramática estática do protocolo:

- Chaves recorrentes como `"contentMessage"`, `"richCard"`, `"standaloneCard"`, `"suggestions"`, `"suggestedAction"`, `"openUrl"`, `"targetUrl"`, `"media"` e cabeçalhos de contexto são indexados no dicionário estático.
- O dicionário reside de forma permanente nos caches da CPU em cada thread de trabalho.
- Ao serializar mensagens de envio para a rede, o compressor Zstd utiliza os símbolos pré-compilados do dicionário.

Essa técnica assegura coeficientes de compressão de 60% a 80% sobre mensagens curtas em tempos médios inferiores a 4 microssegundos, resultando em menor ocupação de largura de banda e empacotamento ideal nos quadros HTTP/2.

#### HTTP/2 HPACK

A camada de rede preserva conexões persistentes abertas utilizando HPACK (RFC 7541). As tabelas dinâmicas e estáticas indexam os cabeçalhos de controle HTTP/2 (`:method`, `:scheme`, `:path`, `authorization`, `content-type`), reduzindo o consumo de tráfego de metadados a poucos bytes por mensagem enviada.

## 5. Camada de Rede, Protocolos de Telecom e Resiliência

```text
+---------------------------------------------------------------------------------------------------+
|                                MOTOR DE MENSAGERIA RUST                                           |
|                                                                                                   |
|  +--------------------+       HTTP/2 Persistent Pool (HPACK + Zstd)     +----------------------+  |
|  |                    | ----------------------------------------------> |                      |  |
|  |     Worker Core    |                                                 |   RBM Mock Server    |  |
|  |   (Thread-per-     | <---------------------------------------------- |      (RCS/HTTP)      |  |
|  |      Core)         |        Webhooks assinados (HMAC-SHA512)         +----------------------+  |
|  |                    |                                                                           |
|  |                    |       TCP bind_transceiver (Sliding Window)     +----------------------+  |
|  |                    | ----------------------------------------------> |                      |  |
|  |                    |                    submit_sm                    |    SMPP Simulator    |  |
|  |                    | <---------------------------------------------- |     (SMS/Port 2775)  |  |
|  +--------------------+            deliver_sm (Recibos DLR)             +----------------------+  |
+---------------------------------------------------------------------------------------------------+
```

### 5.1 Protocolo RCS (Google RBM Contract)

A comunicação com a plataforma RCS adere às diretrizes do contrato Google RCS Business Messaging (RBM):

- **Canal de Saída Multiplexado:** O motor instancia um pool fixo de 16 a 32 conexões HTTP/2 de longa duração apontadas para o endpoint de mensagens. Múltiplos envios são emitidos simultaneamente através de *streams* HTTP/2 paralelos compartilhados no mesmo socket subjacente, eliminando por completo os custos de handshakes TCP e negociações criptográficas TLS a cada disparo.
- **Validação de Webhooks de Entrada:** A recepção de confirmações assíncronas (`DELIVERED`, `READ`) ocorre via endpoints HTTP dedicados. Cada requisição de entrada contém a assinatura no cabeçalho `X-Goog-Signature`. O motor valida essa integridade calculando o HMAC-SHA512 sobre o payload de bytes brutos em memória local, descartando imediatamente mensagens adulteradas antes de decodificar as estruturas de evento.

### 5.2 Protocolo SMS (SMPP 3.4 com Sliding Window)

O canal secundário de fallback implementa a versão nativa do protocolo de telecomunicações SMPP 3.4 (*Short Message Peer-to-Peer*):

- **Sessão TCP Persistente:** O cliente Rust conecta-se ao simulador de SMSC na porta 2775 e realiza o ciclo de autenticação binária no modo `bind_transceiver`, permitindo o envio de mensagens e a recepção de relatórios de entrega (DLR) sob a mesma conexão TCP duplexada.
- **Sliding Window Pipelining:** Diferente de integrações SMPP lentas baseadas em modelo parada-e-espera (*stop-and-wait*), o motor adota uma janela deslizante assíncrona. Centenas de PDUs (`submit_sm`) são despachadas na rede sem bloquear a thread à espera de retornos individuais.
- **Correlação de PDUs:** Cada comando é associado unicamente ao seu respectivo campo `sequence_number` (inteiro não-assinado de 32 bits). As respostas recebidas da central (`submit_sm_resp`) e os recibos de entrega dos terminais móveis (`deliver_sm`) são correlacionados ao identificador original em memória com busca instantânea.

### 5.3 Máquina de Estados Finita e Dead Letter Queue (DLQ)

A consistência da mensagem é gerenciada por uma Máquina de Estados Finita (FSM) linear e estrita, cujas transições permitidas são demonstradas abaixo:

```text
[QUEUED] ───> [SENT_RCS] ───> [DELIVERED_RCS] ───> [READ_RCS]
                  │
        (Timeout / Falha)
                  │
                  v
           [FALLBACK_SMS] ───> [SENT_SMS] ───> [DELIVERED_SMS]
                  │                  │
               (Falha)            (Falha)
                  │                  │
                  v                  v
              [FAILED] <─────────────+
```

A integridade do ciclo de vida é regida por regras de isolamento:

1. Uma vez atingido o estado `FALLBACK_SMS`, qualquer pacote de confirmação de entrega do canal RCS recebido tardiamente na borda é formalmente ignorado e descartado pela FSM, prevenindo cenários de duplicidade de cobrança ou reprocessamento conflitante.
2. Eventos que falharem definitivamente após o ciclo máximo de retentativas na entrega ou webhooks do cliente que retornarem erros 5xx/429 são encaminhados a uma *Dead Letter Queue* (DLQ) interna.
3. O subsistema de repassamento da DLQ opera com algoritmo de recuo exponencial (*Exponential Backoff*) acrescido de ruído aleatório (*Full Jitter*):

$$t_{\text{retry}} = \text{random}(0, \min(T_{\max}, T_{\text{base}} \times 2^{\text{tentativa}}))$$

Essa dispersão temporal elimina a concentração de ondas simultâneas de reprocessamento (*thundering herd problem*) contra os endpoints dos clientes externos.

## 6. Arquitetura de Bancos de Dados (OLTP vs. OLAP) e Relatórios em Milissegundos

### 6.1 Por que NoSQL Comum e PostgreSQL Puro Falham em Analytics de Alta Escala

Bancos orientados a documentos (MongoDB) ou baseados em linhas (PostgreSQL puro) são inadequados para gerar relatórios analíticos de alta vazão sobre hardware restrito:

- Uma consulta agregada comum (ex.: `SELECT canal, status, count(*) FROM logs WHERE data >= hoje GROUP BY canal, status`) sobre um banco baseado em linhas exige carregar páginas inteiras de dados do disco para a memória RAM. Campos não relevantes como payloads de mensagens, números de telefone, metadados e identificadores longos ocupam largura de banda de I/O do canal de dados de forma redundante.
- Sob carga de ingestão de 10.000 gravações por segundo, a manutenção e atualização de árvores B-Tree e índices secundários no PostgreSQL degrada rapidamente a vazão do banco, provocando explosão de I/O e bloat de tabela (*write amplification*).

### 6.2 Separação de Responsabilidades

| Camada / Tecnologia | Paradigma de Armazenamento | Volume / Taxa | Finalidade e Responsabilidade no Sistema |
| :--- | :--- | :--- | :--- |
| **Memória Local / Thread-Local** | Estruturas nativas de dados em RAM (Bloom Filter, Timing Wheel, DashMap) | 10.000+ ops/seg | Validação de unicidade e idempotência, cotas de Token Bucket, verificação de compatibilidade RCS e gerenciamento de timeouts temporários. |
| **PostgreSQL 16** | Relacional baseado em linhas (OLTP tradicional com conformidade ACID) | < 200 ops/seg | Armazenamento de dados cadastrais: clientes, contas de serviço, credenciais de autenticação (API Keys), campanhas, templates de mensagens e saldo de créditos. |
| **ClickHouse** | Colunar com ordenação por blocos (OLAP Vetorial) | 10.000+ eventos/seg (em lotes de agregação periódica) | Repositório imutável de telemetria histórica: logs de envio, confirmações de operadora, latências de trânsito, motivos de fallback e eventos analíticos. |

### 6.3 O Segredo para Relatórios Abaixo de 20 ms sobre 50 Milhões de Registros

A capacidade de executar consultas agregadas de grande volume em menos de 20 ms sobre um hardware de 4 núcleos decorre da combinação de três técnicas no ClickHouse:

#### Compressão Colunar Especializada e Varredura Seletiva

Ao processar um cálculo agregado, o ClickHouse lê do disco apenas as colunas estritamente declaradas na cláusula de consulta (como `canal` e `status`), dispensando o carregamento dos demais bytes do registro. Técnicas como LZ4/ZSTD colunar e codificação por diferença (DoubleDelta, Gorilla) reduzem o espaço ocupado em disco em até 95%, permitindo que dezenas de milhões de eventos ocupem poucas centenas de megabytes.

#### Materialized Views Incrementais

As consultas não varrem o conjunto bruto de eventos analíticos individuais armazenados na tabela de fatos. O motor configura *Materialized Views* estruturadas sob a família de mecanismos `SummingMergeTree` e `AggregatingMergeTree`:

- As agregações são processadas diretamente durante a inserção em lote na memória.
- Os dados são mantidos pré-agrupados por dimensões fixas: `(campanha_id, toStartOfMinute(timestamp), canal, status)`.
- Ao solicitar um relatório de desempenho sobre 50 milhões de mensagens transacionadas no mês, a consulta não calcula somatórios linha a linha: o banco varre apenas cerca de 40.000 registros pré-agregados, finalizando a execução vetorial em frações irrelevantes de tempo (< 20 ms).

#### Estruturas Probabilísticas Nativas

- **HyperLogLog (HLL):** O cômputo da métrica de destinatários únicos atingidos (`COUNT(DISTINCT telefone)`) é calculado via o tipo de dados `AggregateFunction(uniq, UInt64)`. Essa estrutura probabilística utiliza cerca de 12 KB de memória RAM por agregação, garantindo margens de erro relativas controladas (abaixo de 1%) sem a necessidade de manter tabelas de hash gigantescas em memória.
- **t-digest / Quantis:** O cálculo dos percentis de latência de entrega (p50, p95, p99, p99.9) é armazenado por meio de estruturas estatísticas mescláveis baseadas em t-digest (`quantileTDigestWeighted`). Dois blocos analíticos calculados separadamente por períodos de horas diferentes podem ser combinados matematicamente sem perda de precisão e sem recalcular a série temporal original.

## 7. Ambiente 100% Local, Simuladores e Celulares Virtuais

Toda a infraestrutura do ecossistema é projetada para execução isolada em ambiente local (bare-metal ou contêineres Docker), garantindo validações de engenharia sob condições reprodutíveis.

```text
+----------------------------------------------------------------------------------------------------+
|                                    NAVEGADOR / WEB UI (Next.js)                                    |
|                                                                                                    |
|    +-----------------------------+                           +--------------------------------+    |
|    |     CELULAR A (RCS / 5G)    |                           |      CELULAR B (SMS / 3G)      |    |
|    |   - Rich Cards interativos  |                           |   - Fallback de texto puro     |    |
|    |   - Botões de sugestão      |                           |   - [Desligar Dados Móveis]    |    |
|    |   - Dispara eventos READ    |                           |   - Exibe o timeout ao vivo    |    |
|    +-----------------------------+                           +--------------------------------+    |
|                   ^                                                           ^                    |
|                   |                       WebSocket                           |                    |
|                   +-----------------------------------------------------------+                    |
|                                                   |                                                |
+---------------------------------------------------|------------------------------------------------+
                                                    v
+----------------------------------------------------------------------------------------------------+
|                                AMBIENTE LOCAL / SIMULADORES EM RUST                                |
|                                                                                                    |
|            +-------------------------+                 +--------------------------+                |
|            |     RBM Mock Server     |                 |  SMPP 3.4 SMSC Simulator |                |
|            |  - Respostas JSON em RAM|                 |  - Porta TCP 2775        |                |
|            |  - Injeção de Falhas    |                 |  - Sliding Window DLR    |                |
|            +-------------------------+                 +--------------------------+                |
+----------------------------------------------------------------------------------------------------+
```

### 7.1 RBM Mock Server (em Rust)

Para permitir o teste de estresse de 10.000 requisições/s sem transferir o gargalo para os sistemas de simulação, o servidor que emula o Google RBM é integralmente escrito em Rust assíncrono:

- Emprega buffers estáticos JSON pré-construídos e compilação direta via HTTP/2, evitando que o simulador consuma mais de meio núcleo de CPU.
- Mantém em memória RAM uma tabela indexada de identificadores com status configurável: números homologados com RCS, números sem RCS e números offline.
- **Módulo de Injeção de Falhas (Chaos Engineering):** Expõe parâmetros em tempo de execução para introduzir latências artificiais calibradas, geração controlada de códigos de erro HTTP (ex.: `429 Too Many Requests`, `503 Service Unavailable`), interrupções abruptas de conexão TCP (`RST`) e entrega de confirmações (ACKs) de forma desordenada no tempo.
- Constrói e emite os webhooks de resposta assinados localmente com chave de integridade HMAC-SHA512.

### 7.2 SMPP 3.4 Simulator (em Rust)

- Emula o comportamento funcional de uma central SMSC de operadora móvel tradicional na porta TCP padrão 2775.
- Aceita centenas de comandos `submit_sm` simultâneos por meio de conexões multiplexadas por pipelining.
- Emite os respectivos recibos de rede `deliver_sm` contendo campos de telemetria móvel reais (`stat:DELIVRD`, timestamp do modem, identificadores de operadora), respeitando taxas de TPS e latências configuráveis.

### 7.3 Interface Web de Demonstração (Next.js + Tailwind CSS + WebSockets)

A interface gráfica de demonstração oferece visibilidade imediata das características arquiteturais do motor:

- **Celulares Virtuais Lado a Lado:**
  - **Celular A (RCS Ativo):** Exibe a renderização visual de mensagens ricas em formato Rich Card (títulos, descrições, imagens e botões de ação dinâmica). A interação do usuário clicando no cartão gera um evento de retorno que dispara o status `READ` de volta para o motor.
  - **Celular B (Ambiente de Teste com Degradação):** Possui um comutador de controle com o rótulo *"Desligar Dados Móveis"*. Uma vez desativada a conectividade de dados, o número passa a rejeitar silenciosamente o tráfego RCS no mock. A interface exibe em tempo real o esgotamento do ponteiro na Timing Wheel e a imediata entrega da mensagem convertida para SMS convencional através do pipeline SMPP, demonstrando visualmente o mecanismo de resiliência.
- **Dashboard de Observabilidade:**
  - Métricas atualizadas a cada segundo via WebSockets: vazão agregada instantânea (msg/s), percentual relativo de fallbacks ativados, inventário da DLQ e consumo de memória do core.
  - Plotagem de latência de cauda através da leitura direta de histogramas HDR (p50, p95, p99, p99.9).
  - Painel de consulta histórica em tempo real via chamadas diretas às tabelas agregadas do ClickHouse.

## 8. Stack Completa de Tecnologias e Crates Rust

| Camada do Sistema | Tecnologia / Algoritmo | Crates Rust / Ferramentas | Papel e Responsabilidade no Sistema |
| :--- | :--- | :--- | :--- |
| **Linguagem & Runtime** | Rust 2021 + `io_uring` | `monoio` ou `glommio` (Alt: `tokio` multi-thread pinado) | Execução concorrente baseada em I/O assíncrono ring-mapped e isolamento Thread-per-Core com CPU pinning. |
| **Rede HTTP/2 & WebSockets** | HTTP/2 multiplexado + WS | `hyper`, `h2`, `axum`, `tokio-tungstenite` | Ingestão de mensagens de alta vazão, despacho de requisições RBM via HTTP/2 persistente e streaming de métricas ao vivo. |
| **Protocolo Telecom SMS** | Protocolo Binário SMPP 3.4 | `rusmpp` ou parser binário zero-copy customizado | Conexão de baixa latência em modo `bind_transceiver` com sliding window pipelining para envio e recepção de recibos SMS. |
| **Concorrência & Memória** | Lock-Free Concurrency | `crossbeam-utils`, `std::sync::atomic`, `dashmap` | Prevenção de false sharing com `CachePadded`, cursores de Ring Buffer atômicos e tabelas em RAM de alta leitura para regras de negócio. |
| **Serialização & Compressão** | Zero-Copy + Zstandard | `rkyv` ou `flatbuffers`, `lz4_flex`, `zstd` | Manipulação binária direta de dados na memória RAM, compactação ultrarrápida no WAL e redução de payload RCS com dicionário de 64 KB. |
| **Idempotência & Métricas** | Filtros Probabilísticos & Criptografia | `uuid` (feature `v7`), `fastbloom`, `hmac`, `sha2`, `hdrhistogram` | Validação de unicidade em ~50 ns, ordenação temporal nativa, integridade de webhooks e medição rigorosa de latências de cauda sem perdas. |
| **Persistência OLTP & OLAP** | Híbrido Relacional + Colunar | `sqlx` (PostgreSQL 16), `clickhouse` (Driver nativo) | Gestão ACID de clientes e campanhas no Postgres; ingestão em lotes de 10k/s e relatórios em milissegundos no ClickHouse. |
| **Frontend & Carga** | Painel Reativo & Stress Test | Next.js, Tailwind CSS, Docker Compose, k6 / gerador em Rust | Interface gráfica com celulares virtuais e suíte de injeção contínua de carga sintética para validação da vazão alvo. |

## 9. Estrutura Sugerida do Monorepo e Docker Compose

O repositório é organizado no formato Cargo Workspace, isolando rigorosamente as responsabilidades de negócio e módulos reutilizáveis de baixo nível:

```text
messaging-engine/
├── Cargo.toml                   # Configuração unificada do Workspace Cargo
├── README.md                    # Documentação do projeto e instruções de execução
├── docker-compose.yml           # Orquestração do ecossistema local completo
├── crates/
│   ├── engine-core/             # Motor principal: ingestão, roteamento e FSM
│   ├── wal/                     # Write-Ahead Log append-only com Group Commit
│   ├── timing-wheel/            # Implementação lock-free da Hierarchical Timing Wheel
│   ├── smpp-client/             # Cliente SMPP 3.4 assíncrono com sliding window
│   ├── rbm-mock/                # Mock Server de alta capacidade do protocolo RBM
│   ├── smpp-mock/               # Simulador de central SMSC na porta 2775
│   └── loadgen/                 # Injetor nativo de carga sintética configurável
└── web-ui/                      # Aplicação frontend Next.js com celulares virtuais
```

### Arquitetura de Contêineres no Docker Compose

A orquestração do ambiente completo é controlada via `docker-compose.yml`:

- **`postgres`:** PostgreSQL 16 provisionado com parâmetros otimizados para dados cadastrais e credenciais de segurança.
- **`clickhouse`:** ClickHouse Server com portas nativa (`9000`) e HTTP (`8123`) expostas, carregando scripts DDL de inicialização com Materialized Views pré-configuradas.
- **`rbm-mock`:** O simulador do Google RBM compilado em binário de release isolado, operando com baixa ocupação de CPU.
- **`smpp-mock`:** O emulador da SMSC atendendo no socket TCP `2775`.
- **`motor-rust`:** O núcleo do motor executando o binário `engine-core` com pinning de CPU configurado e limites formais de memória declarados via `deploy.resources.limits.memory: 300M`.
- **`web-ui`:** Frontend Next.js servindo os painéis analíticos e o painel dos celulares virtuais.

## 10. Roadmap de Implementação em 4 Fases e Metas de Benchmark

### Fase 1: Núcleo Zero-Alloc e Benchmark Base

- **Escopo e Entregáveis:**
  - Implementação do Cargo Workspace e dos módulos `engine-core`, `wal` e `rbm-mock`.
  - Criação da pipeline de ingestão HTTP/2 com alocador otimizado e sharding por Ring Buffer.
  - Construção do mecanismo de WAL em disco com compressão contínua em blocos LZ4 e Group Commit de 5 ms.
  - Estruturação do RBM Mock Server em Rust sustentando conexões multiplexadas.
- **Métrica de Validação Técnica:**
  - Atingir e sustentar mais de 10.000 envios de mensagens RCS por segundo localmente, com consumo de CPU estável e latência p99 abaixo de 10 ms medida através da crate `hdrhistogram`.

### Fase 2: Inteligência de Mensageria e Fallback Determinístico

- **Escopo e Entregáveis:**
  - Implementação da *Hierarchical Timing Wheel* em memória com suporte a cancelamento em tempo $\mathcal{O}(1)$.
  - Integração do *Rotating Bloom Filter* e do algoritmo *Token Bucket* na camada de borda.
  - Construção do cliente assíncrono SMPP 3.4 com sliding window e do respectivo `smpp-mock` para o ciclo de fallback.
  - Módulo de testes de caos para simular desconexão, atraso proposital de pacotes e injeção de erros 5xx/429.
- **Métrica de Validação Técnica:**
  - Comprovar taxa estrita de 0,00% de duplicação de mensagens durante 100.000 transições induzidas de fallback de RCS para SMS sob saturação de carga contínua.

### Fase 3: Analytics em Escala (OLAP) e Persistência

- **Escopo e Entregáveis:**
  - Acoplamento do coletor de telemetria assíncrono em lote sem impacto no caminho crítico.
  - Modelagem do banco ClickHouse com engines `ReplacingMergeTree`, `AggregatingMergeTree` e Materialized Views.
  - Criação de agregadores probabilísticos com HyperLogLog para destinatários únicos e t-digest para percentis de tempo.
  - Configuração do banco PostgreSQL 16 para operações ACID de contas e cadastros.
- **Métrica de Validação Técnica:**
  - Ingestão contínua de um conjunto sintético de mais de 10 milhões de eventos históricos de teste e execução de queries de relatórios analíticos complexos com tempo de resposta estritamente inferior a 20 ms.

### Fase 4: Vitrine de Portfólio e Documentação de Arquitetura

- **Escopo e Entregáveis:**
  - Construção da interface visual de demonstração interativa em Next.js com Tailwind CSS.
  - Renderização visual dos dois celulares virtuais conectados via WebSockets ao barramento de eventos locais.
  - Adição do comutador de conectividade móvel para visualização prática do acionamento de timeout e chegada do SMS.
  - Orquestração global e reproduzível com inicialização automatizada através de um único comando: `docker compose up --build`.
  - Elaboração de documentação com gráficos detalhados de benchmark contendo curvas de latência (p50, p95, p99, p99.9), consumo medido de memória RSS e ocupação de núcleos de CPU para publicação no GitHub.
- **Métrica de Validação Técnica:**
  - Inicialização e operação completa em ambiente local sem qualquer erro de bootstrap ou concorrência, atendendo a todos os requisitos arquiteturais com consumo total do motor limitado a menos de 300 MB de memória residente.
