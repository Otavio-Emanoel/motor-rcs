# Arquitetura Completa e Decisões Técnicas — Motor RCS/SMS

Este documento consolida **todo o funcionamento atual**, o **fluxo ponta a ponta**, as **decisões de engenharia**, os **bancos de dados**, as **métricas** e os **benchmarks reais medidos** do `motor-rcs`.

- Especificação original de concepção: [TECH_STACK.md](TECH_STACK.md)
- Fluxograma PlantUML simplificado (compatível com `planttext.com`): [ARCHITECTURE.puml](ARCHITECTURE.puml)

---

## 1. Visão Geral do Monorepo

| Componente | Caminho | Responsabilidade |
| --- | --- | --- |
| `engine-core` | `crates/engine-core/` | Edge HTTP/2 + HTTP/1.1 + WebSocket, auth em RAM (`--require-auth`), workers *Thread-per-Core* com fila dupla de prioridade (`high_ring`/`low_ring`), FSM, tradutor RBM rico, decoder Cloud Pub/Sub base64, opt-out, roteador multi-tenant, billing pós-janela, dispatcher de callbacks com headers customizados, fallback multicanal, OAuth2 cacheado, shutdown gracioso (`SIGTERM`/`SIGINT`), cache OLTP (`DashMap`) e coletor ClickHouse. |
| `wal` | `crates/wal/` | Write-Ahead Log append-only com blocos comprimidos LZ4, *Group Commit* (`fdatasync`) e enfileiramento *zero-copy* via `Bytes`. |
| `timing-wheel` | `crates/timing-wheel/` | *Hierarchical Timing Wheel* thread-local $\mathcal{O}(1)$ em arena pré-alocada para timeout determinístico de fallback RCS → SMS. |
| `smpp-client` | `crates/smpp-client/` | Cliente binário SMPP 3.4 com *Sliding Window Pipelining* (`bind_transceiver`, `submit_sm`, recebimento de `deliver_sm` DLR). |
| `smpp-mock` | `crates/smpp-mock/` | Simulador de SMSC SMPP 3.4 local com delay configurável de DLR (`--dlr-delay-ms`). |
| `rbm-mock` | `crates/rbm-mock/` | Simulador HTTP/2 RBM com diretório em RAM, webhooks assinados com HMAC-SHA512, injeção de caos, `--use-404-for-no-rcs`, `--pubsub-envelope` (base64), `--click-rate`, `--ttl-revoke-rate`, `--read-rate`, `--reply-rate`, `--multi-reply-rate` e endpoints `/v1/brands`, `/v1/agents`, `/v1/capabilities`. |
| `loadgen` | `crates/loadgen/` | Gerador de carga HTTP/2 com `hdrhistogram`, suporte a `--total-messages`, `--num-phones`, `--batch-size` (NDJSON), `--api-key`, `--priority`, `--rich-card` e `--webhook-url`. |
| `web-ui` | `web-ui/` | Interface Next.js + Tailwind CSS com celulares virtuais ao vivo via `/ws` e consulta histórica no ClickHouse. |
| `deploy` | `deploy/` | DDLs do PostgreSQL 16 (`deploy/postgres/init.sql`), ClickHouse 24.8 (`deploy/clickhouse/`), scripts de benchmark OLAP e `Dockerfile.rust`. |

---

## 2. Fluxo Ponta a Ponta (Linear)

```mermaid
flowchart TD
    Start["1. Cliente envia HTTP/2<br/>POST /v1/messages ou /v1/messages/batch"] --> Edge["2. Edge valida<br/>Idempotency-Key + Rate Limit + Cache OLTP (DashMap)"]
    Edge --> BP{"Worker cheio?<br/>inflight >= 16.384"}
    BP -- "Sim" --> E503["503 Service Unavailable (Backpressure)"]
    BP -- "Nao" --> Route["3. Roteia por xxh3_64(MSISDN)<br/>para o Ring Buffer do Worker dono"]
    Route --> WAL["4. Worker grava no WAL em disco<br/>(LZ4 256 KB / 4000 recs + fdatasync)"]
    WAL --> Ack["5. Responde 202 Accepted ao cliente"]
    WAL --> RBM["6. Dispara HTTP/2 para Google RBM / rbm-mock"]
    RBM -- "202 Accepted" --> TW["7. Agenda timeout na TimingWheel O(1)"]
    RBM -- "422 NoRcs ou erro apos DLQ" --> FB["7b. Fallback automatico para SMS (SMPP 3.4)"]
    TW -- "Timeout expirou" --> FB
    FB --> DLR["deliver_sm (DLR) -> delivered_sms + evict FSM"]
    TW --> WH["8. Callback chega em POST /v1/webhooks/rbm<br/>(HMAC-SHA512 pre-keyed na stack + enqueued_at)"]
    WH -- "DELIVERED" --> Deliv["Cancela TimingWheel, marca delivered_rcs,<br/>grava hash em recent_delivered e evict FSM"]
    WH -- "READ" --> Read["Se na FSM ou recent_delivered: read_rcs<br/>Senao (pos-fallback): late_rcs_discarded"]
    WH -- "USER_MESSAGE" --> MO["Fast path zero-alloc: abre/renova janela 24h<br/>(HashMap u64 -> expires_at_ms)"]
```

Fora do *hot path* (assíncrono):
- **PostgreSQL 16:** recarrega `clients`, `api_keys`, `campaigns` e `credit_balances` para o `DashMap` a cada 10 s.
- **ClickHouse 24.8:** thread separada faz `INSERT ... FORMAT TabSeparated` em lotes (10.000 eventos ou 1 s) via canal bounded não-bloqueante (`try_send`).
- **Observabilidade:** `GET /metrics`, `GET /health` e `WebSocket /ws`.

---

## 3. Decisões Técnicas Detalhadas

### 3.1 Por que Rust + Shared-Nothing (*Thread-per-Core*)
- **Sem Garbage Collector:** evita pausas *stop-the-world* que destroem latências `p99`/`p99.9` quando há centenas de milhares de timers e sessões ativas em RAM.
- **Workers fixados por core (`core_affinity`):** `engine-core` detecta os cores disponíveis (`clamp(1, 4)` no auto-detect; sobrescrevível via `--workers`). Cada worker executa seu próprio runtime `tokio::runtime::Builder::new_current_thread()` + `LocalSet`, dono exclusivo de:
  - 1 shard do WAL (`worker_N.wal`) com 1 thread dedicada de I/O;
  - `fsm: HashMap<String, MessageEntry>`;
  - `conversations: HashMap<u64, u64>` (janelas conversacionais de 24h);
  - `recent_delivered_primary` / `secondary` (Bloom filters rotativos de 60 s);
  - `TimingWheel<String>`;
  - `DeadLetterQueue`;
  - `RbmClientPool` (8 conexões HTTP/2 persistentes por padrão);
  - `SmppClient` (TCP binário com *Sliding Window* 256).
- **Roteamento determinístico (`xxh3_64`):** `worker_id = xxh3_64(msisdn) % num_workers`. Envio, `DELIVERED`, `READ` e `USER_MESSAGE` do mesmo número sempre convergem para o mesmo worker, preservando ordem por destinatário sem locks globais.
- **Edge HTTP/2:** roda com `#[tokio::main(flavor = "multi_thread", worker_threads = 2)]` aceitando HTTP/2, HTTP/1.1 e upgrade WebSocket via `hyper_util::server::conn::auto`.

### 3.2 Ring Buffer Lock-Free e Alinhamento de Cache (64 bytes)
- Localizado em `crates/engine-core/src/ring.rs`.
- Cursores `head`/`tail` usam `#[repr(align(64))]` para impedir *false sharing* entre o core do edge e o core do worker.
- Capacidade padrão: `32.768` slots por worker (`--ring-capacity`).

### 3.3 Idempotência e Rate Limit na Borda
- **Idempotency-Key (`crates/engine-core/src/idempotency.rs`):** *Sharded Rotating Bloom Filter* (16 shards, `fastbloom`, FP `0,1%`, janela de 300 s, capacidade `500.000`) com desempate exato em `HashSet<u128>`. Retorna `409 Conflict` em duplicatas.
- **Rate Limit (`crates/engine-core/src/rate_limit.rs`):** *Token Bucket* `thread_local!` (burst `500.000`, taxa `500.000 TPS` default), sem I/O de rede e sem contenção entre threads.

### 3.4 Write-Ahead Log (WAL) com LZ4, Group Commit e `Bytes` Zero-Copy
- Localizado em `crates/wal/src/lib.rs`.
- **Evolução aplicada:** `WalCommand::Record` passou de `Vec<u8>` para `bytes::Bytes` (`enqueue_bytes`), eliminando 1 alocação de heap por mensagem.
- **Parâmetros atuais em `engine-core/src/main.rs`:**
  - `block_size`: `256 KB` (anteriormente `64 KB`)
  - `max_batch_records`: `4.000` (anteriormente `500`)
  - `flush_interval`: `5 ms`
  - `sync_on_flush`: `true` (`File::sync_data()` / `fdatasync` por lote)
- Compressão `lz4_flex` bloco a bloco (`MWAL` + 16 bytes de cabeçalho). Em testes reais de **10M mensagens**, o WAL ocupou apenas **98 MB** em disco (`50 MB + 49 MB`). Em **1M mensagens em batch**, ocupou apenas **5,6 MB**.

### 3.5 Ingestão em Batch (`POST /v1/messages/batch`)
- Aceita **NDJSON** (`application/x-ndjson`, 1 JSON por linha).
- Faz split *zero-copy* sobre o buffer recebido usando `body_bytes.slice_ref(line)`.
- Agrupa mensagens por `worker_id` e envia **um único comando `WorkerCommand::SendBatch { items, wal_ack }`** por worker — reduzindo drasticamente pushes no ring buffer, `notify_one()` e canais `oneshot`.
- Dentro do worker, `BatchAck` conta os commits restantes e dispara o `oneshot` quando todo o lote daquele shard é persistido no WAL.

### 3.6 Backpressure (`max_inflight_per_worker`)
- **Motivação real medida:** no primeiro teste de batch (`batch=32`), a ingestão + WAL atingiu **`16.904,89 TPS`**, mas o dispatch unitário para o RBM + webhooks em 2 vCPUs só drenava ~`6k–10k TPS`. Sem freio, a fila interna cresceu para **`2,36 GB` no `engine-core`** e **`1,85 GB` no `rbm-mock`** em 59 s.
- **Solução implementada:**
  - Cada worker atualiza `inflight: Arc<AtomicU64>` com o tamanho exato de `st.fsm.len()`.
  - `EngineState.max_inflight_per_worker = 16_384` (checado em `/v1/messages`, `/v1/messages/batch` e `/v1/demo/send`).
  - Quando atingido, retorna **`503 Service Unavailable`** imediatamente e incrementa `ring_full`, mantendo a RAM estável e **sem perder nenhuma mensagem já aceita**.
- **Resultado comprovado:** RSS do `engine-core` caiu de **`2.360,6 MB` → `289,7 MB` (`−87,7%`)**, mantendo **`10.086,94 TPS`** 100% drenados.

### 3.7 FSM Estrita, Timing Wheel e Eviction
- Localizados em `crates/engine-core/src/fsm.rs` e `crates/timing-wheel/src/lib.rs`.
- **Estados:** `Queued → SentRcs → DeliveredRcs | ReadRcs | FallbackSms → SentSms → DeliveredSms | Failed`.
- **Invariantes:**
  - Uma mensagem confirmada via RCS (`DeliveredRcs`/`ReadRcs`) **nunca** sofre fallback para SMS.
  - Um webhook RCS tardio que chegue após o fallback para SMS é **descartado** (`late_rcs_discarded`), evitando duplicações (`duplicate_deliveries: 0`).
- **Eviction para volume infinito:** mensagens não-demo são removidas da `fsm` assim que completam (`DELIVERED_RCS`, `READ_RCS` ou `trigger_fallback`).
- **Correção de ordenação no commit:** `metrics.accepted.fetch_add(1)` é executado **antes** de `wal_ack.send(Ok(()))`, garantindo que um `202 Accepted` já reflita imediatamente em `/metrics`.
- **Telemetria / Demo sem desperdício:** `TelemetryCollector::is_enabled()` e `DemoEventBus::has_subscribers()` evitam alocar `String`, calcular `xxh3_64` e clonar `msisdn` quando ClickHouse e WebSocket não estão ativos.

### 3.8 Validação HMAC-SHA512 Otimizada
- **`engine-core` (`crates/engine-core/src/fsm.rs`):**
  - `hex_decode_64` decodifica a assinatura hexadecimal direto em buffer fixo na stack (`[u8; 64]`), zero alocação de heap por webhook.
  - `make_hmac_template` pré-computa o estado ipad/opad da chave uma única vez no startup; cada webhook faz apenas `template.clone()` + `update` + `verify_slice` em tempo constante.
- **`rbm-mock` (`crates/rbm-mock/src/lib.rs`):**
  - Cache do `SocketAddr` resolvido (eliminou `tokio::net::lookup_host` em cada webhook).
  - Cache do template `HmacSha512` + lookup table hex direta (`hex_encode_64`, no lugar de `write!`).
  - `ChaosConfig` em `Arc<ChaosConfig>` (evita clonar `String`s por request).
  - `has_custom_numbers: AtomicBool` (pula `RwLock::read` em `numbers` quando vazio).
  - `Mutex` por slot no `webhook_pool` (remove lock global entre as 8 conexões HTTP/2).
  - Removido `tokio::time::sleep(1ms)` no caminho normal (`!is_late`), eliminando 1 timer Tokio por mensagem.

### 3.9 Janelas Conversacionais 24h e `READ` pós-eviction
- **Problema:** em cenários conversacionais (clientes respondendo `USER_MESSAGE`), guardar sessões abertas dentro da `fsm` de disparo bloquearia o fallback/backpressure e consumiria RAM demais. Além disso, como `DELIVERED` já remove o `msg_id` da `fsm`, um `READ` subsequente poderia ser confundido com webhook tardio.
- **Solução implementada (`crates/engine-core/src/worker.rs`):**
  1. **Fast path `USER_MESSAGE` zero-alloc:** `/v1/webhooks/rbm` valida HMAC, calcula `xxh3_64(msisdn)` uma única vez e empurra `WorkerCommand::UserMessage { msisdn_hash, enqueued_at }` direto no ring buffer (sem alocar `msg_id`).
  2. **Tabela separada de sessões 24h:** `conversations: HashMap<u64, u64>` (`msisdn_hash -> expires_at_ms`), com poda periódica de expirados a cada 10 s no tick do worker. Em **500.012 sessões ativas**, o RSS total do `engine-core` subiu apenas ~`103 MB` (`37,1 MB → 140,0 MB`).
  3. **Bloom filter rotativo `recent_delivered`:** ao concluir `DELIVERED_RCS`, o hash `xxh3_64(msg_id)` é inserido num par rotativo de `fastbloom::BloomFilter` (60 s, 250k itens, FP `0,1%`, memória constante). Quando chega `READ`:
     - Se ainda está na `fsm`: transição normal + `read_rcs` + eviction.
     - Se não está na `fsm`, mas está em `recent_delivered`: conta `read_rcs`.
     - Caso contrário (caiu em fallback SMS): descarta como `late_rcs_discarded`.

### 3.10 Métrica de Tempo na Fila de Callbacks (`CallbackQueueMetrics`)
- Estampa `enqueued_at = Instant::now()` no instante em que `/v1/webhooks/rbm` (ou `/v1/demo/read`) insere `RbmWebhook` ou `UserMessage` no ring buffer do worker.
- No pop pelo worker, registra `enqueued_at.elapsed().as_micros()` em:
  - Contadores lock-free (`AtomicU64`): `count`, `total_us`, `max_us` (100% dos callbacks).
  - `hdrhistogram::Histogram` amostrado 1 em 16 (`try_lock()`) para `p50`, `p95`, `p99`, `p99.9`.

### 3.11 Amostragem do Histograma de Ingestão e Build Nativo
- `latency_hist` do endpoint `/v1/messages` e `/v1/messages/batch` é amostrado 1 em 64 requests (`seq & 63 == 0`) com `try_lock()`, removendo contenção de lock no hot path.
- Binários de benchmark compilados com `RUSTFLAGS="-C target-cpu=native"` + perfil release (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`).

---

## 4. Bancos de Dados e Camada de Persistência

| Camada | Tecnologia | Papel | No Hot Path? |
| --- | --- | --- | --- |
| **Durabilidade de mensagens** | **WAL local (LZ4 + `fdatasync`)** | Log append-only sequencial por shard (`worker_N.wal`). | **Sim** (Group Commit 5 ms / 4.000 recs / 256 KB) |
| **OLTP (Controle)** | **PostgreSQL 16** | `clients`, `api_keys`, `campaigns`, `templates`, `credit_balances` (ACID + `CHECK (balance_units >= 0)`). | **Não** (lido de `DashMap` em RAM, refresh a cada 10 s) |
| **OLAP / Telemetria** | **ClickHouse 24.8** | Histórico de eventos, agregações e Materialized Views (`SummingMergeTree`). | **Não** (bulk TSV assíncrono em thread dedicada) |

### Sobre usar NoSQL (ex.: Cassandra / ScyllaDB)
- **Não vale trocar o PostgreSQL** para `clients`/`api_keys`/`credit_balances`: ele não está no hot path e precisa de ACID/constraints.
- **Onde NoSQL brilha aqui:** se o objetivo for persistir status/lookup pontual por `message_id` ou histórico de conversas por `msisdn` (e janelas 24h compartilhadas entre múltiplos nós):
  - **ScyllaDB** é a recomendação superior ao Apache Cassandra (compatível com CQL, escrito em C++ *Shard-per-Core*, sem GC JVM, muito menos RAM e p99 previsível).
  - **Dragonfly / Valkey (Redis)** é ideal para estado quente distribuído em RAM (sessões 24h, idempotência e rate limit multi-nó).
  - **ClickHouse** continua superior para analytics, compressão e agregações de dezenas de milhões de eventos.

> **Nota de execução dos stress-tests:** nos benchmarks locais na VPS (2 vCPUs, ~2–3 GB livres em disco), Postgres e ClickHouse ficaram **desligados** (`--database-url` e `--clickhouse-addr` omitidos) para isolar o desempenho do motor e evitar estouro de disco.

---

## 5. Endpoints e Métricas (`engine-core`)

| Método / Rota | Função |
| --- | --- |
| `POST /v1/messages` | Ingestão unitária JSON (`{"msisdn":"...","text":"..."}`). Suporta `Idempotency-Key`, `x-api-key` e `x-client-id`. |
| `POST /v1/messages/batch` | Ingestão em lote **NDJSON** zero-copy (`application/x-ndjson`), roteamento agrupado por worker shard. |
| `POST /v1/webhooks/rbm` | Recebimento de callbacks assinados com `X-Goog-Signature` (`HMAC-SHA512`): `DELIVERED`, `READ` e `USER_MESSAGE`. |
| `GET /health` | Healthcheck (`200 ok`). |
| `GET /metrics` | JSON com contadores em tempo real (incluindo `inbound_mo`, `conversation_*`, `callback_queue_*`, `rss_mb`). |
| `GET /ws` | Stream WebSocket ao vivo (métricas 1/s + eventos dos celulares virtuais `demo-*`). |
| `POST /v1/demo/*` | Endpoints auxiliares da Web UI (envio demo, simulação de leitura, troca de capability no `rbm-mock`). |

Campos principais de `GET /metrics`:
- **Envio & entrega:** `accepted`, `dispatched_rbm`, `delivered_rcs`, `read_rcs`, `fallback_sms`, `sent_sms`, `delivered_sms`, `late_rcs_discarded`.
- **Conversação:** `inbound_mo`, `conversation_sessions_opened`, `conversation_multi_turn`, `conversation_active`.
- **Fila de callbacks:** `callback_queue_samples`, `callback_queue_avg_ms`, `callback_queue_p50_ms`, `callback_queue_p95_ms`, `callback_queue_p99_ms`, `callback_queue_p999_ms`, `callback_queue_max_ms`.
- **Saúde & erros:** `hmac_invalid`, `dlq_enqueued`, `failed`, `duplicate_deliveries`, `rbm_errors`, `ring_full` (rejeições 503 de backpressure), `wal_errors`, `duplicate_idempotency`, `rate_limited`, `rss_mb`.

---

## 6. Benchmarks Reais Medidos (VPS 2 vCPUs, 7,7 GiB RAM)

> Todos os testes abaixo rodaram com `engine-core`, `rbm-mock`, `smpp-mock` e `loadgen` **disputando os mesmos 2 vCPUs**, com WAL síncrono (`fdatasync`) ligado e sem Postgres/ClickHouse.

### 6.1 Stress-Test de 10.000.000 de Mensagens (Baseline antes das otimizações)
- **Config:** `batch=1`, `16×8=128` streams, `pool=8`, `webhooks=1` (`DELIVERED`), `--rcs-timeout-ms=5000`, `10k` telefones.
- **Tempo total:** **`2.041,62 s` (`34 min 01,62 s`)**
- **Throughput médio:** **`4.898,07 TPS`** (~`5.780 TPS` nos primeiros 6 min sem fallback; ~`4.650 TPS` após fila de webhooks passar de 5 s).
- **Contabilidade exata:** `accepted: 10.000.000`, `dispatched_rbm: 10.000.000`, `delivered_rcs: 7.677.297` (`76,77%`), `fallback_sms: 2.322.703` (`23,23%`), `delivered_sms: 2.322.703`, `late_rcs_discarded: 2.322.703` (**`7.677.297 + 2.322.703 = 10.000.000`**).
- **Erros / duplicações:** `0` / `0`.
- **Latência:** `p50: 23,31 ms` | `p95: 48,22 ms` | `p99: 74,94 ms` | `p99.9: 129,66 ms` | `max: 1.101,82 ms`.
- **RSS final:** `engine-core: 63,35 MB` | `rbm-mock: 110,8 MB` | `smpp-mock: 4,2 MB`.
- **WAL final (10M registros):** **`98 MB`**.

### 6.2 Evolução das Otimizações (1M `batch=1`, 100% `DELIVERED`, 0 fallbacks)

| Versão | TPS | Tempo (1M) | p50 | p99 | p99.9 | máx. | RSS `engine` | RSS `rbm-mock` | WAL |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Baseline** *(100k cal / 1º 1M)* | `5.600` / `5.756` | `~179 s` | `21,12 ms` | `52,96 ms` | `84,67 ms` | `118,78 ms` | `37,9 MB` | `27,6 MB` | `9,7 MB` |
| **V1** *(stack HMAC + guard telemetry/demo)* | `5.895,13` | `169,63 s` | `20,43 ms` | `45,09 ms` | `62,08 ms` | `137,73 ms` | `35,61 MB` | `13,14 MB` | `9,2 MB` |
| **V2** *(WAL `Bytes` + 4000/256KB + pre-keyed HMAC + sem `sleep(1ms)` + hist 1/64 + `target-cpu=native`)* | **`5.979,10`** | **`167,25 s`** | **`20,37 ms`** | **`42,40 ms`** | **`54,78 ms`** | **`106,69 ms`** | **`37,12 MB`** | **`13,22 MB`** | **`9,2 MB`** |

### 6.3 Batch NDJSON (`batch=32`, `8×8=64`) — Efeito do Backpressure

| Teste | TPS | Aceitas / Despachadas | Entregues RCS / Fallback | `ring_full` (`503`) | RSS `engine` | RSS `rbm-mock` | p50 / p99 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1M sem backpressure** (`59,15 s`) | `16.904,89` *(ingestão)* | `1.000.000` / `634.274` | `18.202` / `559.040` | `0` | **`2.360,6 MB`** | **`1.845,6 MB`** | `97,3` / `389,4 ms` |
| **15 s com backpressure (`16.384/worker`)** | **`10.086,94`** *(100% drenado)* | **`152.251` / `152.251`** | **`150.940` / `42`** | `884.112` | **`289,7 MB` (`−87,7%`)** | **`323,6 MB` (`−82,5%`)** | **`58,3` / `289,3 ms`** |

*(WAL no teste de 1M em batch: **`5,6 MB`**.)*

### 6.4 1.000.000 de Mensagens Conversacionais (`1M` MSISDNs únicos)
- **Cenário:** `100% DELIVERED` + **`90% READ`** + **`50% USER_MESSAGE`** + **`25% multi-turn`** (2ª mensagem `USER_MESSAGE`).
- **Tempo total:** **`234,74 s` (`3 min 54,74 s`)** · drenagem final após loadgen: **`5 s`**.
- **Vazão:** **`4.259,95 TPS` outbound** · **`~11.286 webhooks/s`** (HMAC-SHA512) · **`~19.806 req HTTP/2/s`** totais nos 2 vCPUs.
- **Reconciliação exata:**
  - `delivered_rcs`: **`1.000.000`**
  - `read_rcs`: **`899.312`** (`89,93%`)
  - `inbound_mo`: **`750.075`** (`conversation_sessions_opened: 500.012`, `conversation_multi_turn: 250.063`, `conversation_active: 500.012`)
  - Soma = **`2.649.387`** (exatamente igual a `webhooks_sent` do `rbm-mock`!).
- **Erros / fallbacks / `late_rcs_discarded` / duplicações:** **`0` / `0` / `0` / `0`**.
- **Latência:** `p50: 21,68 ms` | `p95: 77,31 ms` | `p99: 121,34 ms` | `p99.9: 204,42 ms` | `max: 818,69 ms`.
- **RSS:** `engine-core: 140,04 MB` (com 500k sessões 24h ativas) | `rbm-mock: 227,5 MB`.
- **WAL:** **`9,0 MB`**.

### 6.5 Tempo na Fila Interna de Callbacks (`200k` Conversacional, `530.212` amostras)
- **Vazão durante a medição:** `4.292,49 TPS` outbound (`~11.380 callbacks/s`), `0` erros, `0` fallbacks, `RSS: 87,78 MB`.
- **`callback_queue_avg_ms`:** **`0,784 ms`**
- **`callback_queue_p50_ms`:** **`0,496 ms`**
- **`callback_queue_p95_ms`:** **`2,495 ms`**
- **`callback_queue_p99_ms`:** **`4,001 ms`**
- **`callback_queue_p999_ms`:** **`6,863 ms`**
- **`callback_queue_max_ms`:** **`12,538 ms`**

### 6.6 Outras Referências do README (Fases Anteriores)
- **WAL isolado (`bench_wal`, 100k registros + `sync_on_flush=true`):** `2.156.423 rec/s`, compressão `155,23x`.
- **ClickHouse 24.8 (10M eventos sintéticos):** ingestão em `35.385 ms`, query na Materialized View `SummingMergeTree` em `6,47 ms`.

---

## 7. Como Compilar e Executar

### Build nativo otimizado
```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release -p engine-core -p rbm-mock -p smpp-mock -p loadgen
```

### Testes unitários
```bash
cargo test -p wal -p rbm-mock -p engine-core -p loadgen
```

### Subir stack de benchmark local (sem Postgres/ClickHouse)
```bash
./target/release/rbm-mock --bind=127.0.0.1:18081 --webhook-target=127.0.0.1:18080 \
  --read-rate=0.90 --reply-rate=0.50 --multi-reply-rate=0.25 &
./target/release/smpp-mock --bind=127.0.0.1:2775 --dlr-delay-ms=5 &
./target/release/engine-core --bind=127.0.0.1:18080 \
  --rbm-addr=127.0.0.1:18081 --smpp-addr=127.0.0.1:2775 \
  --rbm-pool-size=8 --wal-dir=/tmp/motor-wal --rcs-timeout-ms=10000 &

./target/release/loadgen --target=127.0.0.1:18080 \
  --warmup-secs=0 --total-messages=1000000 --batch-size=1 \
  --connections=16 --streams-per-conn=8 --num-phones=1000000
```

### Stack completo com Docker Compose
```bash
docker compose up --build -d
```

---

## 8. Recursos de Produção Implementados

- **Autenticação obrigatória (`--require-auth`):** valida `X-Api-Key` ou `Authorization: Bearer <token>` no `OltpCache` em RAM (`DashMap`, zero SQL), checando se o cliente está ativo e retornando `401 Unauthorized` em caso de falha.
- **Fila dupla de prioridade por worker (`high_ring` / `low_ring`):** webhooks, cliques, TTL expirado, `USER_MESSAGE` e envios com `priority: "high"` / `X-Priority: high` sempre são drenados antes das campanhas e lotes normais.
- **Normalização BR e Opt-Out (`phone.rs`):** E.164 (`+55` + 9º dígito móvel), preservação de `0800` sem `+55` em ações `dial`, preservação de rótulos humanos (`is_phone_label`), `OptOutRegistry` lock-free e bloqueio automático (`422` no envio unitário, skip + contagem no batch) + palavras-chave (`pare`, `stop`, `sair`, `cancelar`, `descadastrar`).
- **Contrato RBM completo (`rbm_payload.rs`):** `text` (≤3.072), `media` (`http`/`https` + `forceRefresh`), `card` (`VERTICAL`/`HORIZONTAL`, `title` ≤200, `description` ≤2.000, `thumbnailImageAlignment` apenas horizontal), `carousel`, e os 6 tipos de botão (`reply`, `url`, `dial`, `location`, `event` descartado com warning se incompleto, `copy` estrito ≤1.024). Gera `postbackData` em base64 para rastreamento de cliques.
- **Decoder Cloud Pub/Sub base64 (`pubsub.rs`):** decodifica `message.data` + `attributes.type` (`event`, `server_event`, `message`), tratando `DELIVERED`, `READ`, `TTL_EXPIRATION_REVOKED`, `IS_TYPING`, `SUBSCRIBE`, `UNSUBSCRIBE`, `USER_MESSAGE` (texto, arquivo, localização, `REPLY`) e `CLICK`.
- **Callbacks de saída para clientes (`callback_dispatcher.rs`):** fila assíncrona bounded (`32.768`, `try_send`), pool de workers (`--callback-workers`), **envio real de todos os `webhook.headers` customizados** (filtrando headers hop-by-hop inseguros) e retry exponencial com *full jitter*.
- **Fallback multicanal (`fallback.rs`):** suporta `none` (evita loop), `sms` (SMPP 3.4), `whatsapp` e `email` (`--fallback-whatsapp-url`, `--fallback-email-url`).
- **Roteador conversacional multi-tenant (`conversation_router.rs`):** histórico limitado por MSISDN (`10` outbounds, máx. `200k` números) resolvendo o dono correto da resposta quando um mesmo `gw_id` de agente é compartilhado entre várias contas.
- **Billing pós-janela (`billing.rs`):** classificação `basic` / `single` / `session` (24h), status faturáveis (`SENT_RCS`, `DELIVERED_RCS`, `READ_RCS`, `CLICK`) e liquidação por regime (`prepaid`, `postpaid`, `invoiced`) sem debitar saldo de contas faturadas.
- **Gerenciador OAuth2 (`oauth.rs`):** carregamento exclusivo via variáveis de ambiente (`RBM_ACCESS_TOKEN`, `RBM_CREDENTIALS_FILE`, `RBM_CREDENTIALS_JSON`), cache de 1h com margem de renovação de 300s, override por agente e `invalidate_on_401`.
- **Crash recovery via WAL (`--wal-replay`):** framing `Pending`/`Completed` (`encode_pending` / `encode_completed`) + `WalReader::replay_pending()` recuperando mensagens inacabadas no boot.
- **Guarda de startup + shutdown gracioso:** valida `rcs_timeout_ms > 5`, `ring_capacity >= 64` e `max_inflight > 0` antes de abrir portas; trata `SIGINT` e `SIGTERM` draining conexões e sincronizando todos os shards de WAL.
- **Novos endpoints:** `GET /v1/billing/summary`, `GET/POST/DELETE /v1/optouts`, `GET /v1/agents`, `GET /v1/brands`.
- **Novos campos em `GET /metrics`:** `high_prio_processed`, `wal_replayed`, `clicks`, `optout_blocked`, `optout_auto`, `billing_basic`, `billing_single`, `billing_sessions`, `client_callbacks_enqueued`, `client_callbacks_delivered`, `client_callbacks_failed`, `fallback_whatsapp`, `fallback_email`.
- **Schemas atualizados:** `deploy/postgres/init.sql` (`brands`, `agents`, `optouts`, `billing_entries`, `client_callbacks`, `clients.billing_regime`) e `deploy/clickhouse/init.sql` (`billing_type`, `button_label`, `hourly_billing_rollup`, `mv_hourly_billing_rollup`).

### Benchmarks Pós-Otimização de Hot Path (VPS 2 vCPUs, 92/92 testes OK)

Otimizações aplicadas nesta rodada:
- Scanner single-pass `rbm_payload::scan_fast_message` (substitui 8 varreduras `windows()` por mensagem e remove alocação de `default_account` no fast path).
- Decode do header `X-Goog-Signature` direto na stack (`decode_hmac_signature_hex` + `verify_hmac_sha512_decoded`, zero alocação de `String` por webhook).
- Fast path Cloud Pub/Sub base64 em buffer de stack `[u8; 512]` no decoder (`pubsub.rs`) e serialização direta sem árvores `serde_json::Value` no `rbm-mock`.
- `RbmClientPool` lock-free (`RefCell` + `Cell`, já exclusivo de cada worker `current_thread`).
- `WorkerCommand::Click(Box<ClickCommand>)`, cache de `now_ms` no worker (100 ms), checagem de rotação do Bloom a cada 1.024 entregas e `inflight.store` uma vez por lote drenado.
- `ClientCallbackDispatcher` sem `Mutex` (single receiver + `Semaphore`).

| Cenário ao vivo | Antes | Depois | Destaques |
| --- | --- | --- | --- |
| **1. `batch=1` fast path (100k msgs)** | `5.011,70 TPS` (`p99: 58,05 ms`) | **`5.652,62 TPS` (`+12,8%`)** | `p50: 21,28 ms`, `p99: 47,23 ms` (`−18,6%`), `callback_queue_p50: 0,585 ms`, `RSS: 51,65 MB`, `0` erros |
| **2. `batch=32` + backpressure (15 s)** | `8.641,78 TPS` | **`8.135 TPS` drenados** (`122.030/122.030`) | `121.982` RCS + `48` SMS fallback, `0` duplicações, `callback_queue_p50: 1,231 ms`, `RSS: 352,44 MB` |
| **3. 200k conversacional + Click + Pub/Sub base64 + Billing** | `3.306,11 TPS` (`p99 cb: 4,295 ms`) | **`3.525,26 TPS` (`+6,6%`)** | `~10.405 wh/s`, `~17.456 req/s`, **`590.295` webhooks reconciliados 1:1**, `callback_queue_p50: 0,411 ms`, `p99: 3,971 ms`, `RSS: 124,83 MB` |
| **4. Rich card + `0800`/E.164 + Copy + callbacks HTTP reais (5k)** | — | **`1.856,46 TPS`** *(sink Python `8×4`)* | `5.000/5.000` `delivered_rcs`, **`5.000/5.000` `client_callbacks_delivered`**, sink: `{"received":5000,"x_trace_ok":5000}`, `RSS: 66,30 MB` |
| **5. Chaos `404` + `TTL_EXPIRATION_REVOKED` 20% (50k)** | — | **`5.278,07 TPS`** | `40.022` RCS + `9.978` SMS = **`50.000` exato**, `p99: 46,91 ms`, `0` duplicações, `0` `late_rcs_discarded` |
| **6. `--require-auth` + prioridade `high` + opt-out** | — | OK | Sem chave: `401`, opt-out manual/auto (`"pare"`): `422`, `high` auth: `202` (`high_prio_processed: 3`), `/v1/agents` e `/v1/brands` OK |
| **7. Crash recovery real (`SIGKILL` + `--wal-replay`)** | — | OK | `BEFORE_CRASH`: `5` accepted / `0` delivered → `AFTER_RECOVERY`: **`wal_replayed: 5`**, **`dispatched_rbm: 5`**, `callback_queue_p50: 0,006 ms` |

---

## 9. Auditoria de Produção Real (6 Testes & Checklist Go-Live)

### 9.1 Resultados da Bateria de Cenários Reais (VPS 2 vCPUs)

| Teste | Resultado | Diagnóstico |
| --- | --- | --- |
| **1. Latência WAN real (`100 ms` até o RBM, 15 s)** | **`5.231,99 TPS`** (`78.508/78.508` RCS, `0` erros, `p50: 22,58 ms`, `p99: 56,13 ms`, `RSS: 56,91 MB`) | **Aprovado.** O `202 Accepted` pós-WAL desacopla a borda da latência até o RBM. |
| **2. Throttling / queda RBM (`429=10%`, `503=5%`, 20k)** | `16.663` RCS + **`3.337` fallback SMS** (`0` erros, `0` duplicações) | **Bug encontrado:** `dlq_enqueued == rbm_errors == fallback_sms == 3.337` — a DLQ cai direto para fallback SMS em vez de tentar retry no RBM antes. |
| **3. Preempção de chat VIP `high` sob flood `batch=32`** | **`VIP_STATUSES={503: 46, 202: 4}`** (`92%` bloqueados) | **Bug encontrado:** `high_ring` prioriza na saída do worker, mas divide o mesmo teto `max_inflight_per_worker` com a campanha na entrada. |
| **4. Segurança & inputs malformados (`--require-auth`)** | **`11/11 PASS`** (`401` auth/HMAC, `400` JSON/base64, `422` `copy=1025`/`javascript:`, `409` idemp., `404`, `/health=200`) | **Aprovado.** `hmac_invalid: 1`, `duplicate_idempotency: 1`, zero panics. |
| **5. Webhook de cliente travando `8 s` vs hot path** | **10k normais a `4.029,14 TPS`**, `0` erros, `RSS: 49,00 MB` (`hang_hits: 8`) | **Parcial:** hot path **100% isolado**, mas 1 cliente lento ocupou todos os `8` slots globais do `Semaphore` de callbacks (*head-of-line blocking* entre clientes). |
| **6. Queda súbita (`SIGKILL`) do SMSC no meio do fallback** | `/health=ok`, mas **`delivered_sms` travou em `252` mesmo após restart** (`sent_sms: 774`) | **Bug crítico:** **522 SMS perdidos silenciosamente** — `SmppClient` não possui `enquire_link`, reconexão automática nem contagem de `sms_failed`. |

### 9.2 Checklist de Bloqueadores e Correções Prioritárias para Go-Live

1. **[Bloqueador] TLS/HTTPS (`rustls`/`tokio-rustls`):** `rbm_pool.rs` ainda usa HTTP/2 plaintext e `callback_dispatcher.rs` recusa `https://`.
2. **[Bloqueador] OAuth2 no fio:** conectar `OAuthTokenManager` ao header `Authorization: Bearer` em `RbmClientPool::dispatch` e implementar assinatura JWT RSA para service accounts.
3. **[Crítico] `SmppClient` resiliente:** adicionar heartbeat `enquire_link`, loop de reconexão com backoff em `crates/smpp-client/src/lib.rs`, métrica `sms_failed` e re-enfileiramento quando `submit_sm` falhar (sem incrementar `sent_sms` antes do envio real).
4. **[Crítico] Reserva de `inflight` para prioridade `high`:** bloquear tráfego `low`/campanha em ~`80%` de `max_inflight_per_worker`, reservando os `20%` finais exclusivamente para atendimento/chat prioritário.
5. **[Alto] Retry RBM na DLQ antes de fallback SMS:** em `429`/`503`, re-tentar o dispatch RBM com backoff antes de acionar fallback SMS (evita custo desnecessário em oscilações rápidas).
6. **[Alto] Isolamento por domínio no `ClientCallbackDispatcher`:** semáforo/circuit breaker por host de destino para que um webhook travado não bloqueie callbacks de outros clientes.
7. **[Médio] WAL com rotação/compactação e replay pós-`bind_listener`:** evita crescimento ilimitado em operação contínua e garante que 100% dos webhooks pós-crash cheguem com a porta HTTP já aberta.
8. **[Médio] Estado compartilhado multi-nó:** persistir/sincronizar `OptOutRegistry`, janelas de 24 h e `BillingTracker` (Postgres/Dragonfly/ScyllaDB) para escala horizontal com 2+ réplicas.

---

## 10. Próximos Passos Recomendados

1. **Corrigir os 3 bugs críticos da auditoria (Seção 9.2, itens 3, 4 e 5):** `SmppClient` com reconexão + `sms_failed`, reserva de `inflight` para `high_priority`, e retry RBM na DLQ em `429`/`503`.
2. **Habilitar TLS (`rustls`) + OAuth2 real:** destrava integração direta com endpoints HTTPS de produção.
3. **Escala de CPU:** todos os testes atuais foram limitados a **2 vCPUs** compartilhados entre `engine-core`, `rbm-mock`, `smpp-mock` e `loadgen`. Isolar os mocks/gerador e subir para 8–16 vCPUs (`--workers N`) multiplica o TPS quase linearmente.
4. **Edge + Worker no mesmo thread (`SO_REUSEPORT`):** colocar o listener HTTP/2 dentro de cada worker elimina a troca de contexto entre edge e worker.
5. **Disparar replay do WAL após `bind_listener`:** no Cenário 7, os 5 registros foram reenviados no boot antes da porta `18080` abrir, fazendo 2 webhooks iniciais do mock chegarem antes do accept (3/5 `delivered_rcs`). Disparar o replay só após o listener HTTP/2 estar ativo garante 5/5 imediatos.
6. **Persistência externa de sessões conversacionais 24h e callbacks:** em cluster multi-nó, apoiar `conversations` e `optouts` em **Dragonfly/Valkey** ou **ScyllaDB**.
7. **Integração na Web UI:** exibir `callback_queue_*`, `clicks`, `billing_*` e `optout_*` no painel Next.js.
