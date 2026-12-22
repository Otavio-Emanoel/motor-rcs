# Motor de Mensageria RCS e SMS de Alta Vazão em Rust

Motor de mensageria *Shared-Nothing* (*Thread-per-Core*) com ingestão HTTP/2, Write-Ahead Log (WAL) comprimido em blocos LZ4 com Group Commit, Hierarchical Timing Wheel $\mathcal{O}(1)$ para fallback determinístico RCS → SMS (SMPP 3.4), persistência OLTP (PostgreSQL 16), telemetria OLAP assíncrona (ClickHouse) e painel Web UI em Next.js com celulares virtuais ao vivo.

Especificação técnica completa em [docs/TECH_STACK.md](docs/TECH_STACK.md), arquitetura detalhada e benchmarks atualizados em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), e fluxograma em [docs/ARCHITECTURE.puml](docs/ARCHITECTURE.puml).

## Recursos de Produção

- **Fila dupla de prioridade por worker** (`high_ring` para callbacks/MO/cliques/prioridade alta, `low_ring` para campanhas/batch).
- **Ingestão em lote NDJSON** (`POST /v1/messages/batch`) com **backpressure** (`--max-inflight`, `503` protegendo RAM).
- **Contrato RBM completo:** `text`, `media`, `card`, `carousel`, 6 tipos de botão (`reply`, `url`, `dial` com `0800`/E.164, `location`, `event`, `copy` ≤1.024), `postbackData` em base64 e decoder Cloud Pub/Sub base64.
- **Autenticação opcional em RAM (`--require-auth`), opt-out automático (`"pare"`), roteamento conversacional multi-tenant, callbacks de saída com headers customizados, fallback multicanal (`none`/`sms`/`whatsapp`/`email`), billing pós-janela (`basic`/`single`/`session`), OAuth2 cacheado, replay do WAL (`--wal-replay`) e shutdown gracioso (`SIGTERM`/`SIGINT`).**

## Arquitetura do Monorepo

- `crates/wal`: Write-Ahead Log append-only com blocos de 64 KB, compressão `lz4_flex` e Group Commit (`5 ms` ou `500` registros).
- `crates/timing-wheel`: Hierarchical Timing Wheel thread-local (Nível 0: 10×100 ms, Nível 1: 60×1 s) com inserção e cancelamento $\mathcal{O}(1)$ em arena pré-alocada.
- `crates/smpp-client` & `crates/smpp-mock`: Cliente e simulador de SMSC no protocolo binário SMPP 3.4 (`bind_transceiver`, Sliding Window Pipelining, `submit_sm`, `deliver_sm` DLR).
- `crates/rbm-mock`: Simulador HTTP/2 do Google RBM com diretório em RAM, webhooks `DELIVERED`/`READ` assinados com `HMAC-SHA512` (`X-Goog-Signature`) e injeção de falhas (Chaos Engineering).
- `crates/engine-core`: Núcleo do motor com roteamento `xxhash-rust` (`xxh3_64`), Ring Buffers lock-free alinhados em 64 bytes (`#[repr(align(64))]`), Rotating Bloom Filter (`Idempotency-Key` UUIDv7), Token Bucket thread-local, FSM estrita, DLQ com Exponential Backoff + Full Jitter, cache OLTP (`sqlx` + `DashMap`), coletor ClickHouse não-bloqueante e WebSocket `/ws`.
- `crates/loadgen`: Gerador de carga HTTP/2 com `hdrhistogram` (`p50`, `p95`, `p99`, `p99.9`).
- `web-ui/`: Interface Next.js + Tailwind CSS com Celular A (RCS/5G), Celular B (Fallback SMS), métricas ao vivo via WebSocket e consulta histórica no ClickHouse.

## Execução com Docker Compose

Suba todo o ecossistema (6 serviços: `postgres`, `clickhouse`, `rbm-mock`, `smpp-mock`, `motor-rust` limitado a `300M` de RAM, e `web-ui`) com um único comando:

```bash
docker compose up --build -d
```

Verifique o status dos contêineres:

```bash
docker compose ps
```

### Endpoints Principais

- **Web UI (Celulares Virtuais + Observabilidade):** `http://localhost:3000`
- **Motor HTTP/2 & WebSocket (`engine-core`):** `http://localhost:18080` (`ws://localhost:18080/ws`, `/metrics`, `/health`)
- **RBM Mock Server:** `http://localhost:18081`
- **SMPP 3.4 Simulator:** `localhost:2775`
- **PostgreSQL 16:** `localhost:5432` (`motor` / `motor_password`, db `motor_rcs`)
- **ClickHouse:** `http://localhost:8123` (HTTP) e `localhost:9000` (Native)

## Benchmarks Reais Medidos

Medições executadas diretamente na VPS de validação (**Linux `7.3.0-1004-gcp`**, **2 vCPUs**, **7,7 GiB RAM**, binários `--release` com `LTO=fat` e `taskset -c 0-3`):

### Fase 1 — Núcleo Zero-Alloc & WAL
- **WAL Sequencial (`bench_wal`, 100.000 registros com `sync_on_flush = true`):**
  - Vazão: **`2.156.423 registros/s`** (`195,37 MB/s` raw)
  - Compressão LZ4: **`155,23x`** (`200` blocos / `200` fsyncs em `46,37 ms`)
- **Ingestão HTTP/2 + WAL + Dispatch RBM (`loadgen` 16×8 = 128 streams):**
  - Throughput sustentado: **`11.796,73 TPS`** (`0` erros, `139.750` aceitas e despachadas)
  - Latência: `p50: 10,671 ms` | `p95: 16,991 ms` | `p99: 20,223 ms` | `p99.9: 25,055 ms`
  - Consumo de memória RSS (`engine-core`): **`14,2 MB`** (`14.548 KB`)

### Fase 2 — Caos e 100.000+ Transições de Fallback Determinístico
- **Cenário (`smpp-mock` + `rbm-mock` com 100% de ACKs atrasados em `400 ms > 200 ms` timeout):**
  - Mensagens processadas: **`120.723`** (`0` erros)
  - Transições de fallback RCS → SMS: **`120.723`** (`delivered_sms: 120.723`)
  - Webhooks tardios RCS descartados pela FSM: **`105.533`** (`delivered_rcs: 0`)
  - Duplicações de entrega: **`0` (`0,00%`)**
  - Consumo de memória RSS (`engine-core`): **`91,6 MB`** (`93.752 KB`)

### Fase 3 — Analytics OLAP (ClickHouse 10M Eventos) + OLTP (Postgres 16)
- **Ingestão sintética no ClickHouse:** `10.000.000` de eventos em `35.385 ms` (10 lotes × 1M)
- **Consulta agregada na Materialized View (`SummingMergeTree`):** **`6,47 ms`** (`2.880` linhas lidas, `< 20 ms`) | Janela 1h: **`12,01 ms`**
- **Ponta a ponta com Postgres + ClickHouse + `loadgen`:** `5.226,29 TPS`, `0` erros, `100%` dos eventos persistidos no ClickHouse (`52.570` `QUEUED`), RSS de **`84,2 MB`** (`86.216 KB`).
