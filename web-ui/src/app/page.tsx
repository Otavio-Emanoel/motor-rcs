"use client";

import { useEffect, useMemo, useRef, useState } from "react";

interface LiveMetrics {
  tps: number;
  fallback_pct: number;
  dlq_size: number;
  rss_mb: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  p999_ms: number;
  accepted: number;
  delivered_rcs: number;
  read_rcs: number;
  fallback_sms: number;
  delivered_sms: number;
}

interface PhoneEvent {
  message_id: string;
  msisdn: string;
  channel: string;
  status: string;
  sms_text?: string;
  ts_ms: number;
}

interface ClickHouseHistory {
  counts: Array<{ channel: string; status: string; total: string | number }>;
  stats: Array<{
    channel: string;
    unique_recipients: string | number;
    percentiles_us: number[];
  }>;
}

const DEFAULT_METRICS: LiveMetrics = {
  tps: 0,
  fallback_pct: 0,
  dlq_size: 0,
  rss_mb: 0,
  p50_ms: 0,
  p95_ms: 0,
  p99_ms: 0,
  p999_ms: 0,
  accepted: 0,
  delivered_rcs: 0,
  read_rcs: 0,
  fallback_sms: 0,
  delivered_sms: 0,
};

export default function HomePage() {
  const [metrics, setMetrics] = useState<LiveMetrics>(DEFAULT_METRICS);
  const [wsConnected, setWsConnected] = useState(false);
  const [phoneAEvents, setPhoneAEvents] = useState<PhoneEvent[]>([]);
  const [phoneBEvents, setPhoneBEvents] = useState<PhoneEvent[]>([]);
  const [phoneBOnline, setPhoneBOnline] = useState(true);
  const [countdownMs, setCountdownMs] = useState<number | null>(null);
  const [history, setHistory] = useState<ClickHouseHistory | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [sending, setSending] = useState(false);
  const countdownTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const engineHttpBase = useMemo(() => {
    if (process.env.NEXT_PUBLIC_ENGINE_HTTP_URL) {
      return process.env.NEXT_PUBLIC_ENGINE_HTTP_URL;
    }
    if (typeof window !== "undefined") {
      return `http://${window.location.hostname}:18080`;
    }
    return "http://localhost:18080";
  }, []);

  const engineWsUrl = useMemo(() => {
    if (process.env.NEXT_PUBLIC_ENGINE_WS_URL) {
      return process.env.NEXT_PUBLIC_ENGINE_WS_URL;
    }
    if (typeof window !== "undefined") {
      return `ws://${window.location.hostname}:18080/ws`;
    }
    return "ws://localhost:18080/ws";
  }, []);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let unmounted = false;

    const connect = () => {
      if (unmounted) return;
      ws = new WebSocket(engineWsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        if (!unmounted) {
          reconnectTimer = setTimeout(connect, 1500);
        }
      };
      ws.onmessage = (evt) => {
        try {
          const data = JSON.parse(evt.data);
          if (data.type === "metrics") {
            setMetrics(data as LiveMetrics);
          } else if (data.type === "event") {
            const ev = data as PhoneEvent;
            if (ev.msisdn === "+5511999990001") {
              setPhoneAEvents((prev) => [ev, ...prev].slice(0, 12));
            } else if (ev.msisdn === "+5511999990002") {
              setPhoneBEvents((prev) => [ev, ...prev].slice(0, 12));
              if (ev.status === "FALLBACK_SMS" || ev.status === "DELIVERED_SMS") {
                if (countdownTimerRef.current) {
                  clearInterval(countdownTimerRef.current);
                  countdownTimerRef.current = null;
                }
                setCountdownMs(0);
              }
            }
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();
    return () => {
      unmounted = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (countdownTimerRef.current) clearInterval(countdownTimerRef.current);
      ws?.close();
    };
  }, [engineWsUrl]);

  const sendRichCard = async (msisdn: string) => {
    setSending(true);
    try {
      if (msisdn === "+5511999990002" && !phoneBOnline) {
        if (countdownTimerRef.current) clearInterval(countdownTimerRef.current);
        let remaining = 3000;
        setCountdownMs(remaining);
        countdownTimerRef.current = setInterval(() => {
          remaining = Math.max(0, remaining - 100);
          setCountdownMs(remaining);
          if (remaining === 0 && countdownTimerRef.current) {
            clearInterval(countdownTimerRef.current);
            countdownTimerRef.current = null;
          }
        }, 100);
      }

      await fetch(`${engineHttpBase}/v1/demo/send`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          msisdn,
          richCard: {
            title: "Oferta Relampago RCS",
            description: "50% OFF exclusivo via canal RCS Business Messaging!",
            button: "Resgatar Cupom",
          },
          text: "Oferta Relampago RCS: 50% OFF exclusivo! Resgate seu cupom.",
        }),
      });
    } finally {
      setSending(false);
    }
  };

  const sendBothTest = async () => {
    await Promise.all([
      sendRichCard("+5511999990001"),
      sendRichCard("+5511999990002"),
    ]);
  };

  const simulateReadPhoneA = async (messageId: string) => {
    await fetch(`${engineHttpBase}/v1/demo/read`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        messageId,
        msisdn: "+5511999990001",
      }),
    });
  };

  const togglePhoneBData = async () => {
    const nextOnline = !phoneBOnline;
    setPhoneBOnline(nextOnline);
    await fetch(`${engineHttpBase}/v1/demo/cellular-b`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ online: nextOnline }),
    });
  };

  const fetchClickHouseHistory = async () => {
    setLoadingHistory(true);
    try {
      const res = await fetch(`${engineHttpBase}/v1/analytics/history`);
      const json = (await res.json()) as ClickHouseHistory;
      setHistory(json);
    } finally {
      setLoadingHistory(false);
    }
  };

  const latestPhoneA = phoneAEvents[0];
  const latestPhoneB = phoneBEvents[0];
  const latestSmsB = phoneBEvents.find(
    (e) => e.status === "DELIVERED_SMS" || e.status === "SENT_SMS" || e.status === "FALLBACK_SMS"
  );

  return (
    <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
      {/* Header */}
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Motor de Mensageria RCS &amp; SMS
          </h1>
          <p className="text-sm text-slate-400">
            Rust Thread-per-Core • Ring Buffer Lock-Free • WAL LZ4 • Timing Wheel O(1) • ClickHouse OLAP
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-medium ${
              wsConnected
                ? "bg-emerald-950 text-emerald-300 border border-emerald-700"
                : "bg-rose-950 text-rose-300 border border-rose-700"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                wsConnected ? "bg-emerald-400 animate-pulse" : "bg-rose-400"
              }`}
            />
            {wsConnected ? "WebSocket Ao Vivo" : "Reconectando..."}
          </span>
          <button
            onClick={sendBothTest}
            disabled={sending}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
          >
            {sending ? "Disparando..." : "Disparar Rich Card (A + B)"}
          </button>
        </div>
      </header>

      {/* Live Metrics Cards */}
      <section className="mb-6 grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Vazao Instantanea</p>
          <p className="mt-1 text-2xl font-bold text-emerald-400">{metrics.tps.toLocaleString()} TPS</p>
          <p className="mt-1 text-xs text-slate-500">Total aceito: {metrics.accepted.toLocaleString()}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Fallback SMS</p>
          <p className="mt-1 text-2xl font-bold text-amber-400">{metrics.fallback_pct.toFixed(2)}%</p>
          <p className="mt-1 text-xs text-slate-500">
            SMS entregues: {metrics.delivered_sms.toLocaleString()}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Inventario DLQ</p>
          <p className="mt-1 text-2xl font-bold text-sky-400">{metrics.dlq_size}</p>
          <p className="mt-1 text-xs text-slate-500">
            RCS lidos: {metrics.read_rcs.toLocaleString()}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-400">Memoria RSS (Core)</p>
          <p className="mt-1 text-2xl font-bold text-purple-400">{metrics.rss_mb.toFixed(1)} MB</p>
          <p className="mt-1 text-xs text-slate-500">Limite container: 300 MB</p>
        </div>
      </section>

      {/* Virtual Phones Side by Side */}
      <section className="mb-6 grid gap-6 lg:grid-cols-2">
        {/* Celular A (RCS / 5G) */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-lg font-semibold text-white">Celular A (RCS / 5G)</h2>
              <p className="text-xs text-slate-400">MSISDN: +5511999990001 • Canal RCS Ativo</p>
            </div>
            <button
              onClick={() => sendRichCard("+5511999990001")}
              className="rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
            >
              Enviar para A
            </button>
          </div>

          <div className="mx-auto max-w-sm rounded-3xl border-4 border-slate-700 bg-slate-950 p-4 shadow-xl">
            <div className="mb-3 flex items-center justify-between text-[11px] text-slate-400">
              <span>5G • RCS Verificado</span>
              <span className="rounded bg-emerald-950 px-2 py-0.5 text-emerald-300">
                {latestPhoneA?.status ?? "AGUARDANDO"}
              </span>
            </div>

            {latestPhoneA ? (
              <div className="rounded-2xl border border-indigo-500/40 bg-slate-900 p-4">
                <div className="mb-2 h-24 rounded-xl bg-gradient-to-r from-indigo-600 to-purple-600 p-3 flex items-end">
                  <span className="text-sm font-bold text-white">Oferta Relampago RCS</span>
                </div>
                <p className="text-xs text-slate-300">
                  50% OFF exclusivo via canal RCS Business Messaging!
                </p>
                <div className="mt-3 flex gap-2">
                  <button
                    onClick={() => simulateReadPhoneA(latestPhoneA.message_id)}
                    className="flex-1 rounded-lg bg-indigo-600 py-2 text-xs font-semibold text-white hover:bg-indigo-500 cursor-pointer"
                  >
                    Resgatar Cupom (Enviar READ)
                  </button>
                </div>
                <p className="mt-2 text-[10px] text-slate-500">
                  ID: {latestPhoneA.message_id}
                </p>
              </div>
            ) : (
              <div className="rounded-2xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
                Clique em &quot;Enviar para A&quot; para receber o Rich Card RCS.
              </div>
            )}

            <div className="mt-3 max-h-24 overflow-y-auto space-y-1 text-[11px]">
              {phoneAEvents.map((ev, idx) => (
                <div key={`${ev.message_id}-${ev.status}-${idx}`} className="flex justify-between text-slate-400">
                  <span>{ev.channel} • {ev.status}</span>
                  <span className="text-slate-600">{ev.message_id}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Celular B (SMS / 3G Degradation) */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-semibold text-white">Celular B (SMS / Fallback)</h2>
              <p className="text-xs text-slate-400">MSISDN: +5511999990002 • Timing Wheel + SMPP</p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={togglePhoneBData}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold cursor-pointer ${
                  phoneBOnline
                    ? "bg-rose-600 text-white hover:bg-rose-500"
                    : "bg-emerald-600 text-white hover:bg-emerald-500"
                }`}
              >
                {phoneBOnline ? "Desligar Dados Moveis" : "Religar Dados Moveis"}
              </button>
              <button
                onClick={() => sendRichCard("+5511999990002")}
                className="rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
              >
                Enviar para B
              </button>
            </div>
          </div>

          <div className="mx-auto max-w-sm rounded-3xl border-4 border-slate-700 bg-slate-950 p-4 shadow-xl">
            <div className="mb-3 flex items-center justify-between text-[11px] text-slate-400">
              <span>{phoneBOnline ? "4G • Dados Ativos" : "Sem Dados • Somente SMS"}</span>
              <span
                className={`rounded px-2 py-0.5 ${
                  latestPhoneB?.status.includes("SMS")
                    ? "bg-amber-950 text-amber-300"
                    : "bg-slate-800 text-slate-300"
                }`}
              >
                {latestPhoneB?.status ?? "AGUARDANDO"}
              </span>
            </div>

            {!phoneBOnline && countdownMs !== null && countdownMs > 0 && (
              <div className="mb-3 rounded-lg border border-amber-700/50 bg-amber-950/40 p-2 text-center text-xs text-amber-300">
                Timing Wheel: fallback SMS em {(countdownMs / 1000).toFixed(1)}s...
              </div>
            )}

            {latestSmsB ? (
              <div className="rounded-2xl border border-amber-500/40 bg-slate-900 p-4">
                <span className="inline-block rounded bg-amber-950 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                  SMS FALLBACK (SMPP 3.4)
                </span>
                <p className="mt-2 text-sm text-slate-100">
                  {latestSmsB.sms_text || "Oferta Relampago RCS: 50% OFF exclusivo!"}
                </p>
                <p className="mt-2 text-[10px] text-slate-500">
                  Status: {latestSmsB.status} • ID: {latestSmsB.message_id}
                </p>
              </div>
            ) : (
              <div className="rounded-2xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
                Desligue os dados moveis e clique em &quot;Enviar para B&quot; para observar o timeout da Timing Wheel e o fallback SMPP.
              </div>
            )}

            <div className="mt-3 max-h-24 overflow-y-auto space-y-1 text-[11px]">
              {phoneBEvents.map((ev, idx) => (
                <div key={`${ev.message_id}-${ev.status}-${idx}`} className="flex justify-between text-slate-400">
                  <span>{ev.channel} • {ev.status}</span>
                  <span className="text-slate-600">{ev.message_id}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* HDR Latency & ClickHouse Historical Analytics */}
      <section className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
          <h3 className="mb-4 text-base font-semibold text-white">
            Histograma HDR de Latencia (Ingestao + WAL)
          </h3>
          <div className="grid grid-cols-4 gap-3 text-center">
            {[
              { label: "p50", val: metrics.p50_ms },
              { label: "p95", val: metrics.p95_ms },
              { label: "p99", val: metrics.p99_ms },
              { label: "p99.9", val: metrics.p999_ms },
            ].map((item) => (
              <div key={item.label} className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                <p className="text-xs text-slate-400">{item.label}</p>
                <p className="mt-1 text-lg font-bold text-cyan-400">{item.val.toFixed(2)} ms</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-base font-semibold text-white">
              Consulta Historica ClickHouse (Materialized Views)
            </h3>
            <button
              onClick={fetchClickHouseHistory}
              disabled={loadingHistory}
              className="rounded-md bg-cyan-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-600 disabled:opacity-50 cursor-pointer"
            >
              {loadingHistory ? "Consultando..." : "Consultar ClickHouse"}
            </button>
          </div>

          {history ? (
            <div className="space-y-3 text-xs">
              <div className="max-h-36 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-2">
                <table className="w-full text-left">
                  <thead className="text-slate-400">
                    <tr>
                      <th className="py-1">Canal</th>
                      <th className="py-1">Status</th>
                      <th className="py-1 text-right">Total</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.counts.map((row, idx) => (
                      <tr key={idx} className="border-t border-slate-900 text-slate-200">
                        <td className="py-1">{row.channel}</td>
                        <td className="py-1">{row.status}</td>
                        <td className="py-1 text-right font-mono">
                          {Number(row.total).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {history.stats.length > 0 && (
                <div className="flex flex-wrap gap-3 text-slate-300">
                  {history.stats.map((s, idx) => (
                    <span key={idx} className="rounded bg-slate-950 px-2 py-1 border border-slate-800">
                      {s.channel}: {Number(s.unique_recipients).toLocaleString()} unicos (HLL)
                    </span>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Clique em &quot;Consultar ClickHouse&quot; para ler as agregacoes em tempo real de{" "}
              <code>campaign_minute_counts</code> e <code>campaign_minute_stats</code>.
            </p>
          )}
        </div>
      </section>
    </main>
  );
}
