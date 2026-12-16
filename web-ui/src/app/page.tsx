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
              setPhoneAEvents((prev) => [ev, ...prev].slice(0, 8));
            } else if (ev.msisdn === "+5511999990002") {
              setPhoneBEvents((prev) => [ev, ...prev].slice(0, 8));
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
    <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      {/* Masthead Editorial Risograph */}
      <header className="riso-card mb-8 p-6 relative">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="mb-2 flex items-center gap-2 font-mono text-xs uppercase tracking-widest">
              <span className="bg-[#1A1917] px-2 py-0.5 text-[#F5F1E6]">EDIÇÃO // FASE 04</span>
              <span className="border border-[#1A1917] bg-[#FFD12A] px-2 py-0.5 font-bold">
                RUST THREAD-PER-CORE
              </span>
            </div>
            <h1 className="text-3xl font-black uppercase tracking-tight sm:text-4xl">
              MOTOR RCS <span className="text-[#0052CC] mix-blend-multiply">&amp;</span>{" "}
              <span className="text-[#FF4D2E] mix-blend-multiply">SMS FALLBACK</span>
            </h1>
            <p className="mt-1 font-mono text-xs text-stone-600">
              WAL LZ4 • TIMING WHEEL O(1) • SMPP 3.4 • POSTGRES 16 • CLICKHOUSE OLAP
            </p>
          </div>

          <div className="flex flex-col items-end gap-3">
            <div className="flex items-center gap-2 border-2 border-[#1A1917] bg-[#FAF7EF] px-3 py-1 font-mono text-xs font-bold">
              <span
                className={`h-2.5 w-2.5 rounded-full border border-[#1A1917] ${
                  wsConnected ? "bg-[#008A5C]" : "bg-[#FF4D2E]"
                }`}
              />
              {wsConnected ? "WS CONECTADO" : "RECONECTANDO..."}
            </div>
            <button
              onClick={sendBothTest}
              disabled={sending}
              className="riso-btn bg-[#0052CC] px-5 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-white disabled:opacity-50 cursor-pointer"
            >
              {sending ? "ENVIANDO..." : "▶ DISPARAR TESTE (A + B)"}
            </button>
          </div>
        </div>
      </header>

      {/* Section 01: Live Telemetry */}
      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between font-mono text-xs font-bold uppercase tracking-widest">
          <span>01 // TELEMETRIA EM TEMPO REAL</span>
          <span className="text-stone-600">STREAMING 1.0s</span>
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <div className="riso-card p-4">
            <p className="font-mono text-[11px] font-bold uppercase text-stone-600">Vazão</p>
            <p className="mt-1 font-mono text-3xl font-black text-[#008A5C]">
              {metrics.tps.toLocaleString()}
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-600">
              TPS • Total: {metrics.accepted.toLocaleString()}
            </p>
          </div>
          <div className="riso-card p-4">
            <p className="font-mono text-[11px] font-bold uppercase text-stone-600">Fallback SMS</p>
            <p className="mt-1 font-mono text-3xl font-black text-[#FF4D2E]">
              {metrics.fallback_pct.toFixed(1)}%
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-600">
              SMS entregues: {metrics.delivered_sms.toLocaleString()}
            </p>
          </div>
          <div className="riso-card p-4">
            <p className="font-mono text-[11px] font-bold uppercase text-stone-600">Fila DLQ</p>
            <p className="mt-1 font-mono text-3xl font-black text-[#0052CC]">
              {metrics.dlq_size}
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-600">
              RCS lidos: {metrics.read_rcs.toLocaleString()}
            </p>
          </div>
          <div className="riso-card p-4">
            <p className="font-mono text-[11px] font-bold uppercase text-stone-600">Memória RSS</p>
            <p className="mt-1 font-mono text-3xl font-black text-[#1A1917]">
              {metrics.rss_mb.toFixed(1)}
              <span className="ml-1 text-base font-bold">MB</span>
            </p>
            <p className="mt-1 font-mono text-[11px] text-stone-600">Teto container: 300 MB</p>
          </div>
        </div>
      </section>

      {/* Section 02: Virtual Devices */}
      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between font-mono text-xs font-bold uppercase tracking-widest">
          <span>02 // SIMULADOR DE DISPOSITIVOS</span>
          <span className="text-stone-600">CELULAR A (RCS) VS CELULAR B (FALLBACK SMS)</span>
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          {/* Celular A */}
          <div className="riso-card-blue p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#1A1917] pb-3">
              <div>
                <span className="inline-block bg-[#0052CC] px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                  CANAL PRIMÁRIO • 5G RCS
                </span>
                <h2 className="mt-1 text-xl font-black uppercase">Celular A</h2>
                <p className="font-mono text-xs text-stone-600">+55 11 99999-0001</p>
              </div>
              <button
                onClick={() => sendRichCard("+5511999990001")}
                className="riso-btn bg-[#FFD12A] px-3 py-1.5 font-mono text-xs font-bold uppercase cursor-pointer"
              >
                + Enviar RCS
              </button>
            </div>

            <div className="riso-halftone-blue border-2 border-[#1A1917] p-4">
              <div className="mb-3 flex items-center justify-between font-mono text-[11px] font-bold">
                <span>STATUS ATUAL</span>
                <span className="border border-[#1A1917] bg-[#FAF7EF] px-2 py-0.5 text-[#0052CC]">
                  {latestPhoneA?.status ?? "AGUARDANDO"}
                </span>
              </div>

              {latestPhoneA ? (
                <div className="border-2 border-[#1A1917] bg-[#FAF7EF] p-4 shadow-[3px_3px_0_#1A1917]">
                  <div className="mb-2 border-2 border-[#1A1917] bg-[#0052CC] p-3 text-white">
                    <p className="font-mono text-[10px] uppercase opacity-80">RICH CARD VERIFICADO</p>
                    <p className="text-base font-black uppercase">Oferta Relâmpago RCS</p>
                  </div>
                  <p className="text-sm font-medium">
                    50% OFF exclusivo via canal RCS Business Messaging!
                  </p>
                  <button
                    onClick={() => simulateReadPhoneA(latestPhoneA.message_id)}
                    className="riso-btn mt-3 w-full bg-[#008A5C] py-2 font-mono text-xs font-bold uppercase text-white cursor-pointer"
                  >
                    ✓ Resgatar Cupom (Disparar READ)
                  </button>
                  <p className="mt-2 font-mono text-[10px] text-stone-600">
                    MSG_ID: {latestPhoneA.message_id}
                  </p>
                </div>
              ) : (
                <div className="border-2 border-dashed border-[#1A1917] bg-[#FAF7EF]/80 p-8 text-center font-mono text-xs text-stone-600">
                  Clique em &quot;+ Enviar RCS&quot; para receber o Rich Card.
                </div>
              )}

              {phoneAEvents.length > 0 && (
                <div className="mt-3 border-t-2 border-[#1A1917] pt-2 font-mono text-[11px] space-y-1">
                  {phoneAEvents.slice(0, 4).map((ev, idx) => (
                    <div key={`${ev.message_id}-${ev.status}-${idx}`} className="flex justify-between">
                      <span className="font-bold">{ev.status}</span>
                      <span className="text-stone-600">{ev.message_id}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Celular B */}
          <div className="riso-card-orange p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b-2 border-[#1A1917] pb-3">
              <div>
                <span className="inline-block bg-[#FF4D2E] px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                  DEGRADAÇÃO • SMPP 3.4
                </span>
                <h2 className="mt-1 text-xl font-black uppercase">Celular B</h2>
                <p className="font-mono text-xs text-stone-600">+55 11 99999-0002</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  onClick={togglePhoneBData}
                  className={`riso-btn px-3 py-1.5 font-mono text-xs font-bold uppercase cursor-pointer ${
                    phoneBOnline
                      ? "bg-[#FF4D2E] text-white"
                      : "bg-[#008A5C] text-white"
                  }`}
                >
                  {phoneBOnline ? "Desligar Dados Móveis" : "Religar Dados"}
                </button>
                <button
                  onClick={() => sendRichCard("+5511999990002")}
                  className="riso-btn bg-[#FFD12A] px-3 py-1.5 font-mono text-xs font-bold uppercase cursor-pointer"
                >
                  + Enviar
                </button>
              </div>
            </div>

            <div className="riso-halftone-orange border-2 border-[#1A1917] p-4">
              <div className="mb-3 flex items-center justify-between font-mono text-[11px] font-bold">
                <span>{phoneBOnline ? "REDE: 4G ATIVO" : "REDE: DADOS OFFLINE"}</span>
                <span className="border border-[#1A1917] bg-[#FAF7EF] px-2 py-0.5 text-[#FF4D2E]">
                  {latestPhoneB?.status ?? "AGUARDANDO"}
                </span>
              </div>

              {!phoneBOnline && countdownMs !== null && countdownMs > 0 && (
                <div className="mb-3 border-2 border-[#1A1917] bg-[#FFD12A] p-2 text-center font-mono text-xs font-bold">
                  ⏱ TIMING WHEEL: FALLBACK SMS EM {(countdownMs / 1000).toFixed(1)}s
                </div>
              )}

              {latestSmsB ? (
                <div className="border-2 border-[#1A1917] bg-[#FAF7EF] p-4 shadow-[3px_3px_0_#1A1917]">
                  <span className="inline-block border border-[#1A1917] bg-[#FF4D2E] px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-white">
                    SMS TEXTO PURO (SMPP)
                  </span>
                  <p className="mt-2 font-mono text-sm font-bold">
                    {latestSmsB.sms_text || "Oferta Relampago RCS: 50% OFF exclusivo!"}
                  </p>
                  <p className="mt-2 font-mono text-[10px] text-stone-600">
                    STATUS: {latestSmsB.status} • ID: {latestSmsB.message_id}
                  </p>
                </div>
              ) : (
                <div className="border-2 border-dashed border-[#1A1917] bg-[#FAF7EF]/80 p-8 text-center font-mono text-xs text-stone-600">
                  Desligue os dados móveis e clique em &quot;+ Enviar&quot; para acionar o timeout da Timing Wheel e o fallback SMS.
                </div>
              )}

              {phoneBEvents.length > 0 && (
                <div className="mt-3 border-t-2 border-[#1A1917] pt-2 font-mono text-[11px] space-y-1">
                  {phoneBEvents.slice(0, 4).map((ev, idx) => (
                    <div key={`${ev.message_id}-${ev.status}-${idx}`} className="flex justify-between">
                      <span className="font-bold">{ev.status}</span>
                      <span className="text-stone-600">{ev.message_id}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Section 03: HDR & ClickHouse */}
      <section className="grid gap-6 lg:grid-cols-2">
        <div className="riso-card p-5">
          <p className="mb-3 font-mono text-xs font-bold uppercase tracking-widest">
            03 // LATÊNCIA HDR (INGESTÃO + WAL)
          </p>
          <div className="grid grid-cols-4 gap-2 text-center">
            {[
              { label: "p50", val: metrics.p50_ms },
              { label: "p95", val: metrics.p95_ms },
              { label: "p99", val: metrics.p99_ms },
              { label: "p99.9", val: metrics.p999_ms },
            ].map((item) => (
              <div key={item.label} className="border-2 border-[#1A1917] bg-[#EDE7D6] p-3">
                <p className="font-mono text-[11px] font-bold uppercase text-stone-600">
                  {item.label}
                </p>
                <p className="mt-1 font-mono text-lg font-black">
                  {item.val.toFixed(2)}
                  <span className="ml-0.5 text-[11px]">ms</span>
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="riso-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <p className="font-mono text-xs font-bold uppercase tracking-widest">
              04 // CLICKHOUSE OLAP
            </p>
            <button
              onClick={fetchClickHouseHistory}
              disabled={loadingHistory}
              className="riso-btn bg-[#1A1917] px-3 py-1.5 font-mono text-xs font-bold uppercase text-[#F5F1E6] disabled:opacity-50 cursor-pointer"
            >
              {loadingHistory ? "CONSULTANDO..." : "CONSULTAR MVs"}
            </button>
          </div>

          {history ? (
            <div className="space-y-3 font-mono text-xs">
              <div className="max-h-36 overflow-y-auto border-2 border-[#1A1917] bg-[#FAF7EF]">
                <table className="w-full text-left">
                  <thead className="border-b-2 border-[#1A1917] bg-[#EDE7D6]">
                    <tr>
                      <th className="px-2 py-1">CANAL</th>
                      <th className="px-2 py-1">STATUS</th>
                      <th className="px-2 py-1 text-right">TOTAL</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.counts.map((row, idx) => (
                      <tr key={idx} className="border-t border-stone-300">
                        <td className="px-2 py-1 font-bold">{row.channel}</td>
                        <td className="px-2 py-1">{row.status}</td>
                        <td className="px-2 py-1 text-right font-bold">
                          {Number(row.total).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {history.stats.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {history.stats.map((s, idx) => (
                    <span
                      key={idx}
                      className="border border-[#1A1917] bg-[#FFD12A] px-2 py-0.5 text-[11px] font-bold"
                    >
                      {s.channel}: {Number(s.unique_recipients).toLocaleString()} únicos (HLL)
                    </span>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="font-mono text-xs text-stone-600">
              Clique em &quot;CONSULTAR MVs&quot; para ler as agregações pré-computadas de{" "}
              <span className="font-bold">campaign_minute_counts</span> e{" "}
              <span className="font-bold">campaign_minute_stats</span>.
            </p>
          )}
        </div>
      </section>
    </main>
  );
}
