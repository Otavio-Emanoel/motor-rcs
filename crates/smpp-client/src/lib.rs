//! Asynchronous SMPP 3.4 client with Sliding Window Pipelining,
//! strict `1..=0x7FFF_FFFF` sequence numbers, generation-guarded reconnects,
//! high-priority control channel, `enquire_link` liveness detection,
//! `ESME_RMSGQFUL` DLR backpressure, bounded submit timeout + RAII pending cleanup,
//! and best-effort `unbind` on shutdown.

pub mod pdu;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::pdu::{
    decode_sm_fields, encode_bind_transceiver, encode_pdu_into, encode_submit_sm_advanced,
    read_cstr, read_pdu, write_pdu, CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP,
    CMD_DELIVER_SM, CMD_DELIVER_SM_RESP, CMD_ENQUIRE_LINK, CMD_ENQUIRE_LINK_RESP, CMD_SUBMIT_SM,
    CMD_SUBMIT_SM_RESP, CMD_UNBIND, ESME_RMSGQFUL, ESME_ROK,
};

const CONNECT_BIND_TIMEOUT: Duration = Duration::from_secs(5);
const SUBMIT_SM_TIMEOUT: Duration = Duration::from_secs(10);
const ENQUIRE_LINK_INTERVAL: Duration = Duration::from_secs(30);
const ENQUIRE_LINK_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT_BASE_DELAY: Duration = Duration::from_millis(250);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(5);

/// Maximum valid SMPP 3.4 sequence_number (`0x7FFF_FFFF`).
pub const MAX_SMPP_SEQUENCE: u32 = 0x7FFF_FFFF;

/// Atomically allocates the next valid SMPP 3.4 sequence number strictly within `1..=0x7FFF_FFFF`.
#[inline]
pub fn next_sequence_number(atom: &AtomicU32) -> u32 {
    loop {
        let cur = atom.load(Ordering::Relaxed);
        let next = if cur == 0 || cur >= MAX_SMPP_SEQUENCE {
            1
        } else {
            cur + 1
        };
        if atom
            .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return next;
        }
        std::hint::spin_loop();
    }
}

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Delivery Receipt (DLR) received via `deliver_sm`.
#[derive(Debug, Clone)]
pub struct DeliveryReceipt {
    pub source: String,
    pub destination: String,
    pub text: String,
}

/// Response from `submit_sm_resp`.
#[derive(Debug, Clone)]
pub struct SubmitSmResp {
    pub sequence_number: u32,
    pub status: u32,
    pub message_id: String,
}

#[derive(Clone)]
struct SessionChannels {
    data_tx: mpsc::Sender<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Vec<u8>>,
}

struct SmppSession {
    channels: Arc<Mutex<Option<SessionChannels>>>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>>,
    connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    last_rx_ms: Arc<AtomicU64>,
    next_seq: Arc<AtomicU32>,
    disconnected: Arc<Notify>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl SmppSession {
    fn teardown_if_current(&self, expected_gen: u64) {
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        self.connected.store(false, Ordering::Release);
        *self.channels.lock().unwrap() = None;
        self.pending.lock().unwrap().clear();
        self.disconnected.notify_waiters();
    }

    fn abort_session_tasks(&self) {
        let mut tasks = self.tasks.lock().unwrap();
        for h in tasks.drain(..) {
            h.abort();
        }
    }
}

struct PendingGuard<'a> {
    pending: &'a Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>,
    seq: u32,
    armed: bool,
}

impl<'a> PendingGuard<'a> {
    fn new(pending: &'a Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>, seq: u32) -> Self {
        Self {
            pending,
            seq,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pending.lock().unwrap().remove(&self.seq);
        }
    }
}

/// Asynchronous SMPP 3.4 transceiver client with Sliding Window Pipelining,
/// keepalive liveness checks, and generation-guarded automatic reconnect.
pub struct SmppClient {
    session: Arc<SmppSession>,
    window: Arc<Semaphore>,
}

impl Drop for SmppClient {
    fn drop(&mut self) {
        // Send best-effort SMPP unbind PDU on the priority control channel before tearing down.
        let unbind_tx = self
            .session
            .channels
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.ctrl_tx.clone());
        if let Some(ctrl_tx) = unbind_tx {
            let seq = next_sequence_number(&self.session.next_seq);
            let mut buf = BytesMut::with_capacity(16);
            encode_pdu_into(&mut buf, CMD_UNBIND, ESME_ROK, seq, &[]);
            let _ = ctrl_tx.try_send(buf.to_vec());
        }
        self.session.shutdown.store(true, Ordering::Release);
        self.session.connected.store(false, Ordering::Release);
        *self.session.channels.lock().unwrap() = None;
        self.session.pending.lock().unwrap().clear();
        self.session.abort_session_tasks();
        self.session.disconnected.notify_waiters();
    }
}

struct BoundTransport {
    reader: tokio::net::tcp::OwnedReadHalf,
    writer: tokio::net::tcp::OwnedWriteHalf,
    data_tx: mpsc::Sender<Vec<u8>>,
    data_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Vec<u8>>,
}

async fn open_and_bind(
    addr: SocketAddr,
    system_id: &str,
    password: &str,
    window_size: usize,
) -> anyhow::Result<BoundTransport> {
    let mut stream = tokio::time::timeout(CONNECT_BIND_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow::anyhow!("SMPP TCP connect timed out for {addr}"))??;
    stream.set_nodelay(true)?;

    let bind_body = encode_bind_transceiver(system_id, password, "RCS_FALLBACK");
    tokio::time::timeout(
        CONNECT_BIND_TIMEOUT,
        write_pdu(&mut stream, CMD_BIND_TRANSCEIVER, ESME_ROK, 1, &bind_body),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SMPP bind_transceiver write timed out"))??;

    let resp = tokio::time::timeout(CONNECT_BIND_TIMEOUT, read_pdu(&mut stream))
        .await
        .map_err(|_| anyhow::anyhow!("SMPP bind_transceiver_resp timed out"))??;
    if resp.command_id != CMD_BIND_TRANSCEIVER_RESP || resp.command_status != ESME_ROK {
        anyhow::bail!(
            "SMPP bind_transceiver failed: cmd={:#x} status={:#x}",
            resp.command_id,
            resp.command_status
        );
    }

    let (reader, writer) = stream.into_split();
    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(window_size.max(64) * 2);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(256);
    Ok(BoundTransport {
        reader,
        writer,
        data_tx,
        data_rx,
        ctrl_tx,
        ctrl_rx,
    })
}

fn spawn_session_tasks(
    session: &Arc<SmppSession>,
    dlr_tx: mpsc::Sender<DeliveryReceipt>,
    transport: BoundTransport,
) {
    // Bump generation and abort any stale session tasks to prevent ABA clobbering.
    let my_gen = session.generation.fetch_add(1, Ordering::AcqRel) + 1;
    session.abort_session_tasks();

    let BoundTransport {
        mut reader,
        mut writer,
        data_tx,
        mut data_rx,
        ctrl_tx,
        mut ctrl_rx,
    } = transport;

    *session.channels.lock().unwrap() = Some(SessionChannels {
        data_tx,
        ctrl_tx: ctrl_tx.clone(),
    });
    session.last_rx_ms.store(now_epoch_ms(), Ordering::Release);
    session.connected.store(true, Ordering::Release);

    // Writer task prioritizes control PDUs (deliver_sm_resp, enquire_link_resp, unbind) over data.
    let session_writer = Arc::clone(session);
    let writer_handle = tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                maybe_ctrl = ctrl_rx.recv() => maybe_ctrl,
                maybe_data = data_rx.recv() => maybe_data,
            };
            let Some(frame) = next_frame else {
                break;
            };
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
        session_writer.teardown_if_current(my_gen);
    });

    // Reader task correlates submit_sm_resp, applies DLR backpressure, and updates liveness timestamp.
    let session_reader = Arc::clone(session);
    let ctrl_reader = ctrl_tx.clone();
    let reader_handle = tokio::spawn(async move {
        loop {
            let pdu = match read_pdu(&mut reader).await {
                Ok(p) => p,
                Err(_) => break,
            };
            session_reader
                .last_rx_ms
                .store(now_epoch_ms(), Ordering::Release);

            match pdu.command_id {
                CMD_SUBMIT_SM_RESP => {
                    let mut off = 0;
                    let message_id = read_cstr(&pdu.body, &mut off).unwrap_or_default();
                    if let Some(waiter) = session_reader
                        .pending
                        .lock()
                        .unwrap()
                        .remove(&pdu.sequence_number)
                    {
                        let _ = waiter.send(SubmitSmResp {
                            sequence_number: pdu.sequence_number,
                            status: pdu.command_status,
                            message_id,
                        });
                    }
                }
                CMD_DELIVER_SM => {
                    let resp_status =
                        if let Some((source, destination, msg)) = decode_sm_fields(&pdu.body) {
                            let dlr = DeliveryReceipt {
                                source,
                                destination,
                                text: String::from_utf8_lossy(&msg).into_owned(),
                            };
                            match dlr_tx.try_send(dlr) {
                                Ok(()) => ESME_ROK,
                                Err(mpsc::error::TrySendError::Full(_)) => ESME_RMSGQFUL,
                                Err(mpsc::error::TrySendError::Closed(_)) => ESME_RMSGQFUL,
                            }
                        } else {
                            ESME_ROK
                        };
                    let mut resp_buf = BytesMut::with_capacity(17);
                    encode_pdu_into(
                        &mut resp_buf,
                        CMD_DELIVER_SM_RESP,
                        resp_status,
                        pdu.sequence_number,
                        &[0u8],
                    );
                    let _ = ctrl_reader.try_send(resp_buf.to_vec());
                }
                CMD_ENQUIRE_LINK => {
                    let mut resp_buf = BytesMut::with_capacity(16);
                    encode_pdu_into(
                        &mut resp_buf,
                        CMD_ENQUIRE_LINK_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &[],
                    );
                    let _ = ctrl_reader.try_send(resp_buf.to_vec());
                }
                CMD_ENQUIRE_LINK_RESP => {}
                CMD_UNBIND => {
                    let mut resp_buf = BytesMut::with_capacity(16);
                    encode_pdu_into(
                        &mut resp_buf,
                        crate::pdu::CMD_UNBIND_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &[],
                    );
                    let _ = ctrl_reader.try_send(resp_buf.to_vec());
                    break;
                }
                _ => {}
            }
        }

        session_reader.teardown_if_current(my_gen);
    });

    // Periodic enquire_link keepalive with response liveness verification.
    let session_ka = Arc::clone(session);
    let ctrl_ka = ctrl_tx;
    let ka_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(ENQUIRE_LINK_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            if session_ka.shutdown.load(Ordering::Acquire)
                || session_ka.generation.load(Ordering::Acquire) != my_gen
                || !session_ka.connected.load(Ordering::Acquire)
            {
                break;
            }
            let sent_at_ms = now_epoch_ms();
            let seq = next_sequence_number(&session_ka.next_seq);
            let mut buf = BytesMut::with_capacity(16);
            encode_pdu_into(&mut buf, CMD_ENQUIRE_LINK, ESME_ROK, seq, &[]);
            if ctrl_ka.try_send(buf.to_vec()).is_err() {
                session_ka.teardown_if_current(my_gen);
                break;
            }

            tokio::time::sleep(ENQUIRE_LINK_TIMEOUT).await;
            if session_ka.shutdown.load(Ordering::Acquire)
                || session_ka.generation.load(Ordering::Acquire) != my_gen
            {
                break;
            }
            if session_ka.last_rx_ms.load(Ordering::Acquire) < sent_at_ms {
                tracing::warn!("SMPP enquire_link timed out without peer response; tearing down session");
                session_ka.teardown_if_current(my_gen);
                break;
            }
        }
    });

    let mut tasks = session.tasks.lock().unwrap();
    tasks.push(writer_handle);
    tasks.push(reader_handle);
    tasks.push(ka_handle);
}

fn spawn_reconnect_supervisor(
    session: Arc<SmppSession>,
    dlr_tx: mpsc::Sender<DeliveryReceipt>,
    addr: SocketAddr,
    system_id: String,
    password: String,
    window_size: usize,
    start_disconnected: bool,
) {
    tokio::spawn(async move {
        let mut first_immediate = start_disconnected;
        loop {
            if !first_immediate {
                session.disconnected.notified().await;
            }
            first_immediate = false;
            if session.shutdown.load(Ordering::Acquire) {
                break;
            }
            if session.connected.load(Ordering::Acquire) {
                continue;
            }
            let mut delay = RECONNECT_BASE_DELAY;
            while !session.shutdown.load(Ordering::Acquire) {
                tracing::warn!(%addr, delay_ms = delay.as_millis() as u64, "SMPP disconnected; reconnecting");
                tokio::time::sleep(delay).await;
                if session.shutdown.load(Ordering::Acquire) {
                    break;
                }
                match open_and_bind(addr, &system_id, &password, window_size).await {
                    Ok(transport) => {
                        spawn_session_tasks(&session, dlr_tx.clone(), transport);
                        tracing::info!(%addr, "SMPP reconnected and bound");
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(%addr, error = %err, "SMPP reconnect attempt failed");
                        delay = (delay * 2).min(RECONNECT_MAX_DELAY);
                    }
                }
            }
        }
    });
}

impl SmppClient {
    /// Connects to `addr`, performs `bind_transceiver`, starts keepalive +
    /// auto-reconnect supervision, and returns the client alongside a receiver
    /// for incoming `deliver_sm` DLRs. Fails if initial bind fails.
    pub async fn connect(
        addr: SocketAddr,
        system_id: &str,
        password: &str,
        window_size: usize,
    ) -> anyhow::Result<(Self, mpsc::Receiver<DeliveryReceipt>)> {
        let transport = open_and_bind(addr, system_id, password, window_size).await?;

        let (dlr_tx, dlr_rx) = mpsc::channel::<DeliveryReceipt>(window_size.max(64) * 2);
        let session = Arc::new(SmppSession {
            channels: Arc::new(Mutex::new(None)),
            pending: Arc::new(Mutex::new(HashMap::with_capacity(window_size))),
            connected: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            next_seq: Arc::new(AtomicU32::new(1)),
            disconnected: Arc::new(Notify::new()),
            tasks: Arc::new(Mutex::new(Vec::new())),
        });

        spawn_session_tasks(&session, dlr_tx.clone(), transport);
        spawn_reconnect_supervisor(
            Arc::clone(&session),
            dlr_tx,
            addr,
            system_id.to_string(),
            password.to_string(),
            window_size,
            false,
        );

        Ok((
            Self {
                session,
                window: Arc::new(Semaphore::new(window_size.max(1))),
            },
            dlr_rx,
        ))
    }

    /// Starts an auto-reconnecting SMPP client that attempts an initial bind immediately
    /// but keeps the reconnect supervisor active even if the SMSC is unreachable at startup.
    pub async fn start_lazy(
        addr: SocketAddr,
        system_id: &str,
        password: &str,
        window_size: usize,
    ) -> (Self, mpsc::Receiver<DeliveryReceipt>) {
        let (dlr_tx, dlr_rx) = mpsc::channel::<DeliveryReceipt>(window_size.max(64) * 2);
        let session = Arc::new(SmppSession {
            channels: Arc::new(Mutex::new(None)),
            pending: Arc::new(Mutex::new(HashMap::with_capacity(window_size))),
            connected: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            next_seq: Arc::new(AtomicU32::new(1)),
            disconnected: Arc::new(Notify::new()),
            tasks: Arc::new(Mutex::new(Vec::new())),
        });

        let start_disconnected = match open_and_bind(addr, system_id, password, window_size).await {
            Ok(transport) => {
                spawn_session_tasks(&session, dlr_tx.clone(), transport);
                false
            }
            Err(err) => {
                tracing::warn!(%addr, error = %err, "initial SMPP bind failed; reconnect supervisor active");
                true
            }
        };

        spawn_reconnect_supervisor(
            Arc::clone(&session),
            dlr_tx,
            addr,
            system_id.to_string(),
            password.to_string(),
            window_size,
            start_disconnected,
        );

        (
            Self {
                session,
                window: Arc::new(Semaphore::new(window_size.max(1))),
            },
            dlr_rx,
        )
    }

    /// Returns `true` when the underlying SMPP transceiver session is bound and healthy.
    #[inline]
    pub fn is_connected(&self) -> bool {
        self.session.connected.load(Ordering::Acquire)
    }

    /// Sends a standard GSM-7 `submit_sm` PDU using the sliding window and awaits
    /// its correlated `submit_sm_resp`.
    pub async fn submit_sm(
        &self,
        source: &str,
        destination: &str,
        text: &[u8],
    ) -> anyhow::Result<SubmitSmResp> {
        self.submit_sm_advanced(source, destination, 0x00, 0x00, text, None)
            .await
    }

    /// Sends a `submit_sm` PDU with explicit `esm_class`, `data_coding`, and optional
    /// SMPP SAR TLVs `(ref_num, total_segments, segment_seqnum)` under a 10s response timeout.
    pub async fn submit_sm_advanced(
        &self,
        source: &str,
        destination: &str,
        esm_class: u8,
        data_coding: u8,
        short_message: &[u8],
        sar: Option<(u16, u8, u8)>,
    ) -> anyhow::Result<SubmitSmResp> {
        if !self.is_connected() {
            anyhow::bail!("SMPP session disconnected");
        }
        let _permit = self.window.acquire().await?;
        let data_tx = {
            let guard = self.session.channels.lock().unwrap();
            guard.as_ref().map(|c| c.data_tx.clone())
        }
        .ok_or_else(|| anyhow::anyhow!("SMPP session disconnected"))?;

        let seq = next_sequence_number(&self.session.next_seq);
        let body = encode_submit_sm_advanced(
            source,
            destination,
            esm_class,
            data_coding,
            short_message,
            sar,
        );
        let mut frame = BytesMut::with_capacity(16 + body.len());
        encode_pdu_into(&mut frame, CMD_SUBMIT_SM, ESME_ROK, seq, &body);

        let (resp_tx, resp_rx) = oneshot::channel();
        self.session.pending.lock().unwrap().insert(seq, resp_tx);
        let mut pending_guard = PendingGuard::new(&self.session.pending, seq);

        if data_tx.send(frame.to_vec()).await.is_err() {
            anyhow::bail!("SMPP writer channel closed");
        }

        let resp = tokio::time::timeout(SUBMIT_SM_TIMEOUT, resp_rx)
            .await
            .map_err(|_| anyhow::anyhow!("SMPP submit_sm_resp timed out for seq={seq}"))??;
        pending_guard.disarm();
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::pdu::*;
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn sequence_number_wraps_strictly_within_smpp_34_range() {
        let seq = AtomicU32::new(MAX_SMPP_SEQUENCE - 1);
        assert_eq!(next_sequence_number(&seq), MAX_SMPP_SEQUENCE);
        assert_eq!(next_sequence_number(&seq), 1);
        assert_eq!(next_sequence_number(&seq), 2);
    }

    #[test]
    fn encode_submit_sm_advanced_infers_ton_npi_strips_plus_and_supports_udh_or_sar() {
        // UDH-only multipart with alphanumeric sender and +E.164 destination
        let body = encode_submit_sm_advanced(
            "MotorRCS",
            "+5511999990001",
            0x40,
            0x08,
            &[0x05, 0x00, 0x03, 0x07, 0x02, 0x01, 0x00, b'A'],
            None,
        );
        let mut off = 0;
        let _service_type = read_cstr(&body, &mut off).unwrap();
        let src_ton = body[off];
        let src_npi = body[off + 1];
        off += 2;
        let src = read_cstr(&body, &mut off).unwrap();
        let dst_ton = body[off];
        let dst_npi = body[off + 1];
        off += 2;
        let dst = read_cstr(&body, &mut off).unwrap();
        let esm_class = body[off];
        off += 3;
        let _sched = read_cstr(&body, &mut off).unwrap();
        let _valid = read_cstr(&body, &mut off).unwrap();
        off += 2;
        let data_coding = body[off];
        off += 2;
        let sm_len = body[off] as usize;
        off += 1 + sm_len;

        assert_eq!((src_ton, src_npi), (5, 0));
        assert_eq!(src, "MotorRCS");
        assert_eq!((dst_ton, dst_npi), (1, 1));
        assert_eq!(dst, "5511999990001"); // '+' stripped
        assert_eq!(esm_class, 0x40);
        assert_eq!(data_coding, 0x08);
        assert_eq!(sm_len, 8);
        assert_eq!(off, body.len()); // No conflicting SAR TLVs

        // SAR-only (esm_class = 0x00) with short code sender
        let sar_body = encode_submit_sm_advanced(
            "28595",
            "5511999990001",
            0x00,
            0x00,
            b"hello",
            Some((0x0007, 2, 1)),
        );
        let mut s_off = 0;
        let _ = read_cstr(&sar_body, &mut s_off).unwrap();
        assert_eq!((sar_body[s_off], sar_body[s_off + 1]), (3, 0));
        s_off += 2;
        assert_eq!(read_cstr(&sar_body, &mut s_off).unwrap(), "28595");
        s_off += 2;
        assert_eq!(read_cstr(&sar_body, &mut s_off).unwrap(), "5511999990001");
        assert_eq!(sar_body[s_off], 0x00);
        s_off += 3;
        let _ = read_cstr(&sar_body, &mut s_off).unwrap();
        let _ = read_cstr(&sar_body, &mut s_off).unwrap();
        s_off += 4;
        let len = sar_body[s_off] as usize;
        s_off += 1 + len;
        assert_eq!(&sar_body[s_off..s_off + 6], &[0x02, 0x0C, 0x00, 0x02, 0x00, 0x07]);
        assert_eq!(&sar_body[s_off + 6..s_off + 11], &[0x02, 0x0E, 0x00, 0x01, 0x02]);
        assert_eq!(&sar_body[s_off + 11..s_off + 16], &[0x02, 0x0F, 0x00, 0x01, 0x01]);
    }

    #[test]
    fn parses_smpp_dlr_fields_and_retryable_statuses() {
        let ok = parse_dlr_fields("id:smsc-0001 sub:001 dlvrd:001 stat:DELIVRD err:000 text:hi");
        assert_eq!(ok.id.as_deref(), Some("smsc-0001"));
        assert_eq!(ok.stat.as_deref(), Some("DELIVRD"));
        assert_eq!(ok.err.as_deref(), Some("000"));
        assert!(ok.is_delivered());

        let fail = parse_dlr_fields("id:smsc-0002 sub:001 dlvrd:000 stat:UNDELIV err:027 text:");
        assert_eq!(fail.id.as_deref(), Some("smsc-0002"));
        assert_eq!(fail.stat.as_deref(), Some("UNDELIV"));
        assert_eq!(fail.err.as_deref(), Some("027"));
        assert!(!fail.is_delivered());

        assert!(is_retryable_status(ESME_RTHROTTLED));
        assert!(is_retryable_status(ESME_RMSGQFUL));
        assert!(is_retryable_status(ESME_RSYSERR));
        assert!(!is_retryable_status(ESME_ROK));
        assert!(!is_retryable_status(0x0000_000B));
    }

    #[tokio::test]
    async fn replies_esme_rmsgqful_when_dlr_queue_is_full() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (status_tx, status_rx) = oneshot::channel::<Vec<u32>>();

        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let bind = read_pdu(&mut sock).await.unwrap();
            assert_eq!(bind.command_id, CMD_BIND_TRANSCEIVER);
            let resp_body = encode_bind_transceiver_resp("smsc");
            write_pdu(&mut sock, CMD_BIND_TRANSCEIVER_RESP, ESME_ROK, bind.sequence_number, &resp_body)
                .await
                .unwrap();

            // Blast 140 DLRs without the client reading dlr_rx (capacity 128) -> tail must get ESME_RMSGQFUL
            let mut statuses = Vec::new();
            for seq in 1u32..=140 {
                let dlr = encode_deliver_sm("5511999990001", "MotorRCS", b"id:x stat:DELIVRD err:000");
                write_pdu(&mut sock, CMD_DELIVER_SM, ESME_ROK, seq, &dlr)
                    .await
                    .unwrap();
                let ack = read_pdu(&mut sock).await.unwrap();
                assert_eq!(ack.command_id, CMD_DELIVER_SM_RESP);
                statuses.push(ack.command_status);
            }
            let _ = status_tx.send(statuses);
        });

        let (_client, _dlr_rx) = SmppClient::connect(addr, "esme", "pw", 16).await.unwrap();
        let statuses = tokio::time::timeout(Duration::from_secs(3), status_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(statuses.contains(&ESME_ROK));
        assert!(statuses.contains(&ESME_RMSGQFUL));
    }
}
