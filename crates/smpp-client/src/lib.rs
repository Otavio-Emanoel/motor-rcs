//! Asynchronous SMPP 3.4 client with Sliding Window Pipelining,
//! `sequence_number` (`u32`) PDU correlation, `enquire_link` keepalive,
//! and automatic reconnect with exponential backoff.

pub mod pdu;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

use crate::pdu::{
    decode_sm_fields, encode_bind_transceiver, encode_pdu_into, encode_submit_sm_advanced,
    read_cstr, read_pdu, write_pdu, CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP,
    CMD_DELIVER_SM, CMD_DELIVER_SM_RESP, CMD_ENQUIRE_LINK, CMD_ENQUIRE_LINK_RESP, CMD_SUBMIT_SM,
    CMD_SUBMIT_SM_RESP, ESME_ROK,
};

const ENQUIRE_LINK_INTERVAL: Duration = Duration::from_secs(30);
const RECONNECT_BASE_DELAY: Duration = Duration::from_millis(250);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(5);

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

struct SmppSession {
    tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>>,
    connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    next_seq: Arc<AtomicU32>,
    disconnected: Arc<Notify>,
}

/// Asynchronous SMPP 3.4 transceiver client with Sliding Window Pipelining,
/// keepalive, and automatic reconnect.
pub struct SmppClient {
    session: Arc<SmppSession>,
    window: Arc<Semaphore>,
}

impl Drop for SmppClient {
    fn drop(&mut self) {
        self.session.shutdown.store(true, Ordering::Release);
        self.session.connected.store(false, Ordering::Release);
        self.session.disconnected.notify_waiters();
    }
}

async fn open_and_bind(
    addr: SocketAddr,
    system_id: &str,
    password: &str,
    window_size: usize,
) -> anyhow::Result<(
    tokio::net::tcp::OwnedReadHalf,
    tokio::net::tcp::OwnedWriteHalf,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
)> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;

    let bind_body = encode_bind_transceiver(system_id, password, "RCS_FALLBACK");
    write_pdu(&mut stream, CMD_BIND_TRANSCEIVER, ESME_ROK, 1, &bind_body).await?;

    let resp = read_pdu(&mut stream).await?;
    if resp.command_id != CMD_BIND_TRANSCEIVER_RESP || resp.command_status != ESME_ROK {
        anyhow::bail!(
            "SMPP bind_transceiver failed: cmd={:#x} status={:#x}",
            resp.command_id,
            resp.command_status
        );
    }

    let (reader, writer) = stream.into_split();
    let (tx, out_rx) = mpsc::channel::<Vec<u8>>(window_size.max(64) * 2);
    Ok((reader, writer, tx, out_rx))
}

fn spawn_session_tasks(
    session: &Arc<SmppSession>,
    dlr_tx: mpsc::Sender<DeliveryReceipt>,
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    tx: mpsc::Sender<Vec<u8>>,
    mut out_rx: mpsc::Receiver<Vec<u8>>,
) {
    *session.tx.lock().unwrap() = Some(tx.clone());
    session.connected.store(true, Ordering::Release);

    let session_writer = Arc::clone(session);
    tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
        session_writer.connected.store(false, Ordering::Release);
        session_writer.disconnected.notify_waiters();
    });

    let session_reader = Arc::clone(session);
    let tx_reader = tx.clone();
    tokio::spawn(async move {
        loop {
            let pdu = match read_pdu(&mut reader).await {
                Ok(p) => p,
                Err(_) => break,
            };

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
                    if let Some((source, destination, msg)) = decode_sm_fields(&pdu.body) {
                        let dlr = DeliveryReceipt {
                            source,
                            destination,
                            text: String::from_utf8_lossy(&msg).into_owned(),
                        };
                        let _ = dlr_tx.try_send(dlr);
                    }
                    let mut resp_buf = BytesMut::with_capacity(17);
                    encode_pdu_into(
                        &mut resp_buf,
                        CMD_DELIVER_SM_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &[0u8],
                    );
                    let _ = tx_reader.try_send(resp_buf.to_vec());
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
                    let _ = tx_reader.try_send(resp_buf.to_vec());
                }
                CMD_ENQUIRE_LINK_RESP => {}
                _ => {}
            }
        }

        // Fail all pending submit_sm waiters immediately on disconnect so callers never hang.
        session_reader.connected.store(false, Ordering::Release);
        *session_reader.tx.lock().unwrap() = None;
        session_reader.pending.lock().unwrap().clear();
        session_reader.disconnected.notify_waiters();
    });

    // Periodic enquire_link keepalive to detect half-open TCP connections early.
    let session_ka = Arc::clone(session);
    let tx_ka = tx;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(ENQUIRE_LINK_INTERVAL);
        interval.tick().await; // skip immediate first tick
        loop {
            interval.tick().await;
            if session_ka.shutdown.load(Ordering::Acquire)
                || !session_ka.connected.load(Ordering::Acquire)
            {
                break;
            }
            let seq = session_ka.next_seq.fetch_add(1, Ordering::Relaxed);
            let mut buf = BytesMut::with_capacity(16);
            encode_pdu_into(&mut buf, CMD_ENQUIRE_LINK, ESME_ROK, seq, &[]);
            if tx_ka.try_send(buf.to_vec()).is_err() {
                break;
            }
        }
    });
}

impl SmppClient {
    /// Connects to `addr`, performs `bind_transceiver`, starts keepalive +
    /// auto-reconnect supervision, and returns the client alongside a receiver
    /// for incoming `deliver_sm` DLRs.
    pub async fn connect(
        addr: SocketAddr,
        system_id: &str,
        password: &str,
        window_size: usize,
    ) -> anyhow::Result<(Self, mpsc::Receiver<DeliveryReceipt>)> {
        let (reader, writer, tx, out_rx) =
            open_and_bind(addr, system_id, password, window_size).await?;

        let (dlr_tx, dlr_rx) = mpsc::channel::<DeliveryReceipt>(window_size.max(64) * 2);
        let session = Arc::new(SmppSession {
            tx: Arc::new(Mutex::new(None)),
            pending: Arc::new(Mutex::new(HashMap::with_capacity(window_size))),
            connected: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
            next_seq: Arc::new(AtomicU32::new(2)),
            disconnected: Arc::new(Notify::new()),
        });

        spawn_session_tasks(&session, dlr_tx.clone(), reader, writer, tx, out_rx);

        // Background auto-reconnect supervisor with exponential backoff (250ms -> 5s).
        let sup_session = Arc::clone(&session);
        let sup_user = system_id.to_string();
        let sup_pass = password.to_string();
        tokio::spawn(async move {
            loop {
                sup_session.disconnected.notified().await;
                if sup_session.shutdown.load(Ordering::Acquire) {
                    break;
                }
                if sup_session.connected.load(Ordering::Acquire) {
                    continue;
                }
                let mut delay = RECONNECT_BASE_DELAY;
                while !sup_session.shutdown.load(Ordering::Acquire) {
                    tracing::warn!(%addr, delay_ms = delay.as_millis() as u64, "SMPP disconnected; reconnecting");
                    tokio::time::sleep(delay).await;
                    if sup_session.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    match open_and_bind(addr, &sup_user, &sup_pass, window_size).await {
                        Ok((r, w, new_tx, new_rx)) => {
                            spawn_session_tasks(&sup_session, dlr_tx.clone(), r, w, new_tx, new_rx);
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

        Ok((
            Self {
                session,
                window: Arc::new(Semaphore::new(window_size.max(1))),
            },
            dlr_rx,
        ))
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
    /// SMPP SAR TLVs `(ref_num, total_segments, segment_seqnum)`.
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
        let tx = {
            let guard = self.session.tx.lock().unwrap();
            guard.clone()
        }
        .ok_or_else(|| anyhow::anyhow!("SMPP session disconnected"))?;

        let seq = self.session.next_seq.fetch_add(1, Ordering::Relaxed);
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

        if tx.send(frame.to_vec()).await.is_err() {
            self.session.pending.lock().unwrap().remove(&seq);
            anyhow::bail!("SMPP writer channel closed");
        }

        let resp = resp_rx.await?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::pdu::*;

    #[test]
    fn encode_submit_sm_advanced_sets_udhi_data_coding_and_sar_tlvs() {
        let body = encode_submit_sm_advanced(
            "MOTOR",
            "5511999990001",
            0x40,
            0x08,
            &[0x05, 0x00, 0x03, 0x07, 0x02, 0x01, 0x00, b'A'],
            Some((0x0007, 2, 1)),
        );
        let mut off = 0;
        let _service_type = read_cstr(&body, &mut off).unwrap();
        off += 2;
        let src = read_cstr(&body, &mut off).unwrap();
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

        assert_eq!(src, "MOTOR");
        assert_eq!(dst, "5511999990001");
        assert_eq!(esm_class, 0x40);
        assert_eq!(data_coding, 0x08);
        assert_eq!(sm_len, 8);
        // Verify SAR TLVs at tail
        assert_eq!(&body[off..off + 6], &[0x02, 0x0C, 0x00, 0x02, 0x00, 0x07]);
        assert_eq!(&body[off + 6..off + 11], &[0x02, 0x0E, 0x00, 0x01, 0x02]);
        assert_eq!(&body[off + 11..off + 16], &[0x02, 0x0F, 0x00, 0x01, 0x01]);
    }
}
