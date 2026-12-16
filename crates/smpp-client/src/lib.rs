//! Asynchronous SMPP 3.4 client with Sliding Window Pipelining and
//! `sequence_number` (`u32`) PDU correlation in memory.

pub mod pdu;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Semaphore};

use crate::pdu::{
    decode_sm_fields, encode_bind_transceiver, encode_pdu_into, encode_submit_sm, read_cstr,
    read_pdu, write_pdu, CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP, CMD_DELIVER_SM,
    CMD_DELIVER_SM_RESP, CMD_ENQUIRE_LINK, CMD_ENQUIRE_LINK_RESP, CMD_SUBMIT_SM,
    CMD_SUBMIT_SM_RESP, ESME_ROK,
};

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

/// Asynchronous SMPP 3.4 transceiver client with Sliding Window Pipelining.
pub struct SmppClient {
    tx: mpsc::Sender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>>,
    window: Arc<Semaphore>,
    next_seq: AtomicU32,
}

impl SmppClient {
    /// Connects to `addr`, performs `bind_transceiver`, and returns the client
    /// alongside a receiver for incoming `deliver_sm` DLRs.
    pub async fn connect(
        addr: SocketAddr,
        system_id: &str,
        password: &str,
        window_size: usize,
    ) -> anyhow::Result<(Self, mpsc::Receiver<DeliveryReceipt>)> {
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

        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut out_rx) = mpsc::channel::<Vec<u8>>(window_size.max(64) * 2);
        let (dlr_tx, dlr_rx) = mpsc::channel::<DeliveryReceipt>(window_size.max(64) * 2);
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<SubmitSmResp>>>> =
            Arc::new(Mutex::new(HashMap::with_capacity(window_size)));

        let tx_writer = tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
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
                        if let Some(waiter) = pending_reader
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
                        let _ = tx_writer.try_send(resp_buf.to_vec());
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
                        let _ = tx_writer.try_send(resp_buf.to_vec());
                    }
                    _ => {}
                }
            }
        });

        Ok((
            Self {
                tx,
                pending,
                window: Arc::new(Semaphore::new(window_size.max(1))),
                next_seq: AtomicU32::new(2),
            },
            dlr_rx,
        ))
    }

    /// Sends a `submit_sm` PDU using the sliding window and awaits its correlated `submit_sm_resp`.
    pub async fn submit_sm(
        &self,
        source: &str,
        destination: &str,
        text: &[u8],
    ) -> anyhow::Result<SubmitSmResp> {
        let _permit = self.window.acquire().await?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let body = encode_submit_sm(source, destination, text);
        let mut frame = BytesMut::with_capacity(16 + body.len());
        encode_pdu_into(&mut frame, CMD_SUBMIT_SM, ESME_ROK, seq, &body);

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(seq, resp_tx);

        if self.tx.send(frame.to_vec()).await.is_err() {
            self.pending.lock().unwrap().remove(&seq);
            anyhow::bail!("SMPP writer channel closed");
        }

        let resp = resp_rx.await?;
        Ok(resp)
    }
}
