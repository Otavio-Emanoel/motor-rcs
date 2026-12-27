//! SMPP 3.4 SMSC Simulator supporting `bind_transceiver`, pipelined `submit_sm`,
//! `submit_sm_resp`, and asynchronous `deliver_sm` (DLR `stat:DELIVRD`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use smpp_client::next_sequence_number;
use smpp_client::pdu::{
    decode_sm_fields, encode_bind_transceiver_resp, encode_deliver_sm, encode_pdu_into,
    encode_submit_sm_resp, read_cstr, read_pdu, CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP,
    CMD_DELIVER_SM, CMD_DELIVER_SM_RESP, CMD_ENQUIRE_LINK, CMD_ENQUIRE_LINK_RESP, CMD_SUBMIT_SM,
    CMD_SUBMIT_SM_RESP, CMD_UNBIND, CMD_UNBIND_RESP, ESME_ROK,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Shared counters for the SMPP simulator.
#[derive(Default)]
pub struct SmppMockMetrics {
    pub submitted: AtomicU64,
    pub dlrs_sent: AtomicU64,
}

/// Binds a TCP listener for the SMPP simulator.
pub async fn bind_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

/// Runs the SMPP 3.4 simulator accept loop.
pub async fn serve(
    listener: TcpListener,
    metrics: Arc<SmppMockMetrics>,
    dlr_delay: Duration,
) -> anyhow::Result<()> {
    let msg_seq = Arc::new(AtomicU64::new(1));
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let metrics = Arc::clone(&metrics);
        let msg_seq = Arc::clone(&msg_seq);
        tracing::debug!(peer = %peer, "SMPP client connected");
        tokio::spawn(async move {
            if let Err(err) = handle_session(stream, metrics, msg_seq, dlr_delay).await {
                tracing::debug!(error = %err, "SMPP session ended");
            }
        });
    }
}

async fn handle_session(
    stream: TcpStream,
    metrics: Arc<SmppMockMetrics>,
    msg_seq: Arc<AtomicU64>,
    dlr_delay: Duration,
) -> anyhow::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4096);

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let dlr_seq = Arc::new(AtomicU32::new(1));

    loop {
        let pdu = match read_pdu(&mut reader).await {
            Ok(p) => p,
            Err(_) => break,
        };

        match pdu.command_id {
            CMD_BIND_TRANSCEIVER => {
                let mut off = 0;
                let sys_id = read_cstr(&pdu.body, &mut off).unwrap_or_else(|| "smsc".into());
                let body = encode_bind_transceiver_resp(&sys_id);
                let mut frame = BytesMut::with_capacity(16 + body.len());
                encode_pdu_into(
                    &mut frame,
                    CMD_BIND_TRANSCEIVER_RESP,
                    ESME_ROK,
                    pdu.sequence_number,
                    &body,
                );
                let _ = out_tx.send(frame.to_vec()).await;
            }
            CMD_SUBMIT_SM => {
                let id_num = msg_seq.fetch_add(1, Ordering::Relaxed);
                let msg_id = format!("smsc-{id_num:08x}");
                let resp_body = encode_submit_sm_resp(&msg_id);
                let mut resp_frame = BytesMut::with_capacity(16 + resp_body.len());
                encode_pdu_into(
                    &mut resp_frame,
                    CMD_SUBMIT_SM_RESP,
                    ESME_ROK,
                    pdu.sequence_number,
                    &resp_body,
                );
                let _ = out_tx.send(resp_frame.to_vec()).await;
                metrics.submitted.fetch_add(1, Ordering::Relaxed);

                if let Some((source, destination, _)) = decode_sm_fields(&pdu.body) {
                    let dlr_tx = out_tx.clone();
                    let dlr_metrics = Arc::clone(&metrics);
                    let dlr_seq_ref = Arc::clone(&dlr_seq);
                    tokio::spawn(async move {
                        if !dlr_delay.is_zero() {
                            tokio::time::sleep(dlr_delay).await;
                        }
                        let dlr_text = format!(
                            "id:{msg_id} sub:001 dlvrd:001 stat:DELIVRD err:000 text:ok"
                        );
                        let dlr_body = encode_deliver_sm(&destination, &source, dlr_text.as_bytes());
                        let seq = next_sequence_number(&dlr_seq_ref);
                        let mut frame = BytesMut::with_capacity(16 + dlr_body.len());
                        encode_pdu_into(&mut frame, CMD_DELIVER_SM, ESME_ROK, seq, &dlr_body);
                        if dlr_tx.send(frame.to_vec()).await.is_ok() {
                            dlr_metrics.dlrs_sent.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            }
            CMD_DELIVER_SM_RESP => {
                // Client acknowledged our DLR
            }
            CMD_ENQUIRE_LINK => {
                let mut frame = BytesMut::with_capacity(16);
                encode_pdu_into(
                    &mut frame,
                    CMD_ENQUIRE_LINK_RESP,
                    ESME_ROK,
                    pdu.sequence_number,
                    &[],
                );
                let _ = out_tx.send(frame.to_vec()).await;
            }
            CMD_UNBIND => {
                let mut frame = BytesMut::with_capacity(16);
                encode_pdu_into(&mut frame, CMD_UNBIND_RESP, ESME_ROK, pdu.sequence_number, &[]);
                let _ = out_tx.send(frame.to_vec()).await;
                break;
            }
            _ => {}
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smpp_client::SmppClient;

    #[tokio::test]
    async fn pipelined_submit_sm_and_dlr_correlation() {
        let (listener, addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let metrics = Arc::new(SmppMockMetrics::default());
        let srv_metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            let _ = serve(listener, srv_metrics, Duration::from_millis(1)).await;
        });

        let (client, mut dlr_rx) = SmppClient::connect(addr, "motor", "secret", 128)
            .await
            .unwrap();
        let client = Arc::new(client);

        let total = 200usize;
        let mut futs = Vec::with_capacity(total);
        for i in 0..total {
            let c = Arc::clone(&client);
            futs.push(tokio::spawn(async move {
                let dst = format!("+551199999{:04}", i);
                c.submit_sm("MotorRCS", &dst, b"Fallback SMS test").await.unwrap()
            }));
        }

        for f in futs {
            let resp = f.await.unwrap();
            assert_eq!(resp.status, ESME_ROK);
            assert!(resp.message_id.starts_with("smsc-"));
        }

        let mut received_dlrs = 0usize;
        for _ in 0..total {
            let dlr = tokio::time::timeout(Duration::from_secs(2), dlr_rx.recv())
                .await
                .expect("timed out waiting for DLR")
                .expect("dlr channel closed");
            assert!(dlr.text.contains("stat:DELIVRD"));
            received_dlrs += 1;
        }
        assert_eq!(received_dlrs, total);
        assert_eq!(metrics.submitted.load(Ordering::Relaxed), total as u64);
    }
}
