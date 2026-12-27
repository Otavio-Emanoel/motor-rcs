//! Binary SMPP 3.4 PDU codec (header + bind_transceiver, submit_sm, deliver_sm, enquire_link).

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const CMD_SUBMIT_SM: u32 = 0x0000_0004;
pub const CMD_SUBMIT_SM_RESP: u32 = 0x8000_0004;
pub const CMD_DELIVER_SM: u32 = 0x0000_0005;
pub const CMD_DELIVER_SM_RESP: u32 = 0x8000_0005;
pub const CMD_UNBIND: u32 = 0x0000_0006;
pub const CMD_UNBIND_RESP: u32 = 0x8000_0006;
pub const CMD_BIND_TRANSCEIVER: u32 = 0x0000_0009;
pub const CMD_BIND_TRANSCEIVER_RESP: u32 = 0x8000_0009;
pub const CMD_ENQUIRE_LINK: u32 = 0x0000_0015;
pub const CMD_ENQUIRE_LINK_RESP: u32 = 0x8000_0015;

pub const ESME_ROK: u32 = 0x0000_0000;

/// Decoded raw SMPP 3.4 PDU frame.
#[derive(Debug, Clone)]
pub struct RawPdu {
    pub command_id: u32,
    pub command_status: u32,
    pub sequence_number: u32,
    pub body: Bytes,
}

/// Reads a single SMPP 3.4 PDU frame from an async stream.
pub async fn read_pdu<R: AsyncReadExt + Unpin>(reader: &mut R) -> std::io::Result<RawPdu> {
    let mut header = [0u8; 16];
    reader.read_exact(&mut header).await?;
    let cmd_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let command_id = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let command_status = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let sequence_number = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);

    if !(16..=65_536).contains(&cmd_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid SMPP command_length: {cmd_len}"),
        ));
    }

    let body_len = cmd_len - 16;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    Ok(RawPdu {
        command_id,
        command_status,
        sequence_number,
        body: Bytes::from(body),
    })
}

/// Writes an SMPP 3.4 PDU frame to an async stream.
pub async fn write_pdu<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    command_id: u32,
    command_status: u32,
    sequence_number: u32,
    body: &[u8],
) -> std::io::Result<()> {
    let mut buf = BytesMut::with_capacity(16 + body.len());
    encode_pdu_into(&mut buf, command_id, command_status, sequence_number, body);
    writer.write_all(&buf).await
}

/// Encodes an SMPP 3.4 PDU into `buf`.
pub fn encode_pdu_into(
    buf: &mut BytesMut,
    command_id: u32,
    command_status: u32,
    sequence_number: u32,
    body: &[u8],
) {
    let total_len = (16 + body.len()) as u32;
    buf.put_u32(total_len);
    buf.put_u32(command_id);
    buf.put_u32(command_status);
    buf.put_u32(sequence_number);
    buf.put_slice(body);
}

fn put_cstr(buf: &mut BytesMut, s: &[u8]) {
    buf.put_slice(s);
    buf.put_u8(0);
}

pub fn read_cstr(data: &[u8], offset: &mut usize) -> Option<String> {
    let start = *offset;
    let rel_end = data.get(start..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&data[start..start + rel_end]).into_owned();
    *offset = start + rel_end + 1;
    Some(s)
}

/// Encodes `bind_transceiver` body.
pub fn encode_bind_transceiver(system_id: &str, password: &str, system_type: &str) -> BytesMut {
    let mut body = BytesMut::with_capacity(64);
    put_cstr(&mut body, system_id.as_bytes());
    put_cstr(&mut body, password.as_bytes());
    put_cstr(&mut body, system_type.as_bytes());
    body.put_u8(0x34); // interface_version = SMPP 3.4
    body.put_u8(0); // addr_ton
    body.put_u8(0); // addr_npi
    put_cstr(&mut body, b""); // address_range
    body
}

/// Encodes `bind_transceiver_resp` body.
pub fn encode_bind_transceiver_resp(system_id: &str) -> BytesMut {
    let mut body = BytesMut::with_capacity(32);
    put_cstr(&mut body, system_id.as_bytes());
    body
}

/// Encodes `submit_sm` body for a destination MSISDN and short message text.
pub fn encode_submit_sm(source: &str, destination: &str, short_message: &[u8]) -> BytesMut {
    encode_submit_sm_advanced(source, destination, 0x00, 0x00, short_message, None)
}

/// Encodes `submit_sm` with explicit `esm_class` (e.g. `0x40` for UDHI),
/// `data_coding` (`0x00` GSM-7, `0x08` UCS-2), and optional SMPP SAR TLVs
/// `(ref_num, total_segments, segment_seqnum)`.
pub fn encode_submit_sm_advanced(
    source: &str,
    destination: &str,
    esm_class: u8,
    data_coding: u8,
    short_message: &[u8],
    sar: Option<(u16, u8, u8)>,
) -> BytesMut {
    let extra = if sar.is_some() { 16 } else { 0 };
    let mut body = BytesMut::with_capacity(64 + short_message.len() + extra);
    put_cstr(&mut body, b""); // service_type
    body.put_u8(1); // source_addr_ton (international)
    body.put_u8(1); // source_addr_npi (ISDN)
    put_cstr(&mut body, source.as_bytes());
    body.put_u8(1); // dest_addr_ton
    body.put_u8(1); // dest_addr_npi
    put_cstr(&mut body, destination.as_bytes());
    body.put_u8(esm_class); // esm_class (0x40 = UDHI when UDH prepended)
    body.put_u8(0); // protocol_id
    body.put_u8(0); // priority_flag
    put_cstr(&mut body, b""); // schedule_delivery_time
    put_cstr(&mut body, b""); // validity_period
    body.put_u8(1); // registered_delivery (request DLR)
    body.put_u8(0); // replace_if_present_flag
    body.put_u8(data_coding); // data_coding (0x00 GSM-7, 0x08 UCS-2)
    body.put_u8(0); // sm_default_msg_id
    let len = short_message.len().min(254) as u8;
    body.put_u8(len);
    body.put_slice(&short_message[..len as usize]);

    if let Some((ref_num, total_parts, part_num)) = sar {
        // sar_msg_ref_num (0x020C)
        body.put_u16(0x020C);
        body.put_u16(2);
        body.put_u16(ref_num);
        // sar_total_segments (0x020E)
        body.put_u16(0x020E);
        body.put_u16(1);
        body.put_u8(total_parts);
        // sar_segment_seqnum (0x020F)
        body.put_u16(0x020F);
        body.put_u16(1);
        body.put_u8(part_num);
    }

    body
}

/// Encodes `submit_sm_resp` body.
pub fn encode_submit_sm_resp(message_id: &str) -> BytesMut {
    let mut body = BytesMut::with_capacity(message_id.len() + 1);
    put_cstr(&mut body, message_id.as_bytes());
    body
}

/// Encodes `deliver_sm` body carrying a Delivery Receipt (DLR).
pub fn encode_deliver_sm(source: &str, destination: &str, dlr_text: &[u8]) -> BytesMut {
    let mut body = BytesMut::with_capacity(64 + dlr_text.len());
    put_cstr(&mut body, b""); // service_type
    body.put_u8(1); // source_addr_ton
    body.put_u8(1); // source_addr_npi
    put_cstr(&mut body, source.as_bytes());
    body.put_u8(1); // dest_addr_ton
    body.put_u8(1); // dest_addr_npi
    put_cstr(&mut body, destination.as_bytes());
    body.put_u8(0x04); // esm_class: SMSC Delivery Receipt
    body.put_u8(0); // protocol_id
    body.put_u8(0); // priority_flag
    put_cstr(&mut body, b""); // schedule_delivery_time
    put_cstr(&mut body, b""); // validity_period
    body.put_u8(0); // registered_delivery
    body.put_u8(0); // replace_if_present_flag
    body.put_u8(0); // data_coding
    body.put_u8(0); // sm_default_msg_id
    let len = dlr_text.len().min(254) as u8;
    body.put_u8(len);
    body.put_slice(&dlr_text[..len as usize]);
    body
}

/// Decodes destination address from a `submit_sm` or `deliver_sm` body.
pub fn decode_sm_fields(body: &[u8]) -> Option<(String, String, Vec<u8>)> {
    let mut off = 0;
    let _service_type = read_cstr(body, &mut off)?;
    off += 2; // source ton/npi
    let source = read_cstr(body, &mut off)?;
    off += 2; // dest ton/npi
    let destination = read_cstr(body, &mut off)?;
    off += 3; // esm_class, protocol_id, priority_flag
    let _sched = read_cstr(body, &mut off)?;
    let _valid = read_cstr(body, &mut off)?;
    off += 4; // registered_delivery, replace, data_coding, sm_default_msg_id
    let sm_len = *body.get(off)? as usize;
    off += 1;
    let msg = body.get(off..off + sm_len)?.to_vec();
    Some((source, destination, msg))
}
