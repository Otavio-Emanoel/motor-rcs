//! Cloud Pub/Sub envelope detection and RBM webhook parser supporting both
//! Pub/Sub push envelopes and direct JSON webhook payloads.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde_json::Value;

use crate::rbm_payload;

/// Error returned when an RBM webhook payload cannot be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookParseError {
    InvalidJson(String),
    MissingData,
    InvalidBase64(String),
    InvalidInnerJson(String),
    MissingField(&'static str),
}

impl fmt::Display for WebhookParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(err) => write!(f, "invalid webhook JSON: {err}"),
            Self::MissingData => write!(f, "missing message.data in Pub/Sub envelope"),
            Self::InvalidBase64(err) => write!(f, "invalid base64 in message.data: {err}"),
            Self::InvalidInnerJson(err) => write!(f, "invalid decoded inner JSON: {err}"),
            Self::MissingField(field) => write!(f, "missing required field: {field}"),
        }
    }
}

impl std::error::Error for WebhookParseError {}

/// Normalized inbound event produced by [`parse_rbm_webhook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRbmEvent {
    Delivered {
        msg_id: String,
        msisdn: String,
    },
    Read {
        msg_id: String,
        msisdn: String,
    },
    TtlExpired {
        msg_id: String,
        msisdn: String,
    },
    Typing {
        msisdn: String,
    },
    Subscribed {
        msisdn: String,
    },
    Unsubscribed {
        msisdn: String,
    },
    UserMessage {
        msisdn: String,
        agent_id: Option<String>,
        text: Option<String>,
        file_url: Option<String>,
        file_mime: Option<String>,
        location_query: Option<String>,
    },
    Click {
        msg_id: String,
        msisdn: String,
        button_type: String,
        label: String,
    },
    Ignored,
}

/// Fast byte-slice check for a Pub/Sub push envelope (`"message": { ... "data": ... }`).
pub fn is_pubsub_envelope(raw: &[u8]) -> bool {
    extract_message_object_slice(raw)
        .is_some_and(|msg_slice| contains_subslice(msg_slice, br#""data""#))
}

/// Parses an RBM webhook payload delivered either as a Pub/Sub push envelope
/// or as a direct JSON webhook object. Uses a zero-alloc stack-buffer fast path
/// for common unescaped Pub/Sub events and plain-text messages while honoring
/// `message.attributes.type`.
pub fn parse_rbm_webhook(raw: &[u8]) -> Result<ParsedRbmEvent, WebhookParseError> {
    if let Some(msg_slice) = extract_message_object_slice(raw) {
        if let Some(data_b64) = extract_raw_json_str(msg_slice, br#""data""#) {
            if !contains_subslice(data_b64, b"\\") && data_b64.len() <= 680 {
                let attr_type = extract_attributes_type(msg_slice);
                let mut stack_buf = [0u8; 512];
                if let Ok(n) = BASE64_STANDARD.decode_slice(data_b64, &mut stack_buf) {
                    let inner = &stack_buf[..n];
                    if let Some(ev) = try_parse_inner_fast(inner, attr_type) {
                        return Ok(ev);
                    }
                }
            }
        }
    }

    let outer: Value =
        serde_json::from_slice(raw).map_err(|e| WebhookParseError::InvalidJson(e.to_string()))?;

    if let Some(message) = outer.get("message") {
        let data_b64 = message
            .get("data")
            .and_then(Value::as_str)
            .ok_or(WebhookParseError::MissingData)?;
        let decoded = BASE64_STANDARD
            .decode(data_b64.trim())
            .map_err(|e| WebhookParseError::InvalidBase64(e.to_string()))?;
        let inner: Value = serde_json::from_slice(&decoded)
            .map_err(|e| WebhookParseError::InvalidInnerJson(e.to_string()))?;
        let attr_type = message
            .get("attributes")
            .and_then(|a| a.get("type"))
            .and_then(Value::as_str);

        return parse_inner_rbm_value(&inner, attr_type);
    }

    parse_direct_webhook(&outer)
}

#[inline]
fn extract_raw_json_str<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let pos = data.windows(key.len()).position(|w| w == key)?;
    let mut i = pos + key.len();
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= data.len() || data[i] != b':' {
        return None;
    }
    i += 1;
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= data.len() || data[i] != b'"' {
        return None;
    }
    i += 1;
    let start = i;
    while i < data.len() && data[i] != b'"' {
        i += 1;
    }
    if i >= data.len() {
        return None;
    }
    Some(&data[start..i])
}

#[inline]
fn extract_object_slice<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let pos = data.windows(key.len()).position(|w| w == key)?;
    let mut i = pos + key.len();
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= data.len() || data[i] != b':' {
        return None;
    }
    i += 1;
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= data.len() || data[i] != b'{' {
        return None;
    }
    let start = i;
    let mut depth = 0usize;
    let mut in_str = false;
    while i < data.len() {
        let b = data[i];
        if in_str {
            if b == b'\\' && i + 1 < data.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(&data[start..=i]);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

#[inline]
fn extract_message_object_slice(raw: &[u8]) -> Option<&[u8]> {
    extract_object_slice(raw, br#""message""#)
}

#[inline]
fn extract_attributes_type(msg_slice: &[u8]) -> Option<&str> {
    let attrs = extract_object_slice(msg_slice, br#""attributes""#)?;
    let val = extract_raw_json_str(attrs, br#""type""#)?;
    std::str::from_utf8(val).ok()
}

#[inline]
fn try_parse_inner_fast(inner: &[u8], attr_type: Option<&str>) -> Option<ParsedRbmEvent> {
    if contains_subslice(inner, b"\\")
        || contains_subslice(inner, br#""suggestionResponse""#)
        || contains_subslice(inner, br#""userFile""#)
        || contains_subslice(inner, br#""location""#)
    {
        return None;
    }

    if let Some(ev_bytes) = extract_raw_json_str(inner, br#""eventType""#) {
        let msisdn = extract_raw_json_str(inner, br#""senderPhoneNumber""#)
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string)
            .unwrap_or_default();
        return match ev_bytes {
            b"DELIVERED" => {
                let msg_id = extract_raw_json_str(inner, br#""messageId""#)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_string)?;
                Some(ParsedRbmEvent::Delivered { msg_id, msisdn })
            }
            b"READ" => {
                let msg_id = extract_raw_json_str(inner, br#""messageId""#)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_string)?;
                Some(ParsedRbmEvent::Read { msg_id, msisdn })
            }
            b"TTL_EXPIRATION_REVOKED" => {
                let msg_id = extract_raw_json_str(inner, br#""messageId""#)
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_string)?;
                Some(ParsedRbmEvent::TtlExpired { msg_id, msisdn })
            }
            b"IS_TYPING" => Some(ParsedRbmEvent::Typing { msisdn }),
            b"SUBSCRIBE" => Some(ParsedRbmEvent::Subscribed { msisdn }),
            b"UNSUBSCRIBE" => Some(ParsedRbmEvent::Unsubscribed { msisdn }),
            _ => None,
        };
    }

    if matches!(attr_type, Some("event") | Some("server_event")) {
        return Some(ParsedRbmEvent::Ignored);
    }

    if let Some(text_bytes) = extract_raw_json_str(inner, br#""text""#) {
        let msisdn = extract_raw_json_str(inner, br#""senderPhoneNumber""#)
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string)?;
        let text = std::str::from_utf8(text_bytes).ok().map(str::to_string)?;
        let agent_id = extract_raw_json_str(inner, br#""agentId""#)
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string);
        return Some(ParsedRbmEvent::UserMessage {
            msisdn,
            agent_id,
            text: Some(text),
            file_url: None,
            file_mime: None,
            location_query: None,
        });
    }

    None
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn extract_user_file(v: &Value) -> (Option<String>, Option<String>) {
    let Some(user_file) = v.get("userFile") else {
        return (None, None);
    };
    let payload = user_file.get("payload");
    let file_url = payload
        .and_then(|p| p.get("fileUri").or_else(|| p.get("fileUrl")))
        .or_else(|| user_file.get("fileUri").or_else(|| user_file.get("fileUrl")))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let file_mime = payload
        .and_then(|p| p.get("mimeType"))
        .or_else(|| user_file.get("mimeType"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (file_url, file_mime)
}

fn extract_location_query(v: &Value) -> Option<String> {
    let loc = v.get("location")?;
    if let Some(q) = loc.get("query").and_then(Value::as_str) {
        return Some(q.to_string());
    }
    let lat = loc.get("latitude").and_then(Value::as_f64)?;
    let lng = loc.get("longitude").and_then(Value::as_f64)?;
    Some(format!("{lat},{lng}"))
}

fn parse_event_type(event_type: &str, msg_id: String, msisdn: String) -> ParsedRbmEvent {
    match event_type {
        "DELIVERED" => ParsedRbmEvent::Delivered { msg_id, msisdn },
        "READ" => ParsedRbmEvent::Read { msg_id, msisdn },
        "TTL_EXPIRATION_REVOKED" => ParsedRbmEvent::TtlExpired { msg_id, msisdn },
        "IS_TYPING" => ParsedRbmEvent::Typing { msisdn },
        "SUBSCRIBE" => ParsedRbmEvent::Subscribed { msisdn },
        "UNSUBSCRIBE" => ParsedRbmEvent::Unsubscribed { msisdn },
        _ => ParsedRbmEvent::Ignored,
    }
}

fn parse_inner_rbm_value(
    v: &Value,
    attr_type: Option<&str>,
) -> Result<ParsedRbmEvent, WebhookParseError> {
    let msisdn = v
        .get("senderPhoneNumber")
        .or_else(|| v.get("msisdn"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let msg_id = v
        .get("messageId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent_id = v.get("agentId").and_then(Value::as_str).map(ToOwned::to_owned);

    if let Some(event_type) = v.get("eventType").and_then(Value::as_str) {
        return Ok(parse_event_type(event_type, msg_id, msisdn));
    }

    if let Some(sr) = v.get("suggestionResponse") {
        let sr_type = sr.get("type").and_then(Value::as_str).unwrap_or("");
        if sr_type.eq_ignore_ascii_case("REPLY") {
            let text = sr
                .get("text")
                .or_else(|| sr.get("postbackData"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            return Ok(ParsedRbmEvent::UserMessage {
                msisdn,
                agent_id,
                text,
                file_url: None,
                file_mime: None,
                location_query: None,
            });
        }

        if let Some(pb_raw) = sr.get("postbackData").and_then(Value::as_str) {
            if let Some(pb) = rbm_payload::decode_click_postback(pb_raw) {
                let label = if !pb.data.is_empty() {
                    pb.data
                } else {
                    sr.get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                return Ok(ParsedRbmEvent::Click {
                    msg_id: pb.message_id,
                    msisdn,
                    button_type: pb.btn_type,
                    label,
                });
            }
        }

        return Ok(ParsedRbmEvent::Ignored);
    }

    if matches!(attr_type, Some("event") | Some("server_event")) {
        return Ok(ParsedRbmEvent::Ignored);
    }

    let text = v.get("text").and_then(Value::as_str).map(ToOwned::to_owned);
    let (file_url, file_mime) = extract_user_file(v);
    let location_query = extract_location_query(v);

    if text.is_some() || file_url.is_some() || location_query.is_some() {
        return Ok(ParsedRbmEvent::UserMessage {
            msisdn,
            agent_id,
            text,
            file_url,
            file_mime,
            location_query,
        });
    }

    Ok(ParsedRbmEvent::Ignored)
}

fn parse_direct_webhook(v: &Value) -> Result<ParsedRbmEvent, WebhookParseError> {
    let msisdn = v
        .get("msisdn")
        .or_else(|| v.get("senderPhoneNumber"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let msg_id = v
        .get("messageId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent_id = v.get("agentId").and_then(Value::as_str).map(ToOwned::to_owned);

    match v.get("eventType").and_then(Value::as_str) {
        Some("USER_MESSAGE") => {
            let text = v.get("text").and_then(Value::as_str).map(ToOwned::to_owned);
            let (file_url, file_mime) = extract_user_file(v);
            let location_query = extract_location_query(v);
            Ok(ParsedRbmEvent::UserMessage {
                msisdn,
                agent_id,
                text,
                file_url,
                file_mime,
                location_query,
            })
        }
        Some("CLICK") => {
            if let Some(pb_raw) = v.get("postbackData").and_then(Value::as_str) {
                if let Some(pb) = rbm_payload::decode_click_postback(pb_raw) {
                    let label = if !pb.data.is_empty() {
                        pb.data
                    } else {
                        v.get("label")
                            .or_else(|| v.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    let resolved_msg_id = if !pb.message_id.is_empty() {
                        pb.message_id
                    } else {
                        msg_id
                    };
                    return Ok(ParsedRbmEvent::Click {
                        msg_id: resolved_msg_id,
                        msisdn,
                        button_type: pb.btn_type,
                        label,
                    });
                }
            }

            let button_type = v
                .get("buttonType")
                .or_else(|| v.get("button_type"))
                .or_else(|| v.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let label = v
                .get("label")
                .or_else(|| v.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(ParsedRbmEvent::Click {
                msg_id,
                msisdn,
                button_type,
                label,
            })
        }
        Some(event_type) => Ok(parse_event_type(event_type, msg_id, msisdn)),
        None => parse_inner_rbm_value(v, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn wrap_pubsub(inner: &Value, attr_type: &str) -> Vec<u8> {
        let data = BASE64_STANDARD.encode(serde_json::to_vec(inner).unwrap());
        serde_json::to_vec(&json!({
            "message": {
                "data": data,
                "attributes": {
                    "type": attr_type
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn detect_pubsub_envelope() {
        let envelope = wrap_pubsub(&json!({"eventType": "READ"}), "event");
        assert!(is_pubsub_envelope(&envelope));
        assert!(!is_pubsub_envelope(
            br#"{"messageId":"m1","msisdn":"+5511999998888","eventType":"READ"}"#
        ));
    }

    #[test]
    fn parse_pubsub_lifecycle_events() {
        let cases = [
            (
                "DELIVERED",
                "event",
                ParsedRbmEvent::Delivered {
                    msg_id: "m1".into(),
                    msisdn: "+5511999998888".into(),
                },
            ),
            (
                "READ",
                "event",
                ParsedRbmEvent::Read {
                    msg_id: "m1".into(),
                    msisdn: "+5511999998888".into(),
                },
            ),
            (
                "TTL_EXPIRATION_REVOKED",
                "event",
                ParsedRbmEvent::TtlExpired {
                    msg_id: "m1".into(),
                    msisdn: "+5511999998888".into(),
                },
            ),
            (
                "IS_TYPING",
                "event",
                ParsedRbmEvent::Typing {
                    msisdn: "+5511999998888".into(),
                },
            ),
            (
                "SUBSCRIBE",
                "server_event",
                ParsedRbmEvent::Subscribed {
                    msisdn: "+5511999998888".into(),
                },
            ),
            (
                "UNSUBSCRIBE",
                "server_event",
                ParsedRbmEvent::Unsubscribed {
                    msisdn: "+5511999998888".into(),
                },
            ),
        ];

        for (event_type, attr_type, expected) in cases {
            let raw = wrap_pubsub(
                &json!({
                    "eventType": event_type,
                    "messageId": "m1",
                    "senderPhoneNumber": "+5511999998888"
                }),
                attr_type,
            );
            assert_eq!(parse_rbm_webhook(&raw).unwrap(), expected);
        }
    }

    #[test]
    fn parse_pubsub_inbound_user_messages_and_suggestions() {
        let text_raw = wrap_pubsub(
            &json!({
                "senderPhoneNumber": "+5511999990001",
                "agentId": "brand-agent",
                "text": "Olá"
            }),
            "message",
        );
        assert_eq!(
            parse_rbm_webhook(&text_raw).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: Some("brand-agent".into()),
                text: Some("Olá".into()),
                file_url: None,
                file_mime: None,
                location_query: None,
            }
        );

        let file_raw = wrap_pubsub(
            &json!({
                "senderPhoneNumber": "+5511999990001",
                "userFile": {
                    "payload": {
                        "fileUri": "https://example.com/photo.jpg",
                        "mimeType": "image/jpeg"
                    }
                }
            }),
            "message",
        );
        assert_eq!(
            parse_rbm_webhook(&file_raw).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: None,
                text: None,
                file_url: Some("https://example.com/photo.jpg".into()),
                file_mime: Some("image/jpeg".into()),
                location_query: None,
            }
        );

        let loc_raw = wrap_pubsub(
            &json!({
                "senderPhoneNumber": "+5511999990001",
                "location": {
                    "latitude": -23.55,
                    "longitude": -46.63
                }
            }),
            "message",
        );
        assert_eq!(
            parse_rbm_webhook(&loc_raw).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: None,
                text: None,
                file_url: None,
                file_mime: None,
                location_query: Some("-23.55,-46.63".into()),
            }
        );

        let reply_raw = wrap_pubsub(
            &json!({
                "senderPhoneNumber": "+5511999990001",
                "suggestionResponse": {
                    "type": "REPLY",
                    "text": "Confirm",
                    "postbackData": "Confirm"
                }
            }),
            "message",
        );
        assert_eq!(
            parse_rbm_webhook(&reply_raw).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: None,
                text: Some("Confirm".into()),
                file_url: None,
                file_mime: None,
                location_query: None,
            }
        );

        let postback = rbm_payload::encode_click_postback("url", "View offer", "msg-77");
        let click_raw = wrap_pubsub(
            &json!({
                "senderPhoneNumber": "+5511999990001",
                "suggestionResponse": {
                    "type": "ACTION",
                    "text": "View offer",
                    "postbackData": postback
                }
            }),
            "message",
        );
        assert_eq!(
            parse_rbm_webhook(&click_raw).unwrap(),
            ParsedRbmEvent::Click {
                msg_id: "msg-77".into(),
                msisdn: "+5511999990001".into(),
                button_type: "url".into(),
                label: "View offer".into(),
            }
        );
    }

    #[test]
    fn parse_direct_webhooks_and_errors() {
        let direct_read = br#"{"messageId":"m2","msisdn":"+5511999990002","eventType":"READ"}"#;
        assert_eq!(
            parse_rbm_webhook(direct_read).unwrap(),
            ParsedRbmEvent::Read {
                msg_id: "m2".into(),
                msisdn: "+5511999990002".into(),
            }
        );

        let direct_click =
            br#"{"messageId":"m3","msisdn":"+5511999990002","eventType":"CLICK","buttonType":"dial","label":"Call"}"#;
        assert_eq!(
            parse_rbm_webhook(direct_click).unwrap(),
            ParsedRbmEvent::Click {
                msg_id: "m3".into(),
                msisdn: "+5511999990002".into(),
                button_type: "dial".into(),
                label: "Call".into(),
            }
        );

        let direct_msg =
            br#"{"msisdn":"+5511999990002","eventType":"USER_MESSAGE","text":"hello"}"#;
        assert_eq!(
            parse_rbm_webhook(direct_msg).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990002".into(),
                agent_id: None,
                text: Some("hello".into()),
                file_url: None,
                file_mime: None,
                location_query: None,
            }
        );

        let bad_b64 = br#"{"message":{"data":"!!!not-base64!!!"}}"#;
        assert!(matches!(
            parse_rbm_webhook(bad_b64),
            Err(WebhookParseError::InvalidBase64(_))
        ));

        let missing_data = br#"{"message":{}}"#;
        assert_eq!(
            parse_rbm_webhook(missing_data),
            Err(WebhookParseError::MissingData)
        );
    }

    #[test]
    fn pubsub_stack_fast_path_handles_events_and_plain_mo() {
        let del = BASE64_STANDARD.encode(
            br#"{"senderPhoneNumber":"+5511999990001","eventType":"DELIVERED","messageId":"m-fast"}"#,
        );
        let env = format!(r#"{{"message":{{"data":"{del}","attributes":{{"type":"event"}}}}}}"#);
        assert_eq!(
            parse_rbm_webhook(env.as_bytes()).unwrap(),
            ParsedRbmEvent::Delivered {
                msg_id: "m-fast".into(),
                msisdn: "+5511999990001".into(),
            }
        );

        let mo = BASE64_STANDARD.encode(
            br#"{"senderPhoneNumber":"+5511999990001","messageId":"mo-fast","text":"oi tudo bem","agentId":"ag-1"}"#,
        );
        let env_mo = format!(r#"{{"message":{{"data":"{mo}","attributes":{{"type":"message"}}}}}}"#);
        assert_eq!(
            parse_rbm_webhook(env_mo.as_bytes()).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: Some("ag-1".into()),
                text: Some("oi tudo bem".into()),
                file_url: None,
                file_mime: None,
                location_query: None,
            }
        );

        // Event attribute with inner text field must be ignored, not misclassified as UserMessage.
        let ev_with_text = BASE64_STANDARD.encode(
            br#"{"senderPhoneNumber":"+5511999990001","text":"server notice"}"#,
        );
        let env_ev = format!(
            r#"{{"message":{{"data":"{ev_with_text}","attributes":{{"type":"server_event"}}}}}}"#
        );
        assert_eq!(
            parse_rbm_webhook(env_ev.as_bytes()).unwrap(),
            ParsedRbmEvent::Ignored
        );

        // Direct webhook mentioning "message" and "data" in text must NOT be misclassified as Pub/Sub.
        let direct_tricky = br#"{"eventType":"USER_MESSAGE","msisdn":"+5511999990001","text":"see message and data"}"#;
        assert!(!is_pubsub_envelope(direct_tricky));
        assert_eq!(
            parse_rbm_webhook(direct_tricky).unwrap(),
            ParsedRbmEvent::UserMessage {
                msisdn: "+5511999990001".into(),
                agent_id: None,
                text: Some("see message and data".into()),
                file_url: None,
                file_mime: None,
                location_query: None,
            }
        );
    }
}
