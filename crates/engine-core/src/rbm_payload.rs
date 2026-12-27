//! Canonical message schema, fast rich-payload detection, click postback codec,
//! and strict translation to Google RBM `contentMessage` JSON.

use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::phone;

const MAX_TEXT_CHARS: usize = 3072;
const MAX_CARD_TITLE_CHARS: usize = 200;
const MAX_CARD_DESCRIPTION_CHARS: usize = 2000;
const MAX_COPY_TEXT_CHARS: usize = 1024;
const MAX_SUGGESTION_TEXT_CHARS: usize = 25;
const MAX_POSTBACK_BYTES: usize = 2048;
const MAX_CARD_SUGGESTIONS: usize = 4;
const MAX_TOP_LEVEL_SUGGESTIONS: usize = 11;
const MIN_CAROUSEL_CARDS: usize = 2;
const MAX_CAROUSEL_CARDS: usize = 10;

/// Validation error returned when translating a [`CanonicalMessage`] to RBM JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadValidationError {
    EmptyContent,
    TextTooLong { len: usize, max: usize },
    TitleTooLong { len: usize, max: usize },
    DescriptionTooLong { len: usize, max: usize },
    SuggestionTextTooLong { len: usize, max: usize },
    PostbackTooLong { len: usize, max: usize },
    TooManySuggestions {
        count: usize,
        max: usize,
        context: &'static str,
    },
    InvalidUrlScheme { field: &'static str, url: String },
    EmptyCarousel,
    InvalidCarouselSize { count: usize, min: usize, max: usize },
    InvalidCopyText { reason: &'static str },
    MissingField { field: &'static str },
}

impl fmt::Display for PayloadValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyContent => write!(f, "message has no text, media, card, or carousel"),
            Self::TextTooLong { len, max } => {
                write!(f, "text length {len} exceeds maximum of {max} characters")
            }
            Self::TitleTooLong { len, max } => {
                write!(f, "card title length {len} exceeds maximum of {max} characters")
            }
            Self::DescriptionTooLong { len, max } => {
                write!(
                    f,
                    "card description length {len} exceeds maximum of {max} characters"
                )
            }
            Self::SuggestionTextTooLong { len, max } => {
                write!(
                    f,
                    "suggestion label length {len} exceeds Google RBM maximum of {max} characters"
                )
            }
            Self::PostbackTooLong { len, max } => {
                write!(
                    f,
                    "suggestion postbackData size {len} bytes exceeds Google RBM maximum of {max} bytes"
                )
            }
            Self::TooManySuggestions { count, max, context } => {
                write!(
                    f,
                    "{context} has {count} suggestions, exceeding Google RBM maximum of {max}"
                )
            }
            Self::InvalidUrlScheme { field, url } => {
                write!(f, "invalid URL scheme for {field}: {url:?} (expected http:// or https://)")
            }
            Self::EmptyCarousel => write!(f, "carousel must contain between 2 and 10 cards"),
            Self::InvalidCarouselSize { count, min, max } => {
                write!(
                    f,
                    "carousel has {count} cards; Google RBM requires between {min} and {max} cards"
                )
            }
            Self::InvalidCopyText { reason } => write!(f, "invalid copy action text: {reason}"),
            Self::MissingField { field } => write!(f, "missing required field: {field}"),
        }
    }
}

impl std::error::Error for PayloadValidationError {}

/// Canonical outbound message envelope accepted by the engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMessage {
    #[serde(default)]
    pub msisdn: Option<String>,
    #[serde(rename = "type", default)]
    pub msg_type: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub media: Option<MediaSpec>,
    #[serde(default)]
    pub card: Option<CardSpec>,
    #[serde(default)]
    pub carousel: Option<CarouselSpec>,
    #[serde(default)]
    pub suggestions: Option<Vec<SuggestionSpec>>,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub fallback_text: Option<String>,
    #[serde(default)]
    pub transliterate_sms: Option<bool>,
}

/// Media attachment specification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSpec {
    pub url: String,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub height: Option<String>,
    /// Opt-in RBM `forceRefresh` flag (defaults to `false` so Google RBM caches media).
    #[serde(default)]
    pub force_refresh: bool,
}

/// Rich card specification (standalone or carousel item).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardSpec {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub media: Option<MediaSpec>,
    #[serde(default)]
    pub orientation: Option<String>,
    #[serde(default)]
    pub thumbnail_alignment: Option<String>,
    #[serde(default)]
    pub suggestions: Option<Vec<SuggestionSpec>>,
}

/// Carousel specification holding multiple rich cards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarouselSpec {
    #[serde(default)]
    pub card_width: Option<String>,
    pub cards: Vec<CardSpec>,
}

/// Flat suggestion button specification supporting all 6 canonical button types.
///
/// Unknown button types deserialize cleanly and are skipped with a warning during translation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestionSpec {
    #[serde(rename = "type")]
    pub btn_type: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub open_in: Option<String>,
    #[serde(default)]
    pub phone_number: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub start_time: Option<String>,
    #[serde(default)]
    pub end_time: Option<String>,
    #[serde(default)]
    pub copy_text: Option<String>,
}

/// Structured postback payload embedded in RBM action buttons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickPostback {
    pub event: String,
    #[serde(rename = "type")]
    pub btn_type: String,
    pub data: String,
    pub message_id: String,
}

/// Encodes a button click postback as standard base64 JSON.
pub fn encode_click_postback(btn_type: &str, label: &str, msg_id: &str) -> String {
    let payload = ClickPostback {
        event: "click".to_string(),
        btn_type: btn_type.to_string(),
        data: label.to_string(),
        message_id: msg_id.to_string(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    BASE64_STANDARD.encode(bytes)
}

/// Decodes a standard base64 JSON click postback.
pub fn decode_click_postback(b64: &str) -> Option<ClickPostback> {
    let bytes = BASE64_STANDARD.decode(b64.trim()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Zero-allocation result of scanning an incoming JSON message in a single pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastMessageScan<'a> {
    pub msisdn: Option<&'a [u8]>,
    pub id: Option<&'a str>,
    pub is_rich: bool,
}

/// Single-pass SIMD-accelerated scanner that checks for rich/extended keys while extracting
/// `"msisdn"` and `"id"` for simple payloads (jumps directly between quotes via `memchr`).
#[inline]
pub fn scan_fast_message(raw: &[u8]) -> FastMessageScan<'_> {
    let mut result = FastMessageScan::default();
    let len = raw.len();
    let mut i = 0usize;

    while i < len {
        let Some(rel_q) = memchr::memchr(b'"', &raw[i..]) else {
            break;
        };
        let key_start = i + rel_q + 1;
        let mut j = key_start;
        while j < len {
            let Some(rel_end) = memchr::memchr2(b'"', b'\\', &raw[j..]) else {
                j = len;
                break;
            };
            j += rel_end;
            if raw[j] == b'\\' {
                j = (j + 2).min(len);
                continue;
            }
            break;
        }
        if j >= len {
            break;
        }
        let key = &raw[key_start..j];
        i = j + 1;

        // Skip optional whitespace to check if this token is an object key (followed by ':').
        let mut k = i;
        while k < len && matches!(raw[k], b' ' | b'\t' | b'\n' | b'\r') {
            k += 1;
        }
        if k >= len || raw[k] != b':' {
            continue;
        }
        i = k + 1;
        while i < len && matches!(raw[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }

        // Check rich/extended keys first for immediate early exit.
        if is_rich_key(key) {
            result.is_rich = true;
            return result;
        }

        // Capture simple string values for "msisdn" / "id" in the same pass.
        if i < len && raw[i] == b'"' {
            let val_start = i + 1;
            let mut v = val_start;
            while v < len {
                let Some(rel_end) = memchr::memchr2(b'"', b'\\', &raw[v..]) else {
                    v = len;
                    break;
                };
                v += rel_end;
                if raw[v] == b'\\' {
                    v = (v + 2).min(len);
                    continue;
                }
                break;
            }
            if v >= len {
                break;
            }
            let val = &raw[val_start..v];
            if key == b"msisdn" && result.msisdn.is_none() && !val.is_empty() {
                result.msisdn = Some(val);
            } else if key == b"id" && result.id.is_none() && !val.is_empty() {
                if let Ok(s) = std::str::from_utf8(val) {
                    result.id = Some(s);
                }
            }
            i = v + 1;
        }
    }

    result
}

#[inline]
fn is_rich_key(key: &[u8]) -> bool {
    matches!(
        key,
        b"card"
            | b"carousel"
            | b"media"
            | b"suggestions"
            | b"webhook"
            | b"type"
            | b"priority"
            | b"ext_id"
            | b"agent_id"
            | b"campaign_id"
    ) || key.starts_with(b"fallback_")
}

/// Fast single-pass check determining whether `raw` contains rich payload keys.
///
/// Simple payloads such as `{"msisdn":"...","text":"..."}` return `false` and bypass
/// full `serde_json` deserialization.
#[inline]
pub fn is_rich_payload(raw: &[u8]) -> bool {
    scan_fast_message(raw).is_rich
}

/// Translates a [`CanonicalMessage`] into Google RBM `{"contentMessage": ...}` JSON.
pub fn translate_to_rbm(
    msg_id: &str,
    canonical: &CanonicalMessage,
) -> Result<Value, PayloadValidationError> {
    let mut content = Map::new();

    match canonical
        .msg_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("carousel") => {
            let carousel = canonical
                .carousel
                .as_ref()
                .ok_or(PayloadValidationError::MissingField { field: "carousel" })?;
            content.insert("richCard".into(), build_carousel(msg_id, carousel)?);
        }
        Some("card") => {
            let card = canonical
                .card
                .as_ref()
                .ok_or(PayloadValidationError::MissingField { field: "card" })?;
            content.insert("richCard".into(), build_standalone_card(msg_id, card)?);
        }
        Some("media") => {
            let media = canonical
                .media
                .as_ref()
                .ok_or(PayloadValidationError::MissingField { field: "media" })?;
            content.insert("contentInfo".into(), build_content_info("media.url", media)?);
        }
        Some("text") => {
            let text = canonical
                .text
                .as_deref()
                .ok_or(PayloadValidationError::MissingField { field: "text" })?;
            validate_max_chars(text, MAX_TEXT_CHARS, |len, max| {
                PayloadValidationError::TextTooLong { len, max }
            })?;
            content.insert("text".into(), json!(text));
        }
        _ => {
            if let Some(carousel) = &canonical.carousel {
                content.insert("richCard".into(), build_carousel(msg_id, carousel)?);
            } else if let Some(card) = &canonical.card {
                content.insert("richCard".into(), build_standalone_card(msg_id, card)?);
            } else if let Some(media) = &canonical.media {
                content.insert("contentInfo".into(), build_content_info("media.url", media)?);
            } else if let Some(text) = &canonical.text {
                validate_max_chars(text, MAX_TEXT_CHARS, |len, max| {
                    PayloadValidationError::TextTooLong { len, max }
                })?;
                content.insert("text".into(), json!(text));
            } else {
                return Err(PayloadValidationError::EmptyContent);
            }
        }
    }

    if let Some(suggestions) = &canonical.suggestions {
        let translated = translate_suggestions(
            msg_id,
            suggestions,
            MAX_TOP_LEVEL_SUGGESTIONS,
            "message",
        )?;
        if !translated.is_empty() {
            content.insert("suggestions".into(), Value::Array(translated));
        }
    }

    if let Some(ttl) = canonical.ttl.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Ok(json!({ "contentMessage": Value::Object(content), "ttl": ttl }))
    } else {
        Ok(json!({ "contentMessage": Value::Object(content) }))
    }
}

fn validate_max_chars(
    value: &str,
    max: usize,
    make_err: impl FnOnce(usize, usize) -> PayloadValidationError,
) -> Result<(), PayloadValidationError> {
    let len = value.chars().count();
    if len > max {
        Err(make_err(len, max))
    } else {
        Ok(())
    }
}

fn validate_http_url(field: &'static str, url: &str) -> Result<(), PayloadValidationError> {
    let trimmed = url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(())
    } else {
        Err(PayloadValidationError::InvalidUrlScheme {
            field,
            url: url.to_string(),
        })
    }
}

fn normalize_media_height(height: Option<&str>) -> &'static str {
    match height.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("SHORT") => "SHORT",
        Some("TALL") => "TALL",
        Some("MEDIUM") | None => "MEDIUM",
        Some(other) => {
            tracing::warn!(height = other, "unknown media height, defaulting to MEDIUM");
            "MEDIUM"
        }
    }
}

fn normalize_card_orientation(orientation: Option<&str>) -> &'static str {
    match orientation.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("HORIZONTAL") => "HORIZONTAL",
        Some("VERTICAL") | None => "VERTICAL",
        Some(other) => {
            tracing::warn!(
                orientation = other,
                "unknown card orientation, defaulting to VERTICAL"
            );
            "VERTICAL"
        }
    }
}

fn normalize_thumbnail_alignment(alignment: Option<&str>) -> &'static str {
    match alignment.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("RIGHT") => "RIGHT",
        Some("LEFT") | None => "LEFT",
        Some(other) => {
            tracing::warn!(
                alignment = other,
                "unknown thumbnail alignment, defaulting to LEFT"
            );
            "LEFT"
        }
    }
}

fn normalize_card_width(width: Option<&str>) -> &'static str {
    match width.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("SMALL") => "SMALL",
        Some("MEDIUM") | None => "MEDIUM",
        Some(other) => {
            tracing::warn!(
                card_width = other,
                "unknown carousel card width, defaulting to MEDIUM"
            );
            "MEDIUM"
        }
    }
}

fn build_content_info(field: &'static str, media: &MediaSpec) -> Result<Value, PayloadValidationError> {
    validate_http_url(field, &media.url)?;
    Ok(json!({
        "fileUrl": media.url.trim(),
        "forceRefresh": media.force_refresh,
    }))
}

fn build_card_content(
    msg_id: &str,
    card: &CardSpec,
    url_field: &'static str,
) -> Result<Value, PayloadValidationError> {
    let mut card_content = Map::new();

    if let Some(title) = &card.title {
        validate_max_chars(title, MAX_CARD_TITLE_CHARS, |len, max| {
            PayloadValidationError::TitleTooLong { len, max }
        })?;
        card_content.insert("title".into(), json!(title));
    }

    if let Some(description) = &card.description {
        validate_max_chars(description, MAX_CARD_DESCRIPTION_CHARS, |len, max| {
            PayloadValidationError::DescriptionTooLong { len, max }
        })?;
        card_content.insert("description".into(), json!(description));
    }

    if let Some(media) = &card.media {
        let content_info = build_content_info(url_field, media)?;
        card_content.insert(
            "media".into(),
            json!({
                "height": normalize_media_height(media.height.as_deref()),
                "contentInfo": content_info,
            }),
        );
    }

    if let Some(suggestions) = &card.suggestions {
        let translated =
            translate_suggestions(msg_id, suggestions, MAX_CARD_SUGGESTIONS, "card")?;
        if !translated.is_empty() {
            card_content.insert("suggestions".into(), Value::Array(translated));
        }
    }

    Ok(Value::Object(card_content))
}

fn build_standalone_card(msg_id: &str, card: &CardSpec) -> Result<Value, PayloadValidationError> {
    let orientation = normalize_card_orientation(card.orientation.as_deref());
    let mut standalone = Map::new();
    standalone.insert("cardOrientation".into(), json!(orientation));
    if orientation == "HORIZONTAL" {
        let alignment = normalize_thumbnail_alignment(card.thumbnail_alignment.as_deref());
        standalone.insert("thumbnailImageAlignment".into(), json!(alignment));
    }
    standalone.insert(
        "cardContent".into(),
        build_card_content(msg_id, card, "card.media.url")?,
    );
    Ok(json!({ "standaloneCard": Value::Object(standalone) }))
}

fn build_carousel(msg_id: &str, carousel: &CarouselSpec) -> Result<Value, PayloadValidationError> {
    if carousel.cards.is_empty() {
        return Err(PayloadValidationError::EmptyCarousel);
    }
    if carousel.cards.len() < MIN_CAROUSEL_CARDS || carousel.cards.len() > MAX_CAROUSEL_CARDS {
        return Err(PayloadValidationError::InvalidCarouselSize {
            count: carousel.cards.len(),
            min: MIN_CAROUSEL_CARDS,
            max: MAX_CAROUSEL_CARDS,
        });
    }

    let mut card_contents = Vec::with_capacity(carousel.cards.len());
    for card in &carousel.cards {
        card_contents.push(build_card_content(msg_id, card, "carousel.cards.media.url")?);
    }

    Ok(json!({
        "carouselCard": {
            "cardWidth": normalize_card_width(carousel.card_width.as_deref()),
            "cardContents": card_contents,
        }
    }))
}

fn validate_suggestion_fields(
    label: &str,
    postback: &str,
) -> Result<(), PayloadValidationError> {
    let label_len = label.chars().count();
    if label_len > MAX_SUGGESTION_TEXT_CHARS {
        return Err(PayloadValidationError::SuggestionTextTooLong {
            len: label_len,
            max: MAX_SUGGESTION_TEXT_CHARS,
        });
    }
    if postback.len() > MAX_POSTBACK_BYTES {
        return Err(PayloadValidationError::PostbackTooLong {
            len: postback.len(),
            max: MAX_POSTBACK_BYTES,
        });
    }
    Ok(())
}

fn translate_suggestions(
    msg_id: &str,
    suggestions: &[SuggestionSpec],
    max_suggestions: usize,
    context: &'static str,
) -> Result<Vec<Value>, PayloadValidationError> {
    let mut out = Vec::with_capacity(suggestions.len().min(max_suggestions));

    for s in suggestions {
        let kind = s.btn_type.trim().to_ascii_lowercase();
        match kind.as_str() {
            "reply" => {
                let label = s.text.as_deref().map(str::trim).unwrap_or("");
                if label.is_empty() {
                    tracing::warn!("skipping reply suggestion with empty text");
                    continue;
                }
                validate_suggestion_fields(label, label)?;
                out.push(json!({
                    "reply": {
                        "text": label,
                        "postbackData": label,
                    }
                }));
            }
            "url" => {
                let url = s.url.as_deref().map(str::trim).unwrap_or("");
                validate_http_url("suggestions.url", url)?;
                let label = s
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .unwrap_or(url);
                let postback = encode_click_postback("url", label, msg_id);
                validate_suggestion_fields(label, &postback)?;
                let open_browser = s
                    .open_in
                    .as_deref()
                    .map(|v| v.trim().eq_ignore_ascii_case("browser"))
                    .unwrap_or(false);

                let open_url_action = if open_browser {
                    json!({
                        "url": url,
                        "application": "BROWSER",
                    })
                } else {
                    json!({
                        "url": url,
                        "application": "WEBVIEW",
                        "webviewViewMode": "FULL",
                    })
                };

                out.push(json!({
                    "action": {
                        "text": label,
                        "postbackData": postback,
                        "openUrlAction": open_url_action,
                    }
                }));
            }
            "dial" => {
                let raw_phone = s.phone_number.as_deref().unwrap_or("");
                let normalized_phone = phone::normalize_dial_phone(raw_phone);
                if normalized_phone.is_empty() {
                    return Err(PayloadValidationError::MissingField {
                        field: "suggestions.phone_number",
                    });
                }
                let raw_label = s.text.as_deref().unwrap_or("");
                let label = if phone::is_phone_label(raw_label, raw_phone)
                    || phone::is_phone_label(raw_label, &normalized_phone)
                {
                    normalized_phone.clone()
                } else {
                    raw_label.trim().to_string()
                };
                let postback = encode_click_postback("dial", &label, msg_id);
                validate_suggestion_fields(&label, &postback)?;

                out.push(json!({
                    "action": {
                        "text": label,
                        "postbackData": postback,
                        "dialAction": {
                            "phoneNumber": normalized_phone,
                        },
                    }
                }));
            }
            "location" => {
                let query = s.query.as_deref().map(str::trim).unwrap_or("");
                if query.is_empty() {
                    return Err(PayloadValidationError::MissingField {
                        field: "suggestions.query",
                    });
                }
                let label = s
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .unwrap_or(query);
                let postback = encode_click_postback("location", label, msg_id);
                validate_suggestion_fields(label, &postback)?;

                out.push(json!({
                    "action": {
                        "text": label,
                        "postbackData": postback,
                        "viewLocationAction": {
                            "query": query,
                        },
                    }
                }));
            }
            "event" => {
                let start_time = s.start_time.as_deref().map(str::trim).unwrap_or("");
                let end_time = s.end_time.as_deref().map(str::trim).unwrap_or("");
                if start_time.is_empty() || end_time.is_empty() {
                    tracing::warn!(
                        start_time = start_time,
                        end_time = end_time,
                        "dropping calendar event suggestion missing start_time or end_time"
                    );
                    continue;
                }
                let title = s.title.as_deref().map(str::trim).unwrap_or("");
                let description = s.description.as_deref().map(str::trim).unwrap_or("");
                let fallback_label = if !title.is_empty() { title } else { "Event" };
                let label = s
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .unwrap_or(fallback_label);
                let postback = encode_click_postback("event", label, msg_id);
                validate_suggestion_fields(label, &postback)?;

                let mut event_obj = Map::new();
                event_obj.insert("startTime".into(), json!(start_time));
                event_obj.insert("endTime".into(), json!(end_time));
                if !title.is_empty() {
                    event_obj.insert("title".into(), json!(title));
                }
                if !description.is_empty() {
                    event_obj.insert("description".into(), json!(description));
                }

                out.push(json!({
                    "action": {
                        "text": label,
                        "postbackData": postback,
                        "createCalendarEventAction": Value::Object(event_obj),
                    }
                }));
            }
            "copy" => {
                let copy_text = s.copy_text.as_deref().unwrap_or("");
                if copy_text.trim().is_empty() {
                    return Err(PayloadValidationError::InvalidCopyText {
                        reason: "copy_text must not be empty",
                    });
                }
                let len = copy_text.chars().count();
                if len > MAX_COPY_TEXT_CHARS {
                    return Err(PayloadValidationError::InvalidCopyText {
                        reason: "copy_text exceeds 1024 characters",
                    });
                }
                let label = s
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .unwrap_or("Copy");
                let postback = encode_click_postback("copy", label, msg_id);
                validate_suggestion_fields(label, &postback)?;

                out.push(json!({
                    "action": {
                        "text": label,
                        "postbackData": postback,
                        "copyAction": {
                            "copyText": {
                                "text": copy_text,
                            },
                        },
                    }
                }));
            }
            _ => {
                tracing::warn!(btn_type = s.btn_type.as_str(), "skipping unknown suggestion type");
            }
        }
    }

    if out.len() > max_suggestions {
        return Err(PayloadValidationError::TooManySuggestions {
            count: out.len(),
            max: max_suggestions,
            context,
        });
    }

    Ok(out)
}

/// Ensures an outbound RBM dispatch payload strictly conforms to Google RBM v1
/// (`{"contentMessage": ..., "ttl": "<secs>s"}`) without client-only envelope fields
/// (`msisdn`, `webhook`, `priority`, `fallback_*`).
pub fn prepare_rbm_dispatch_body(payload: &Bytes, default_ttl_secs: Option<u64>) -> Bytes {
    let raw = payload.as_ref();
    let has_content_msg = memmem::find(raw, br#""contentMessage""#).is_some();
    if has_content_msg {
        let Some(secs) = default_ttl_secs.filter(|&s| s > 0) else {
            return payload.clone();
        };
        if memmem::find(raw, br#""ttl""#).is_some() {
            return payload.clone();
        }
        // Inject top-level "ttl":"<secs>s" before the closing brace without full re-parse.
        if let Some(close_pos) = memchr::memrchr(b'}', raw) {
            let mut out = Vec::with_capacity(raw.len() + 24);
            out.extend_from_slice(&raw[..close_pos]);
            out.extend_from_slice(br#","ttl":""#);
            out.extend_from_slice(secs.to_string().as_bytes());
            out.extend_from_slice(br#"s"}"#);
            return Bytes::from(out);
        }
        return payload.clone();
    }

    // Fast path for simple unescaped JSON payloads `{"msisdn":"...","text":"..."}`.
    if memchr::memchr(b'\\', raw).is_none() {
        if let Some(text_slice) = extract_simple_text_value(raw) {
            let mut out = Vec::with_capacity(text_slice.len() + 48);
            out.extend_from_slice(br#"{"contentMessage":{"text":""#);
            out.extend_from_slice(text_slice);
            if let Some(secs) = default_ttl_secs.filter(|&s| s > 0) {
                out.extend_from_slice(br#""},"ttl":""#);
                out.extend_from_slice(secs.to_string().as_bytes());
                out.extend_from_slice(br#"s"}"#);
            } else {
                out.extend_from_slice(br#""}}"#);
            }
            return Bytes::from(out);
        }
    }

    // General JSON fallback (escaped strings, nested fields).
    if let Ok(v) = serde_json::from_slice::<Value>(raw) {
        if let Some(obj) = v.as_object() {
            if let Some(cm) = obj.get("contentMessage") {
                let mut root = Map::new();
                root.insert("contentMessage".into(), cm.clone());
                if let Some(ttl) = obj.get("ttl") {
                    root.insert("ttl".into(), ttl.clone());
                } else if let Some(secs) = default_ttl_secs.filter(|&s| s > 0) {
                    root.insert("ttl".into(), json!(format!("{secs}s")));
                }
                if let Ok(vec) = serde_json::to_vec(&Value::Object(root)) {
                    return Bytes::from(vec);
                }
            } else if let Some(text) = obj.get("text").and_then(Value::as_str) {
                let mut root = Map::new();
                root.insert("contentMessage".into(), json!({ "text": text }));
                if let Some(ttl) = obj.get("ttl").and_then(Value::as_str) {
                    root.insert("ttl".into(), json!(ttl));
                } else if let Some(secs) = default_ttl_secs.filter(|&s| s > 0) {
                    root.insert("ttl".into(), json!(format!("{secs}s")));
                }
                if let Ok(vec) = serde_json::to_vec(&Value::Object(root)) {
                    return Bytes::from(vec);
                }
            }
        }
    }

    payload.clone()
}

#[inline]
fn extract_simple_text_value(raw: &[u8]) -> Option<&[u8]> {
    let key = br#""text""#;
    let pos = memmem::find(raw, key)?;
    let mut i = pos + key.len();
    while i < raw.len() && matches!(raw[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= raw.len() || raw[i] != b':' {
        return None;
    }
    i += 1;
    while i < raw.len() && matches!(raw[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= raw.len() || raw[i] != b'"' {
        return None;
    }
    let start = i + 1;
    let end_rel = memchr::memchr(b'"', &raw[start..])?;
    Some(&raw[start..start + end_rel])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_rich_payload_detection() {
        assert!(!is_rich_payload(br#"{"msisdn":"+5511999998888","text":"hello"}"#));
        assert!(!is_rich_payload(
            br#"{"msisdn":"+5511999998888","text":"your card is ready"}"#
        ));
        assert!(is_rich_payload(br#"{"msisdn":"+5511999998888","card":{"title":"Hi"}}"#));
        assert!(is_rich_payload(br#"{"carousel":{"cards":[]}}"#));
        assert!(is_rich_payload(br#"{"media":{"url":"https://example.com/a.png"}}"#));
        assert!(is_rich_payload(br#"{"text":"hi","suggestions":[]}"#));
        assert!(is_rich_payload(br#"{"text":"hi","webhook":"https://example.com/cb"}"#));
        assert!(is_rich_payload(br#"{"text":"hi","fallback_sms":"plain"}"#));
        assert!(is_rich_payload(br#"{"type":"text","text":"hi"}"#));
    }

    #[test]
    fn postback_roundtrip() {
        let encoded = encode_click_postback("url", "Open", "msg-42");
        let decoded = decode_click_postback(&encoded).expect("valid postback");
        assert_eq!(
            decoded,
            ClickPostback {
                event: "click".to_string(),
                btn_type: "url".to_string(),
                data: "Open".to_string(),
                message_id: "msg-42".to_string(),
            }
        );
        assert_eq!(decode_click_postback("not-valid-base64!!!"), None);
    }

    #[test]
    fn translate_text_and_length_limit() {
        let ok = CanonicalMessage {
            text: Some("Olá".repeat(10)),
            ..Default::default()
        };
        let out = translate_to_rbm("m1", &ok).expect("valid text");
        assert_eq!(out["contentMessage"]["text"], "Olá".repeat(10));

        let too_long = CanonicalMessage {
            text: Some("a".repeat(MAX_TEXT_CHARS + 1)),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("m1", &too_long),
            Err(PayloadValidationError::TextTooLong {
                len: MAX_TEXT_CHARS + 1,
                max: MAX_TEXT_CHARS,
            })
        );
    }

    #[test]
    fn translate_media_and_scheme_validation() {
        let ok = CanonicalMessage {
            media: Some(MediaSpec {
                url: "https://example.com/image.png".to_string(),
                mime_type: Some("image/png".to_string()),
                height: Some("TALL".to_string()),
                force_refresh: false,
            }),
            ..Default::default()
        };
        let out = translate_to_rbm("m2", &ok).expect("valid media");
        assert_eq!(
            out["contentMessage"]["contentInfo"]["fileUrl"],
            "https://example.com/image.png"
        );
        assert_eq!(out["contentMessage"]["contentInfo"]["forceRefresh"], false);

        let opt_in = CanonicalMessage {
            media: Some(MediaSpec {
                url: "https://example.com/image.png".to_string(),
                force_refresh: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let out_refresh = translate_to_rbm("m2b", &opt_in).expect("valid opt-in forceRefresh");
        assert_eq!(
            out_refresh["contentMessage"]["contentInfo"]["forceRefresh"],
            true
        );

        let bad = CanonicalMessage {
            media: Some(MediaSpec {
                url: "ftp://example.com/image.png".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            translate_to_rbm("m2", &bad),
            Err(PayloadValidationError::InvalidUrlScheme { field: "media.url", .. })
        ));
    }

    #[test]
    fn translate_standalone_card_orientation_alignment() {
        let vertical = CanonicalMessage {
            card: Some(CardSpec {
                title: Some("Title".to_string()),
                description: Some("Desc".to_string()),
                orientation: Some("VERTICAL".to_string()),
                thumbnail_alignment: Some("RIGHT".to_string()),
                media: Some(MediaSpec {
                    url: "https://example.com/banner.jpg".to_string(),
                    mime_type: None,
                    height: Some("SHORT".to_string()),
                    force_refresh: false,
                }),
                suggestions: None,
            }),
            ..Default::default()
        };
        let v_out = translate_to_rbm("c1", &vertical).expect("valid vertical card");
        let v_card = &v_out["contentMessage"]["richCard"]["standaloneCard"];
        assert_eq!(v_card["cardOrientation"], "VERTICAL");
        assert!(v_card.get("thumbnailImageAlignment").is_none());
        assert_eq!(v_card["cardContent"]["media"]["height"], "SHORT");

        let horizontal = CanonicalMessage {
            card: Some(CardSpec {
                title: Some("H Title".to_string()),
                orientation: Some("HORIZONTAL".to_string()),
                thumbnail_alignment: Some("RIGHT".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let h_out = translate_to_rbm("c2", &horizontal).expect("valid horizontal card");
        let h_card = &h_out["contentMessage"]["richCard"]["standaloneCard"];
        assert_eq!(h_card["cardOrientation"], "HORIZONTAL");
        assert_eq!(h_card["thumbnailImageAlignment"], "RIGHT");
    }

    #[test]
    fn translate_carousel_and_empty_error() {
        let empty = CanonicalMessage {
            carousel: Some(CarouselSpec {
                card_width: Some("SMALL".to_string()),
                cards: vec![],
            }),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("k0", &empty),
            Err(PayloadValidationError::EmptyCarousel)
        );

        let ok = CanonicalMessage {
            carousel: Some(CarouselSpec {
                card_width: Some("SMALL".to_string()),
                cards: vec![
                    CardSpec {
                        title: Some("Card 1".to_string()),
                        ..Default::default()
                    },
                    CardSpec {
                        title: Some("Card 2".to_string()),
                        ..Default::default()
                    },
                ],
            }),
            ..Default::default()
        };
        let out = translate_to_rbm("k1", &ok).expect("valid carousel");
        let carousel = &out["contentMessage"]["richCard"]["carouselCard"];
        assert_eq!(carousel["cardWidth"], "SMALL");
        assert_eq!(carousel["cardContents"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn translate_all_six_suggestion_types_and_skip_unknown() {
        let msg = CanonicalMessage {
            text: Some("Choose".to_string()),
            suggestions: Some(vec![
                SuggestionSpec {
                    btn_type: "reply".to_string(),
                    text: Some("Yes".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "url".to_string(),
                    text: Some("Webview".to_string()),
                    url: Some("https://example.com/app".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "url".to_string(),
                    text: Some("Browser".to_string()),
                    url: Some("http://example.com/ext".to_string()),
                    open_in: Some("browser".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "dial".to_string(),
                    text: Some("Fale conosco".to_string()),
                    phone_number: Some("+55 0800 123 4567".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "dial".to_string(),
                    text: Some("+55 0800 123 4567".to_string()),
                    phone_number: Some("+5508001234567".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "location".to_string(),
                    text: Some("Store".to_string()),
                    query: Some("Av Paulista, 1000".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "event".to_string(),
                    text: Some("Drop me".to_string()),
                    title: Some("Incomplete".to_string()),
                    start_time: Some("2026-12-22T10:00:00Z".to_string()),
                    end_time: None,
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "event".to_string(),
                    text: Some("Schedule".to_string()),
                    title: Some("Demo".to_string()),
                    description: Some("Product walkthrough".to_string()),
                    start_time: Some("2026-12-22T10:00:00Z".to_string()),
                    end_time: Some("2026-12-22T11:00:00Z".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "copy".to_string(),
                    text: Some("Copy code".to_string()),
                    copy_text: Some("PROMO2026".to_string()),
                    ..Default::default()
                },
                SuggestionSpec {
                    btn_type: "unknown_future_type".to_string(),
                    text: Some("Ignored".to_string()),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };

        let out = translate_to_rbm("msg-99", &msg).expect("valid rich message");
        let list = out["contentMessage"]["suggestions"].as_array().unwrap();
        // 10 inputs minus 1 incomplete event minus 1 unknown type = 8
        assert_eq!(list.len(), 8);

        assert_eq!(list[0]["reply"]["text"], "Yes");
        assert_eq!(list[0]["reply"]["postbackData"], "Yes");

        assert_eq!(list[1]["action"]["openUrlAction"]["application"], "WEBVIEW");
        assert_eq!(list[1]["action"]["openUrlAction"]["webviewViewMode"], "FULL");
        let pb = decode_click_postback(list[1]["action"]["postbackData"].as_str().unwrap())
            .expect("url postback");
        assert_eq!(pb.btn_type, "url");
        assert_eq!(pb.data, "Webview");
        assert_eq!(pb.message_id, "msg-99");

        assert_eq!(list[2]["action"]["openUrlAction"]["application"], "BROWSER");
        assert!(list[2]["action"]["openUrlAction"].get("webviewViewMode").is_none());

        assert_eq!(list[3]["action"]["text"], "Fale conosco");
        assert_eq!(list[3]["action"]["dialAction"]["phoneNumber"], "08001234567");

        assert_eq!(list[4]["action"]["text"], "08001234567");
        assert_eq!(list[4]["action"]["dialAction"]["phoneNumber"], "08001234567");

        assert_eq!(
            list[5]["action"]["viewLocationAction"]["query"],
            "Av Paulista, 1000"
        );

        assert_eq!(
            list[6]["action"]["createCalendarEventAction"]["startTime"],
            "2026-12-22T10:00:00Z"
        );
        assert_eq!(
            list[6]["action"]["createCalendarEventAction"]["endTime"],
            "2026-12-22T11:00:00Z"
        );

        assert_eq!(list[7]["action"]["copyAction"]["copyText"]["text"], "PROMO2026");
    }

    #[test]
    fn copy_action_validation_errors() {
        let empty = CanonicalMessage {
            text: Some("Code".to_string()),
            suggestions: Some(vec![SuggestionSpec {
                btn_type: "copy".to_string(),
                copy_text: Some("   ".to_string()),
                ..Default::default()
            }]),
            ..Default::default()
        };
        assert!(matches!(
            translate_to_rbm("m1", &empty),
            Err(PayloadValidationError::InvalidCopyText { .. })
        ));

        let too_long = CanonicalMessage {
            text: Some("Code".to_string()),
            suggestions: Some(vec![SuggestionSpec {
                btn_type: "copy".to_string(),
                copy_text: Some("x".repeat(MAX_COPY_TEXT_CHARS + 1)),
                ..Default::default()
            }]),
            ..Default::default()
        };
        assert!(matches!(
            translate_to_rbm("m1", &too_long),
            Err(PayloadValidationError::InvalidCopyText { .. })
        ));
    }

    #[test]
    fn single_pass_scan_fast_message() {
        let simple = br#"{"msisdn":"+5511999990001","text":"hello world"}"#;
        let s = scan_fast_message(simple);
        assert!(!s.is_rich);
        assert_eq!(s.msisdn, Some(b"+5511999990001".as_slice()));
        assert_eq!(s.id, None);

        let with_id = br#"{ "id" : "msg-42" , "msisdn" : "+5511988887777", "text": "type is ok in value" }"#;
        let s2 = scan_fast_message(with_id);
        assert!(!s2.is_rich);
        assert_eq!(s2.msisdn, Some(b"+5511988887777".as_slice()));
        assert_eq!(s2.id, Some("msg-42"));

        for rich in [
            br#"{"msisdn":"+5511999990001","card":{"title":"hi"}}"#.as_slice(),
            br#"{"msisdn":"+5511999990001","webhook":{"url":"http://x"}}"#.as_slice(),
            br#"{"msisdn":"+5511999990001","priority":"high"}"#.as_slice(),
            br#"{"msisdn":"+5511999990001","fallback_channel":"sms"}"#.as_slice(),
            br#"{"msisdn":"+5511999990001","type":"card"}"#.as_slice(),
        ] {
            assert!(scan_fast_message(rich).is_rich, "expected rich: {}", String::from_utf8_lossy(rich));
        }
    }

    #[test]
    fn enforces_google_rbm_v1_strict_caps_and_wraps_dispatch_body() {
        // 1-card carousel rejected (Google RBM requires 2..=10)
        let one_card = CanonicalMessage {
            carousel: Some(CarouselSpec {
                card_width: None,
                cards: vec![CardSpec {
                    title: Some("Only one".into()),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("c1", &one_card),
            Err(PayloadValidationError::InvalidCarouselSize {
                count: 1,
                min: 2,
                max: 10,
            })
        );

        // 11-card carousel rejected
        let eleven_cards = CanonicalMessage {
            carousel: Some(CarouselSpec {
                card_width: None,
                cards: (0..11)
                    .map(|i| CardSpec {
                        title: Some(format!("Card {i}")),
                        ..Default::default()
                    })
                    .collect(),
            }),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("c11", &eleven_cards),
            Err(PayloadValidationError::InvalidCarouselSize {
                count: 11,
                min: 2,
                max: 10,
            })
        );

        // Suggestion label > 25 chars rejected
        let long_chip = CanonicalMessage {
            text: Some("Hi".into()),
            suggestions: Some(vec![SuggestionSpec {
                btn_type: "reply".into(),
                text: Some("a".repeat(26)),
                ..Default::default()
            }]),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("s1", &long_chip),
            Err(PayloadValidationError::SuggestionTextTooLong { len: 26, max: 25 })
        );

        // Card > 4 suggestions rejected
        let five_card_sugs = CanonicalMessage {
            card: Some(CardSpec {
                title: Some("Title".into()),
                suggestions: Some(
                    (0..5)
                        .map(|i| SuggestionSpec {
                            btn_type: "reply".into(),
                            text: Some(format!("Opt {i}")),
                            ..Default::default()
                        })
                        .collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("cs5", &five_card_sugs),
            Err(PayloadValidationError::TooManySuggestions {
                count: 5,
                max: 4,
                context: "card",
            })
        );

        // Top-level > 11 suggestions rejected
        let twelve_sugs = CanonicalMessage {
            text: Some("Pick".into()),
            suggestions: Some(
                (0..12)
                    .map(|i| SuggestionSpec {
                        btn_type: "reply".into(),
                        text: Some(format!("Opt {i}")),
                        ..Default::default()
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        assert_eq!(
            translate_to_rbm("ts12", &twelve_sugs),
            Err(PayloadValidationError::TooManySuggestions {
                count: 12,
                max: 11,
                context: "message",
            })
        );

        // prepare_rbm_dispatch_body wraps simple JSON into strict RBM v1 + ttl
        let simple = Bytes::from_static(r#"{"msisdn":"+5511999990001","text":"Olá RCS"}"#.as_bytes());
        let wrapped = prepare_rbm_dispatch_body(&simple, Some(30));
        let v: Value = serde_json::from_slice(&wrapped).unwrap();
        assert_eq!(v["contentMessage"]["text"], "Olá RCS");
        assert_eq!(v["ttl"], "30s");
        assert!(v.get("msisdn").is_none());

        // Injects ttl on already-translated contentMessage lacking ttl
        let translated = Bytes::from_static(br#"{"contentMessage":{"text":"Already"}}"#);
        let with_ttl = prepare_rbm_dispatch_body(&translated, Some(45));
        let v2: Value = serde_json::from_slice(&with_ttl).unwrap();
        assert_eq!(v2["contentMessage"]["text"], "Already");
        assert_eq!(v2["ttl"], "45s");
    }
}
