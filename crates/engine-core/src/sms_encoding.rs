//! GSM 03.38 (GSM-7), UCS-2 (UTF-16BE), Unicode NFC normalization, PT-BR transliteration,
//! and grapheme-safe multipart UDH SMS segmentation for RCS-to-SMS fallback delivery.

use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

/// Safety cap on multipart SMS segments per message (prevents unbounded SMS billing bombs).
pub const MAX_SMS_SEGMENTS: usize = 10;
const BLANK_FALLBACK_PLACEHOLDER: &str = "Mensagem RCS";

/// SMS character encoding selected for SMPP `data_coding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsEncoding {
    /// GSM 03.38 default 7-bit alphabet (`data_coding = 0x00`).
    Gsm7,
    /// UCS-2 / UTF-16BE (`data_coding = 0x08`).
    Ucs2,
}

impl SmsEncoding {
    /// Returns the SMPP 3.4 `data_coding` octet for this encoding.
    #[inline]
    pub const fn data_coding(self) -> u8 {
        match self {
            Self::Gsm7 => 0x00,
            Self::Ucs2 => 0x08,
        }
    }
}

/// A single SMPP `submit_sm` segment ready for transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsSegment {
    pub encoding: SmsEncoding,
    pub data_coding: u8,
    /// Optional 6-byte concatenated SMS UDH: `[0x05, 0x00, 0x03, ref, total, part]`.
    pub udh: Option<[u8; 6]>,
    /// Encoded segment payload bytes (without UDH).
    pub payload: Vec<u8>,
    /// Original (or transliterated) slice of text carried by this segment.
    pub text: String,
    pub part_num: u8,
    pub total_parts: u8,
    pub ref_num: u8,
}

impl SmsSegment {
    /// Returns the SMPP `esm_class` byte (`0x40` UDHI bit set when UDH is present).
    #[inline]
    pub const fn esm_class(&self) -> u8 {
        if self.udh.is_some() {
            0x40
        } else {
            0x00
        }
    }

    /// Returns the complete `short_message` bytes with UDH prepended when multipart.
    pub fn full_body(&self) -> Vec<u8> {
        match self.udh {
            Some(udh) => {
                let mut out = Vec::with_capacity(udh.len() + self.payload.len());
                out.extend_from_slice(&udh);
                out.extend_from_slice(&self.payload);
                out
            }
            None => self.payload.clone(),
        }
    }
}

/// GSM 03.38 basic character set mapped to its single-byte code (or `None`).
#[inline]
pub fn gsm7_basic_byte(ch: char) -> Option<u8> {
    let b = match ch {
        '@' => 0x00,
        '£' => 0x01,
        '$' => 0x02,
        '¥' => 0x03,
        'è' => 0x04,
        'é' => 0x05,
        'ù' => 0x06,
        'ì' => 0x07,
        'ò' => 0x08,
        'Ç' => 0x09,
        '\n' => 0x0A,
        'Ø' => 0x0B,
        'ø' => 0x0C,
        '\r' => 0x0D,
        'Å' => 0x0E,
        'å' => 0x0F,
        'Δ' => 0x10,
        '_' => 0x11,
        'Φ' => 0x12,
        'Γ' => 0x13,
        'Λ' => 0x14,
        'Ω' => 0x15,
        'Π' => 0x16,
        'Ψ' => 0x17,
        'Σ' => 0x18,
        'Θ' => 0x19,
        'Ξ' => 0x1A,
        'Æ' => 0x1C,
        'æ' => 0x1D,
        'ß' => 0x1E,
        'É' => 0x1F,
        ' ' => 0x20,
        '!' => 0x21,
        '"' => 0x22,
        '#' => 0x23,
        '¤' => 0x24,
        '%' => 0x25,
        '&' => 0x26,
        '\'' => 0x27,
        '(' => 0x28,
        ')' => 0x29,
        '*' => 0x2A,
        '+' => 0x2B,
        ',' => 0x2C,
        '-' => 0x2D,
        '.' => 0x2E,
        '/' => 0x2F,
        '0'..='9' => ch as u8,
        ':' => 0x3A,
        ';' => 0x3B,
        '<' => 0x3C,
        '=' => 0x3D,
        '>' => 0x3E,
        '?' => 0x3F,
        '¡' => 0x40,
        'A'..='Z' => ch as u8,
        'Ä' => 0x5B,
        'Ö' => 0x5C,
        'Ñ' => 0x5D,
        'Ü' => 0x5E,
        '§' => 0x5F,
        '¿' => 0x60,
        'a'..='z' => ch as u8,
        'ä' => 0x7B,
        'ö' => 0x7C,
        'ñ' => 0x7D,
        'ü' => 0x7E,
        'à' => 0x7F,
        _ => return None,
    };
    Some(b)
}

/// GSM 03.38 extended table characters (prefixed with `0x1B`, costing 2 septets).
#[inline]
pub fn gsm7_ext_byte(ch: char) -> Option<u8> {
    let b = match ch {
        '\u{000C}' => 0x0A, // form feed
        '^' => 0x14,
        '{' => 0x28,
        '}' => 0x29,
        '\\' => 0x2F,
        '[' => 0x3C,
        '~' => 0x3D,
        ']' => 0x3E,
        '|' => 0x40,
        '€' => 0x65,
        _ => return None,
    };
    Some(b)
}

/// Returns the number of septets required for `ch` in GSM-7 (`1` basic, `2` extended),
/// or `None` if `ch` requires UCS-2.
#[inline]
pub fn gsm7_septet_len(ch: char) -> Option<usize> {
    if gsm7_basic_byte(ch).is_some() {
        Some(1)
    } else if gsm7_ext_byte(ch).is_some() {
        Some(2)
    } else {
        None
    }
}

/// Returns `true` if every character in `text` is representable in GSM 03.38.
pub fn is_gsm7(text: &str) -> bool {
    text.chars().all(|c| gsm7_septet_len(c).is_some())
}

/// Counts GSM-7 septets if `text` fits entirely in GSM 03.38, else `None`.
pub fn gsm7_septet_count(text: &str) -> Option<usize> {
    let mut total = 0usize;
    for ch in text.chars() {
        total += gsm7_septet_len(ch)?;
    }
    Some(total)
}

/// Normalizes to Unicode NFC, transliterates common Latin/PT-BR accents & punctuation,
/// and drops emojis/non-GSM characters so outbound fallback SMS stays within GSM-7 whenever possible.
pub fn transliterate_to_gsm7(text: &str) -> String {
    let nfc: String = text.nfc().collect();
    let mut out = String::with_capacity(nfc.len());
    for ch in nfc.chars() {
        if gsm7_septet_len(ch).is_some() {
            // Keep GSM-7 native characters (note: 'é', 'Ç', 'à' are native GSM-7,
            // while lowercase 'ç' and 'ã'/'õ'/'â'/'ê'/'ô'/'á'/'í'/'ó'/'ú' are not).
            out.push(ch);
            continue;
        }
        match ch {
            'á' | 'â' | 'ã' | 'ª' | 'ā' | 'ă' => out.push('a'),
            'Á' | 'À' | 'Â' | 'Ã' | 'Ā' | 'Ă' => out.push('A'),
            'ê' | 'ë' | 'ē' | 'ĕ' => out.push('e'),
            'È' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' => out.push('E'),
            'í' | 'î' | 'ï' | 'ī' => out.push('i'),
            'Í' | 'Ì' | 'Î' | 'Ï' | 'Ī' => out.push('I'),
            'ó' | 'ô' | 'õ' | 'º' | 'ō' => out.push('o'),
            'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ō' => out.push('O'),
            'ú' | 'û' | 'ū' => out.push('u'),
            'Ú' | 'Ù' | 'Û' | 'Ū' => out.push('U'),
            'ç' | 'ć' | 'č' => out.push('c'),
            'Ć' | 'Č' => out.push('C'),
            'ý' | 'ÿ' => out.push('y'),
            'Ý' => out.push('Y'),
            '‘' | '’' | '`' | '´' | 'ʼ' => out.push('\''),
            '“' | '”' | '«' | '»' => out.push('"'),
            '–' | '—' | '−' | '‐' => out.push('-'),
            '…' => out.push_str("..."),
            '•' | '·' => out.push('*'),
            '\u{00A0}' | '\u{2007}' | '\u{202F}' | '\t' => out.push(' '),
            '°' => out.push('o'),
            '×' => out.push('x'),
            '÷' => out.push('/'),
            _ => {
                // Drop emojis, variation selectors, ZWJ, and unsupported symbols.
            }
        }
    }
    out
}

/// Encodes `text` into one or more SMPP SMS segments using GSM-7 (160/153 septets)
/// when possible or UCS-2 / UTF-16BE (70/67 code units) otherwise.
///
/// - Normalizes input to Unicode NFC before encoding so decomposed accents stay GSM-7.
/// - Guards blank/emoji-only fallback text with `"Mensagem RCS"` so zero-length SMS is never sent.
/// - Extended GSM-7 characters (2 septets), UTF-16 surrogate pairs, and multi-codepoint
///   Unicode grapheme clusters (ZWJ emojis, flags, skin-tone modifiers) are never split
///   across segment boundaries.
/// - Enforces [`MAX_SMS_SEGMENTS`] as a hard upper bound on multipart segment count.
pub fn encode_sms_segments(text: &str, transliterate: bool, ref_num: u8) -> Vec<SmsSegment> {
    let mut normalized = if transliterate {
        transliterate_to_gsm7(text)
    } else {
        text.nfc().collect()
    };

    if normalized.trim().is_empty() && !text.trim().is_empty() {
        normalized = BLANK_FALLBACK_PLACEHOLDER.to_string();
    }

    if let Some(total_septets) = gsm7_septet_count(&normalized) {
        if total_septets <= 160 {
            let payload = encode_gsm7_bytes(&normalized);
            return vec![SmsSegment {
                encoding: SmsEncoding::Gsm7,
                data_coding: SmsEncoding::Gsm7.data_coding(),
                udh: None,
                payload,
                text: normalized,
                part_num: 1,
                total_parts: 1,
                ref_num,
            }];
        }

        let mut parts: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut current_septets = 0usize;
        for ch in normalized.chars() {
            let w = gsm7_septet_len(ch).unwrap_or(1);
            if current_septets + w > 153 && !current.is_empty() {
                parts.push(std::mem::take(&mut current));
                current_septets = 0;
                if parts.len() >= MAX_SMS_SEGMENTS {
                    break;
                }
            }
            current.push(ch);
            current_septets += w;
        }
        if !current.is_empty() && parts.len() < MAX_SMS_SEGMENTS {
            parts.push(current);
        }

        return build_multipart_segments(parts, SmsEncoding::Gsm7, ref_num);
    }

    // UCS-2 path (UTF-16BE, 70 single / 67 multipart code units) using extended grapheme clusters.
    let total_units: usize = normalized.chars().map(char::len_utf16).sum();
    if total_units <= 70 {
        let payload = encode_ucs2_be_bytes(&normalized);
        return vec![SmsSegment {
            encoding: SmsEncoding::Ucs2,
            data_coding: SmsEncoding::Ucs2.data_coding(),
            udh: None,
            payload,
            text: normalized,
            part_num: 1,
            total_parts: 1,
            ref_num,
        }];
    }

    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_units = 0usize;
    for grapheme in normalized.graphemes(true) {
        let g_units: usize = grapheme.chars().map(char::len_utf16).sum();
        if g_units <= 67 {
            if current_units + g_units > 67 && !current.is_empty() {
                parts.push(std::mem::take(&mut current));
                current_units = 0;
                if parts.len() >= MAX_SMS_SEGMENTS {
                    break;
                }
            }
            current.push_str(grapheme);
            current_units += g_units;
        } else {
            // Pathological single grapheme > 67 UTF-16 code units: split safely by char (surrogate-safe).
            for ch in grapheme.chars() {
                let w = ch.len_utf16();
                if current_units + w > 67 && !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                    current_units = 0;
                    if parts.len() >= MAX_SMS_SEGMENTS {
                        break;
                    }
                }
                current.push(ch);
                current_units += w;
            }
            if parts.len() >= MAX_SMS_SEGMENTS {
                break;
            }
        }
    }
    if !current.is_empty() && parts.len() < MAX_SMS_SEGMENTS {
        parts.push(current);
    }

    build_multipart_segments(parts, SmsEncoding::Ucs2, ref_num)
}

fn build_multipart_segments(
    parts: Vec<String>,
    encoding: SmsEncoding,
    ref_num: u8,
) -> Vec<SmsSegment> {
    let total_parts = parts.len().min(MAX_SMS_SEGMENTS).min(u8::MAX as usize) as u8;
    let is_multi = total_parts > 1;
    parts
        .into_iter()
        .take(total_parts as usize)
        .enumerate()
        .map(|(idx, text)| {
            let part_num = (idx + 1) as u8;
            let payload = match encoding {
                SmsEncoding::Gsm7 => encode_gsm7_bytes(&text),
                SmsEncoding::Ucs2 => encode_ucs2_be_bytes(&text),
            };
            let udh = is_multi.then_some([0x05, 0x00, 0x03, ref_num, total_parts, part_num]);
            SmsSegment {
                encoding,
                data_coding: encoding.data_coding(),
                udh,
                payload,
                text,
                part_num,
                total_parts,
                ref_num,
            }
        })
        .collect()
}

fn encode_gsm7_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if let Some(b) = gsm7_basic_byte(ch) {
            out.push(b);
        } else if let Some(ext) = gsm7_ext_byte(ch) {
            out.push(0x1B);
            out.push(ext);
        }
    }
    out
}

fn encode_ucs2_be_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        for code_unit in ch.encode_utf16(&mut buf) {
            out.extend_from_slice(&code_unit.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transliterates_ptbr_and_strips_emoji_to_stay_gsm7() {
        let input = "Promoção especial! Até amanhã às 18h 🚀 — confira “ofertas”";
        let segs = encode_sms_segments(input, true, 7);
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].encoding, SmsEncoding::Gsm7);
        assert_eq!(segs[0].data_coding, 0x00);
        assert!(segs[0].udh.is_none());
        assert_eq!(segs[0].esm_class(), 0x00);
        assert!(segs[0].text.contains("Promocao"));
        // 'é' is native in GSM 03.38 (0x05), so "Até" keeps 'é' while 'ã' transliterates to 'a'.
        assert!(segs[0].text.contains("Até amanha"));
        assert!(!segs[0].text.contains('🚀'));
    }

    #[test]
    fn single_and_multipart_gsm7_respect_extended_char_boundary() {
        let exact_160 = "a".repeat(160);
        let segs_160 = encode_sms_segments(&exact_160, false, 1);
        assert_eq!(segs_160.len(), 1);
        assert!(segs_160[0].udh.is_none());

        // 152 'a's + 1 '€' (2 septets) = 154 septets -> must push '€' to segment 2
        let mut boundary = "a".repeat(152);
        boundary.push('€');
        boundary.push_str(&"b".repeat(20));
        let segs = encode_sms_segments(&boundary, false, 42);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].encoding, SmsEncoding::Gsm7);
        assert_eq!(segs[0].text.len(), 152);
        assert!(segs[1].text.starts_with('€'));
        assert_eq!(segs[0].udh, Some([0x05, 0x00, 0x03, 42, 2, 1]));
        assert_eq!(segs[1].udh, Some([0x05, 0x00, 0x03, 42, 2, 2]));
        assert_eq!(segs[0].esm_class(), 0x40);
        // Full body prepends 6-byte UDH
        assert_eq!(segs[0].full_body().len(), 6 + 152);
        // Segment 2 has 0x1B 0x65 for '€'
        assert_eq!(&segs[1].payload[..2], &[0x1B, 0x65]);
    }

    #[test]
    fn ucs2_multipart_never_splits_surrogate_pairs() {
        // 66 ASCII chars + 1 emoji (2 UTF-16 code units) = 68 units -> emoji moves to part 2
        let mut msg = "a".repeat(66);
        msg.push('🚀');
        msg.push_str("fim");
        let segs = encode_sms_segments(&msg, false, 9);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].encoding, SmsEncoding::Ucs2);
        assert_eq!(segs[0].data_coding, 0x08);
        assert_eq!(segs[0].text, "a".repeat(66));
        assert!(segs[1].text.starts_with('🚀'));
        assert_eq!(segs[0].udh, Some([0x05, 0x00, 0x03, 9, 2, 1]));
        assert_eq!(segs[1].udh, Some([0x05, 0x00, 0x03, 9, 2, 2]));
        // Every UTF-16BE segment payload has even byte length and decodes cleanly
        for seg in &segs {
            assert_eq!(seg.payload.len() % 2, 0);
            let units: Vec<u16> = seg
                .payload
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            assert_eq!(String::from_utf16(&units).unwrap(), seg.text);
        }
    }

    #[test]
    fn nfc_normalizes_nfd_guards_emoji_only_preserves_zwj_and_caps_segments() {
        // NFD decomposed "Promoc\u{0327}a\u{0303}o" (macOS/iOS style) normalizes to NFC -> GSM-7!
        let nfd = "Promoc\u{0327}a\u{0303}o";
        let segs_nfd = encode_sms_segments(nfd, true, 1);
        assert_eq!(segs_nfd.len(), 1);
        assert_eq!(segs_nfd[0].encoding, SmsEncoding::Gsm7);
        assert_eq!(segs_nfd[0].text, "Promocao");

        // Emoji-only text with transliteration must fall back to non-empty placeholder
        let emoji_only = encode_sms_segments("🚀🚀🎉", true, 2);
        assert_eq!(emoji_only.len(), 1);
        assert_eq!(emoji_only[0].text, "Mensagem RCS");

        // ZWJ family emoji ("👨‍👩‍👧‍👦" = 11 UTF-16 code units) at boundary must NOT be split across parts
        let family = "👨\u{200D}👩\u{200D}👧\u{200D}👦";
        let mut msg = "a".repeat(60);
        msg.push_str(family);
        msg.push_str("fim");
        let zwj_segs = encode_sms_segments(&msg, false, 3);
        assert_eq!(zwj_segs.len(), 2);
        assert_eq!(zwj_segs[0].text, "a".repeat(60));
        assert!(zwj_segs[1].text.starts_with(family));

        // Segment count capped at MAX_SMS_SEGMENTS
        let giant = "a".repeat(5000);
        let capped = encode_sms_segments(&giant, false, 4);
        assert_eq!(capped.len(), MAX_SMS_SEGMENTS);
        assert_eq!(capped[0].total_parts as usize, MAX_SMS_SEGMENTS);
    }
}
