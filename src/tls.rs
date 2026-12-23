//! Incremental, pure TLS ClientHello parser.
//!
//! Only the TLS record layer framing and the ClientHello handshake message
//! are parsed. No decryption, no certificate handling and no server-side TLS.

use std::fmt;

pub const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const TLS_RECORD_ALERT: u8 = 0x15;
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;
pub const MAX_RECORD_PAYLOAD: usize = 16384 + 2048;

pub const EXT_SNI: u16 = 0x0000;
pub const EXT_ECH_DRAFT: u16 = 0xfe0d;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub legacy_version: u16,
    pub sni: Option<String>,
    pub ech_present: bool,
    pub extensions: Vec<u16>,
    pub handshake_len: usize,
    /// Number of stream bytes from the start up to and including the last
    /// byte of the ClientHello handshake message.
    pub consumed: usize,
}

impl ClientHelloInfo {
    pub fn ech(&self) -> bool {
        self.ech_present
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    BadRecordType(u8),
    BadRecordVersion(u16),
    RecordLengthZero,
    RecordLengthTooLarge(usize),
    BadHandshakeType(u8),
    HandshakeTooLarge(usize),
    Truncated,
    BadClientHello(&'static str),
    BadExtension(&'static str),
    ExtensionLengthOverflow,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::BadRecordType(t) => write!(f, "bad TLS record type 0x{t:02x}"),
            TlsError::BadRecordVersion(v) => write!(f, "bad TLS record version 0x{v:04x}"),
            TlsError::RecordLengthZero => write!(f, "TLS record length is zero"),
            TlsError::RecordLengthTooLarge(n) => write!(f, "TLS record length {n} exceeds limit"),
            TlsError::BadHandshakeType(t) => write!(f, "bad TLS handshake type 0x{t:02x}"),
            TlsError::HandshakeTooLarge(n) => {
                write!(f, "ClientHello length {n} exceeds configured max")
            }
            TlsError::Truncated => write!(f, "truncated TLS message"),
            TlsError::BadClientHello(m) => write!(f, "malformed ClientHello: {m}"),
            TlsError::BadExtension(m) => write!(f, "malformed extension: {m}"),
            TlsError::ExtensionLengthOverflow => write!(f, "extension length overflow"),
        }
    }
}

impl std::error::Error for TlsError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// More bytes are needed to decide.
    NeedMore,
    /// Full ClientHello parsed.
    Complete(ClientHelloInfo),
    /// First record is not a TLS handshake record: plaintext protocol.
    NotTls,
    Malformed(TlsError),
}

pub fn is_tls_record_type(t: u8) -> bool {
    (20..=23).contains(&t)
}

/// Pure, incremental ClientHello parse over the received stream prefix.
///
/// Handles:
/// - partial header/payload → `NeedMore`
/// - fragmented ClientHello across multiple records
/// - multiple glued records (stops at the ClientHello handshake message end)
/// - malformed/truncated/overflow/unknown extensions/ECH/no SNI
/// - max ClientHello size and record size caps
pub fn parse_client_hello(buf: &[u8], max_client_hello_bytes: usize) -> ParseOutcome {
    if buf.is_empty() {
        return ParseOutcome::NeedMore;
    }
    if !is_tls_record_type(buf[0]) {
        return ParseOutcome::NotTls;
    }
    if buf[0] != TLS_RECORD_HANDSHAKE {
        return ParseOutcome::NotTls;
    }

    let mut handshake: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if buf.len() - pos < 5 {
            return ParseOutcome::NeedMore;
        }
        let content_type = buf[pos];
        let version = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
        let length = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if content_type != TLS_RECORD_HANDSHAKE {
            return ParseOutcome::Malformed(TlsError::BadRecordType(content_type));
        }
        if version >> 8 != 3 || version > 0x0304 {
            return ParseOutcome::Malformed(TlsError::BadRecordVersion(version));
        }
        if length == 0 {
            return ParseOutcome::Malformed(TlsError::RecordLengthZero);
        }
        if length > MAX_RECORD_PAYLOAD {
            return ParseOutcome::Malformed(TlsError::RecordLengthTooLarge(length));
        }
        let payload_start = pos + 5;
        let payload_end = payload_start + length;
        if buf.len() < payload_end {
            return ParseOutcome::NeedMore;
        }
        for (i, b) in buf[payload_start..payload_end].iter().enumerate() {
            handshake.push(*b);
            offsets.push(payload_start + i);
        }
        pos = payload_end;

        // Stop reading records once the handshake message is complete.
        if handshake.len() >= 4 {
            let hs_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if handshake.len() >= 4 + hs_len {
                break;
            }
        }
    }

    if handshake.is_empty() {
        return ParseOutcome::NeedMore;
    }
    if handshake[0] != 1 {
        return ParseOutcome::Malformed(TlsError::BadHandshakeType(handshake[0]));
    }
    if handshake.len() < 4 {
        return ParseOutcome::NeedMore;
    }
    let hs_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if hs_len > max_client_hello_bytes {
        return ParseOutcome::Malformed(TlsError::HandshakeTooLarge(hs_len));
    }
    if hs_len < 38 {
        return ParseOutcome::Malformed(TlsError::BadClientHello("too small"));
    }
    if handshake.len() < 4 + hs_len {
        return ParseOutcome::NeedMore;
    }
    let body = &handshake[4..4 + hs_len];
    match parse_body(body) {
        Ok((legacy_version, sni, ech_present, extensions)) => {
            let consumed = offsets[4 + hs_len - 1] + 1;
            ParseOutcome::Complete(ClientHelloInfo {
                legacy_version,
                sni,
                ech_present,
                extensions,
                handshake_len: hs_len,
                consumed,
            })
        }
        Err(e) => ParseOutcome::Malformed(e),
    }
}

type ParsedBody = (u16, Option<String>, bool, Vec<u16>);

fn parse_body(body: &[u8]) -> Result<ParsedBody, TlsError> {
    let mut cur = Cursor::new(body);
    let legacy_version = cur.u16()?;
    if !(0x0300..=0x0304).contains(&legacy_version) {
        return Err(TlsError::BadClientHello("bad legacy version"));
    }
    cur.skip(32)?;
    let sid_len = cur.u8()? as usize;
    if sid_len > 32 {
        return Err(TlsError::BadClientHello("session id too long"));
    }
    cur.skip(sid_len)?;
    let cs_len = cur.u16()? as usize;
    if cs_len < 2 || cs_len % 2 != 0 {
        return Err(TlsError::BadClientHello("bad cipher suites length"));
    }
    cur.skip(cs_len)?;
    let comp_len = cur.u8()? as usize;
    if comp_len == 0 {
        return Err(TlsError::BadClientHello("no compression methods"));
    }
    cur.skip(comp_len)?;

    let mut extensions = Vec::new();
    let mut sni = None;
    let mut ech_present = false;

    if cur.remaining() > 0 {
        if cur.remaining() < 2 {
            return Err(TlsError::BadClientHello("trailing bytes after ClientHello"));
        }
        let ext_total = cur.u16()? as usize;
        if ext_total > cur.remaining() {
            return Err(TlsError::BadExtension(
                "extensions length exceeds ClientHello",
            ));
        }
        let ext_end = cur.pos + ext_total;
        while cur.pos < ext_end {
            if ext_end - cur.pos < 4 {
                return Err(TlsError::BadExtension("truncated extension header"));
            }
            let ext_type = cur.u16()?;
            let ext_len = cur.u16()? as usize;
            if ext_len > ext_end - cur.pos {
                return Err(TlsError::BadExtension("extension length overflow"));
            }
            let data = &body[cur.pos..cur.pos + ext_len];
            match ext_type {
                EXT_SNI => {
                    if sni.is_some() {
                        return Err(TlsError::BadExtension("duplicate SNI extension"));
                    }
                    sni = Some(parse_sni_extension(data)?);
                }
                EXT_ECH_DRAFT => ech_present = true,
                _ => {}
            }
            extensions.push(ext_type);
            cur.pos += ext_len;
        }
        if cur.pos != ext_end {
            return Err(TlsError::BadExtension("extensions length mismatch"));
        }
    }
    if cur.remaining() != 0 {
        return Err(TlsError::BadClientHello("trailing bytes after ClientHello"));
    }
    Ok((legacy_version, sni, ech_present, extensions))
}

fn parse_sni_extension(data: &[u8]) -> Result<String, TlsError> {
    if data.len() < 5 {
        return Err(TlsError::BadExtension("SNI too short"));
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len != data.len() - 2 {
        return Err(TlsError::BadExtension("SNI list length mismatch"));
    }
    let name_type = data[2];
    if name_type != 0 {
        return Err(TlsError::BadExtension("SNI name type not host_name"));
    }
    let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + name_len != data.len() {
        return Err(TlsError::BadExtension("SNI name overflow"));
    }
    if name_len == 0 {
        return Err(TlsError::BadExtension("SNI name empty"));
    }
    let name = &data[5..5 + name_len];
    std::str::from_utf8(name)
        .map_err(|_| TlsError::BadExtension("SNI name not UTF-8"))
        .map(|s| s.to_string())
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn u8(&mut self) -> Result<u8, TlsError> {
        if self.remaining() < 1 {
            return Err(TlsError::Truncated);
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, TlsError> {
        if self.remaining() < 2 {
            return Err(TlsError::Truncated);
        }
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
    fn skip(&mut self, n: usize) -> Result<(), TlsError> {
        if self.remaining() < n {
            return Err(TlsError::Truncated);
        }
        self.pos += n;
        Ok(())
    }
}

pub mod test_build {
    /// Builds a minimal, valid ClientHello body (SNI optional).
    pub fn client_hello_body(
        sni: Option<&str>,
        ech: bool,
        extra_ext: Option<(u16, Vec<u8>)>,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x03, 0x03]); // legacy version
        b.extend_from_slice(&[0u8; 32]); // random
        b.push(0); // session id len
        b.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        b.extend_from_slice(&[1, 0]); // compression methods
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut sni_data = Vec::new();
            let entry_len = 1 + 2 + name.len();
            sni_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
            sni_data.push(0);
            sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(name.as_bytes());
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_data);
        }
        if ech {
            exts.extend_from_slice(&0xfe0du16.to_be_bytes());
            exts.extend_from_slice(&4u16.to_be_bytes());
            exts.extend_from_slice(&[0, 1, 2, 3]);
        }
        if let Some((t, d)) = extra_ext {
            exts.extend_from_slice(&t.to_be_bytes());
            exts.extend_from_slice(&(d.len() as u16).to_be_bytes());
            exts.extend_from_slice(&d);
        }
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(&exts);
        b
    }

    pub fn client_hello_message(sni: Option<&str>, ech: bool) -> Vec<u8> {
        let body = client_hello_body(sni, ech, None);
        let mut msg = Vec::new();
        msg.push(1);
        let l = body.len();
        msg.push((l >> 16) as u8);
        msg.push((l >> 8) as u8);
        msg.push(l as u8);
        msg.extend_from_slice(&body);
        msg
    }

    pub fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.push(content_type);
        r.extend_from_slice(&[0x03, 0x01]);
        r.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        r.extend_from_slice(payload);
        r
    }

    pub fn client_hello_stream(sni: Option<&str>, ech: bool) -> Vec<u8> {
        record(0x16, &client_hello_message(sni, ech))
    }
}

#[cfg(test)]
mod tests {
    use super::test_build::*;
    use super::*;

    const MAX: usize = 65536;

    fn record_headers(buf: &[u8]) -> Vec<(u8, u16, usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= buf.len() {
            let ct = buf[pos];
            let ver = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
            let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if pos + 5 + len > buf.len() {
                break;
            }
            out.push((ct, ver, pos + 5, len));
            pos += 5 + len;
        }
        out
    }
    #[test]
    fn parses_single_record_with_sni() {
        let stream = client_hello_stream(Some("example.test"), false);
        let outcome = parse_client_hello(&stream, MAX);
        match outcome {
            ParseOutcome::Complete(info) => {
                assert_eq!(info.sni.as_deref(), Some("example.test"));
                assert!(!info.ech_present);
                assert_eq!(info.legacy_version, 0x0303);
                assert_eq!(info.consumed, stream.len());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn parses_without_sni() {
        let stream = client_hello_stream(None, false);
        match parse_client_hello(&stream, MAX) {
            ParseOutcome::Complete(info) => assert_eq!(info.sni, None),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn detects_ech_and_unknown_extensions_without_sni() {
        let body = client_hello_body(None, true, Some((0x1234, vec![9, 8, 7])));
        let mut msg = vec![1];
        let l = body.len();
        msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        msg.extend_from_slice(&body);
        let stream = record(0x16, &msg);
        match parse_client_hello(&stream, MAX) {
            ParseOutcome::Complete(info) => {
                assert!(info.ech_present);
                assert!(info.ech());
                assert_eq!(info.sni, None);
                assert!(info.extensions.contains(&0x1234));
                assert!(info.extensions.contains(&EXT_ECH_DRAFT));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn splits_client_hello_across_records_at_every_boundary() {
        let msg = client_hello_message(Some("frag.test.example"), false);
        let stream_len = msg.len();
        for cut in 1..stream_len {
            let a = record(0x16, &msg[..cut]);
            let b = record(0x16, &msg[cut..]);
            let mut glued = a.clone();
            glued.extend_from_slice(&b);
            match parse_client_hello(&glued, MAX) {
                ParseOutcome::Complete(info) => {
                    assert_eq!(info.sni.as_deref(), Some("frag.test.example"));
                    assert_eq!(info.consumed, glued.len());
                }
                other => panic!("cut {cut}: unexpected {other:?}"),
            }
            if cut > 1 {
                let partial = &glued[..cut + 2];
                assert!(matches!(
                    parse_client_hello(partial, MAX),
                    ParseOutcome::NeedMore | ParseOutcome::Malformed(_)
                ));
            }
        }
    }

    #[test]
    fn partial_stream_never_panics_and_needs_more_or_malformed() {
        let stream = client_hello_stream(Some("partial.test.example"), false);
        let max_cut = stream.len();
        for i in 0..max_cut {
            let outcome = parse_client_hello(&stream[..i], MAX);
            assert!(matches!(
                outcome,
                ParseOutcome::NeedMore | ParseOutcome::Malformed(_)
            ));
        }
        assert!(matches!(
            parse_client_hello(&stream[..max_cut], MAX),
            ParseOutcome::Complete(_)
        ));
    }

    #[test]
    fn glued_client_hello_and_extra_record_yields_prefix() {
        let ch_stream = client_hello_stream(Some("glue.test.example"), false);
        let mut stream = ch_stream.clone();
        let extra = record(0x17, &[1, 2, 3, 4]);
        stream.extend_from_slice(&extra);
        match parse_client_hello(&stream, MAX) {
            ParseOutcome::Complete(info) => {
                assert_eq!(info.consumed, ch_stream.len());
                assert_eq!(info.sni.as_deref(), Some("glue.test.example"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn early_data_record_after_client_hello_stays_trailing() {
        let ch = client_hello_stream(Some("early.test.example"), false);
        let mut stream = ch.clone();
        stream.extend_from_slice(&record(0x17, &[0xaa; 64]));
        match parse_client_hello(&stream, MAX) {
            ParseOutcome::Complete(info) => {
                assert_eq!(info.consumed, ch.len());
                assert!(stream.len() - info.consumed == 69);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn plaintext_is_not_tls() {
        assert_eq!(
            parse_client_hello(b"GET / HTTP/1.1\r\n", MAX),
            ParseOutcome::NotTls
        );
        assert_eq!(
            parse_client_hello(b"SSH-2.0-OpenSSH\r\n", MAX),
            ParseOutcome::NotTls
        );
        assert_eq!(parse_client_hello(b"", MAX), ParseOutcome::NeedMore);
        // TLS application data as the first record is not a ClientHello.
        let app = record(0x17, b"hello");
        assert!(matches!(
            parse_client_hello(&app, MAX),
            ParseOutcome::NotTls | ParseOutcome::Malformed(_)
        ));
    }

    #[test]
    fn malformed_record_header_cases() {
        // record length zero
        let r = [0x16, 0x03, 0x01, 0x00, 0x00];
        assert_eq!(
            parse_client_hello(&r, MAX),
            ParseOutcome::Malformed(TlsError::RecordLengthZero)
        );
        // bad version
        let r = [0x16, 0x09, 0x09, 0x00, 0x02, 0x01, 0x02];
        assert!(matches!(
            parse_client_hello(&r, MAX),
            ParseOutcome::Malformed(TlsError::BadRecordVersion(_))
        ));
        // record too large
        let r = [0x16, 0x03, 0x01, 0xff, 0xff];
        assert!(matches!(
            parse_client_hello(&r, MAX),
            ParseOutcome::Malformed(TlsError::RecordLengthTooLarge(_))
        ));
        // bad handshake type
        let r = record(0x16, &[2, 0, 0, 2, 0, 0]);
        assert!(matches!(
            parse_client_hello(&r, MAX),
            ParseOutcome::Malformed(TlsError::BadHandshakeType(_))
        ));
        // record declaring more than we have
        let r = [0x16, 0x03, 0x01, 0x00, 0x10, 0x01];
        assert_eq!(parse_client_hello(&r, MAX), ParseOutcome::NeedMore);
    }

    #[test]
    fn truncation_and_overflow_handling() {
        let msg = client_hello_message(Some("trunc.test.example"), false);
        // handshake length exceeds max
        let hs = &msg;
        let stream = record(0x16, hs);
        let small = 40;
        assert!(matches!(
            parse_client_hello(&stream, small),
            ParseOutcome::Malformed(TlsError::HandshakeTooLarge(_))
        ));
        // declared ClientHello length > actual body, but record complete
        let mut bad = msg.clone();
        let dlen = bad.len() - 4;
        bad[1] = ((dlen + 200) >> 16) as u8;
        bad[2] = (((dlen + 200) >> 8) & 0xff) as u8;
        bad[3] = ((dlen + 200) & 0xff) as u8;
        let stream = record(0x16, &bad);
        assert_eq!(parse_client_hello(&stream, MAX), ParseOutcome::NeedMore);
    }

    #[test]
    fn malformed_client_hello_bodies() {
        let stream = client_hello_stream(Some("ok.test.example"), false);
        // Corrupt the cipher suites length to an odd value.
        let mut broken = stream.clone();
        // offset: 5 record header + 4 handshake header + 2 legacy + 32 random + 1 sid = 44
        let cs_len_at = 5 + 4 + 2 + 32 + 1;
        broken[cs_len_at] = 0;
        broken[cs_len_at + 1] = 1;
        assert!(matches!(
            parse_client_hello(&broken, MAX),
            ParseOutcome::Malformed(_)
        ));
    }

    #[test]
    fn sni_ext_length_overflow_is_malformed() {
        let mut body = client_hello_body(None, false, None);
        // Append extension length total with a bogus SNI extension length.
        // Build from scratch with broken sni
        body.clear();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        // extensions: total len 9, sni type, len 10 but only 5 bytes follow
        let exts: Vec<u8> = vec![
            0x00, 0x00, // sni type
            0x00, 0x0a, // len 10 (overflow)
            b'e', b'x', b'a', b'm', b'p',
        ];
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg = vec![1];
        let l = body.len();
        msg.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        msg.extend_from_slice(&body);
        let stream = record(0x16, &msg);
        assert!(matches!(
            parse_client_hello(&stream, MAX),
            ParseOutcome::Malformed(_)
        ));
        let _ = EXT_ECH_DRAFT;
    }

    #[test]
    fn sni_extension_rejects_trailing_bytes_after_hostname() {
        let valid = [0, 8, 0, 0, 5, b'a', b'.', b'c', b'o', b'm'];
        assert_eq!(parse_sni_extension(&valid).unwrap(), "a.com");
        let trailing = [0, 9, 0, 0, 5, b'a', b'.', b'c', b'o', b'm', b'x'];
        assert!(matches!(
            parse_sni_extension(&trailing),
            Err(TlsError::BadExtension(_))
        ));
    }

    #[test]
    fn record_headers_splits_glued_records_and_stops_on_truncation() {
        let mut stream = record(0x16, &[1, 2, 3]);
        stream.extend_from_slice(&record(0x17, &[4, 5]));
        stream.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x50]); // truncated payload
        let hs = record_headers(&stream);
        assert_eq!(hs.len(), 2);
        assert_eq!(hs[0], (0x16, 0x0301, 5, 3));
        assert_eq!(hs[1], (0x17, 0x0301, 13, 2));
    }
}
