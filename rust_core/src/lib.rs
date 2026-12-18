//! Safe-Rust parser shared by Stages 2-4. No `unsafe`, no FFI, no crates.
//!
//! Parses in a caller-owned `&mut [u8]`. The query region is percent-decoded
//! in place; decoding only shrinks, so decoded bytes land at or before their
//! raw position and slices stay inside the same buffer. Request-line and
//! header slices are never rewritten.

/// Status codes; must match `common_cpp/safe_http_contract.h`.
pub const PARSE_OK: i32 = 0;
pub const PARSE_INCOMPLETE: i32 = 1;
pub const PARSE_MALFORMED_REQUEST: i32 = 2;
pub const PARSE_MALFORMED_HEADER: i32 = 3;
pub const PARSE_MALFORMED_QUERY: i32 = 4;
pub const PARSE_INVALID_ESCAPE: i32 = 5;
pub const PARSE_LIMIT_EXCEEDED: i32 = 6;
pub const PARSE_BAD_ARGUMENT: i32 = 7;
pub const PARSE_STALE_HANDLE: i32 = 8;
pub const PARSE_INTERNAL_PANIC: i32 = 9;

pub const MAX_QUERY_FIELD: usize = 4096;
pub const MAX_HEADERS: usize = 1024;
pub const MAX_QUERY_PARAMS: usize = 4096;

/// A slice of the caller's buffer. `present == 0` marks an absent query value
/// (`off`/`len` are then 0).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct StrSlice {
    pub off: u32,
    pub len: u32,
    pub present: u8,
}

impl StrSlice {
    pub const fn new(off: usize, len: usize) -> Self {
        StrSlice {
            off: off as u32,
            len: len as u32,
            present: 1,
        }
    }
    pub const fn absent() -> Self {
        StrSlice {
            off: 0,
            len: 0,
            present: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Field {
    pub name: StrSlice,
    pub value: StrSlice,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ParseResult {
    pub status: i32,
    pub method: StrSlice,
    pub target: StrSlice,
    pub has_query: u8,
    pub query_off: u32,
    pub query_len: u32,
    pub headers: Vec<Field>,
    pub params: Vec<Field>,
    pub finds: Vec<StrSlice>,
}

impl ParseResult {
    fn failed(status: i32) -> Self {
        ParseResult {
            status,
            ..ParseResult::default()
        }
    }
}

pub fn is_tchar(b: u8) -> bool {
    matches!(b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}

pub fn is_vchar(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Linear scan; every stage uses this so find results are comparable.
pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_byte(buf: &[u8], from: usize, to: usize, b: u8) -> Option<usize> {
    let mut i = from;
    while i < to {
        if buf[i] == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_http_version(v: &[u8]) -> bool {
    v.len() == 8 && &v[..7] == b"HTTP/1." && v[7].is_ascii_digit()
}

/// `buf[0..line_end]` is the request line without its terminator.
fn parse_request_line(
    buf: &[u8],
    line_end: usize,
) -> Result<(StrSlice, StrSlice, u8, u32, u32), i32> {
    // Exactly two SP separators: method SP target SP version.
    let sp1 = match find_byte(buf, 0, line_end, b' ') {
        Some(i) if i > 0 => i,
        _ => return Err(PARSE_MALFORMED_REQUEST),
    };
    let sp2 = match find_byte(buf, sp1 + 1, line_end, b' ') {
        Some(i) if i > sp1 + 1 => i,
        _ => return Err(PARSE_MALFORMED_REQUEST),
    };
    // A third space would end up in the version slice and fail the version test.
    let method = &buf[0..sp1];
    let target = &buf[sp1 + 1..sp2];
    let version = &buf[sp2 + 1..line_end];
    if !method.iter().all(|&b| is_tchar(b)) {
        return Err(PARSE_MALFORMED_REQUEST);
    }
    if !target.iter().all(|&b| is_vchar(b)) {
        return Err(PARSE_MALFORMED_REQUEST);
    }
    if !is_http_version(version) {
        return Err(PARSE_MALFORMED_REQUEST);
    }
    let target_off = sp1 + 1;
    let target_len = sp2 - target_off;
    let mut has_query = 0u8;
    let mut query_off = 0u32;
    let mut query_len = 0u32;
    if let Some(q) = find_byte(buf, target_off, sp2, b'?') {
        has_query = 1;
        query_off = (q + 1) as u32;
        query_len = (sp2 - (q + 1)) as u32;
    }
    Ok((
        StrSlice::new(0, sp1),
        StrSlice::new(target_off, target_len),
        has_query,
        query_off,
        query_len,
    ))
}

/// Parse one header line `buf[line_start..line_end]` (terminators stripped).
fn parse_header_line(buf: &[u8], line_start: usize, line_end: usize) -> Result<Field, i32> {
    if line_end <= line_start {
        return Err(PARSE_MALFORMED_HEADER);
    }
    let colon = match find_byte(buf, line_start, line_end, b':') {
        Some(i) if i > line_start => i,
        _ => return Err(PARSE_MALFORMED_HEADER),
    };
    let name = &buf[line_start..colon];
    if !name.iter().all(|&b| is_tchar(b)) {
        return Err(PARSE_MALFORMED_HEADER);
    }
    let mut vs = colon + 1;
    let mut ve = line_end;
    while vs < ve && is_ows(buf[vs]) {
        vs += 1;
    }
    while ve > vs && is_ows(buf[ve - 1]) {
        ve -= 1;
    }
    for &b in &buf[vs..ve] {
        if !(is_vchar(b) || is_ows(b)) {
            return Err(PARSE_MALFORMED_HEADER);
        }
    }
    Ok(Field {
        name: StrSlice::new(line_start, colon - line_start),
        value: StrSlice::new(vs, ve - vs),
    })
}

/// Percent-decodes `buf[start..end]` in place and returns the decoded length.
/// `end` is the end of the current key/value piece, so a '%' without two hex
/// digits before it is an invalid escape.
fn decode_in_place(buf: &mut [u8], start: usize, end: usize) -> Result<usize, i32> {
    let mut r = start;
    let mut w = start;
    while r < end {
        let b = buf[r];
        if b == b'+' {
            buf[w] = b' ';
            w += 1;
            r += 1;
        } else if b == b'%' {
            if r + 2 >= end {
                return Err(PARSE_INVALID_ESCAPE);
            }
            let hi = hex_val(buf[r + 1]).ok_or(PARSE_INVALID_ESCAPE)?;
            let lo = hex_val(buf[r + 2]).ok_or(PARSE_INVALID_ESCAPE)?;
            buf[w] = (hi << 4) | lo;
            w += 1;
            r += 3;
        } else {
            buf[w] = b;
            w += 1;
            r += 1;
        }
    }
    Ok(w - start)
}

/// Parses the query region in place and appends its parameters.
fn parse_query(buf: &mut [u8], qstart: usize, qend: usize, params: &mut Vec<Field>) -> Result<(), i32> {
    if qend < qstart {
        return Err(PARSE_BAD_ARGUMENT);
    }
    if qstart == qend {
        return Ok(());
    }
    let mut i = qstart;
    loop {
        // Reached only after a trailing '&'; an empty query returned above.
        if i == qend {
            return Err(PARSE_MALFORMED_QUERY);
        }
        let piece_end = find_byte(buf, i, qend, b'&').unwrap_or(qend);
        if piece_end == i {
            return Err(PARSE_MALFORMED_QUERY);
        }
        if params.len() >= MAX_QUERY_PARAMS {
            return Err(PARSE_LIMIT_EXCEEDED);
        }
        let eq = find_byte(buf, i, piece_end, b'=');
        let key_raw_end = eq.unwrap_or(piece_end);
        if key_raw_end == i {
            return Err(PARSE_MALFORMED_QUERY);
        }
        // Raw key and value bytes must be printable VCHAR.
        if !buf[i..key_raw_end].iter().all(|&b| is_vchar(b)) {
            return Err(PARSE_MALFORMED_QUERY);
        }
        if let Some(e) = eq {
            if !buf[e + 1..piece_end].iter().all(|&b| is_vchar(b)) {
                return Err(PARSE_MALFORMED_QUERY);
            }
        }
        // The key only shrinks, so it never reaches `eq`.
        let key_dec = decode_in_place(buf, i, key_raw_end)?;
        if key_dec > MAX_QUERY_FIELD {
            return Err(PARSE_LIMIT_EXCEEDED);
        }
        let value = match eq {
            Some(e) => {
                let val_dec = decode_in_place(buf, e + 1, piece_end)?;
                if val_dec > MAX_QUERY_FIELD {
                    return Err(PARSE_LIMIT_EXCEEDED);
                }
                StrSlice::new(e + 1, val_dec)
            }
            None => StrSlice::absent(),
        };
        params.push(Field {
            name: StrSlice::new(i, key_dec),
            value,
        });
        if piece_end == qend {
            break;
        }
        i = piece_end + 1;
    }
    Ok(())
}

/// Parse an HTTP/1.1 request stored in `buf` in place.
///
/// On any error only `status` is meaningful; every other field is zero/empty.
pub fn parse_in_place(buf: &mut [u8], needle: &[u8]) -> ParseResult {
    let n = buf.len();
    if n > u32::MAX as usize {
        return ParseResult::failed(PARSE_BAD_ARGUMENT);
    }
    let lf = match find_byte(buf, 0, n, b'\n') {
        Some(i) => i,
        None => return ParseResult::failed(PARSE_INCOMPLETE),
    };
    let line_end = if lf > 0 && buf[lf - 1] == b'\r' { lf - 1 } else { lf };

    let (method, target, has_query, query_off, query_len) = match parse_request_line(buf, line_end) {
        Ok(v) => v,
        Err(st) => return ParseResult::failed(st),
    };

    let header_start = lf + 1;
    let mut headers: Vec<Field> = Vec::new();
    let mut pos = header_start;
    let mut headers_end = n;
    while pos < n {
        let lf2 = match find_byte(buf, pos, n, b'\n') {
            Some(i) => i,
            None => return ParseResult::failed(PARSE_INCOMPLETE),
        };
        let hend = if lf2 > pos && buf[lf2 - 1] == b'\r' { lf2 - 1 } else { lf2 };
        if hend == pos {
            // Empty line terminates the header block (HTTP framing); any bytes
            // after it are ignored.
            headers_end = pos;
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return ParseResult::failed(PARSE_LIMIT_EXCEEDED);
        }
        match parse_header_line(buf, pos, hend) {
            Ok(f) => headers.push(f),
            Err(st) => return ParseResult::failed(st),
        }
        pos = lf2 + 1;
    }

    let mut params: Vec<Field> = Vec::new();
    if has_query != 0 {
        if let Err(st) = parse_query(buf, query_off as usize, query_off as usize + query_len as usize, &mut params) {
            return ParseResult::failed(st);
        }
    }

    let mut finds: Vec<StrSlice> = Vec::new();
    if !needle.is_empty() {
        let hay = &buf[header_start..headers_end];
        let mut p = 0usize;
        while let Some(rel) = find_subslice(&hay[p..], needle) {
            finds.push(StrSlice::new(header_start + p + rel, needle.len()));
            p += rel + needle.len();
        }
    }

    ParseResult {
        status: PARSE_OK,
        method,
        target,
        has_query,
        query_off,
        query_len,
        headers,
        params,
        finds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> (ParseResult, Vec<u8>) {
        let mut b = input.as_bytes().to_vec();
        let r = parse_in_place(&mut b, b"");
        (r, b)
    }

    #[test]
    fn simple_request() {
        let (r, b) = run("GET /index.html HTTP/1.1\r\nHost: example.com\r\nX-Empty:\r\n\r\n");
        assert_eq!(r.status, PARSE_OK);
        assert_eq!(&b[r.method.off as usize..][..r.method.len as usize], b"GET");
        assert_eq!(&b[r.target.off as usize..][..r.target.len as usize], b"/index.html");
        assert_eq!(r.has_query, 0);
        assert_eq!(r.headers, vec![
            Field { name: StrSlice::new(26, 4), value: StrSlice::new(32, 11) },
            Field { name: StrSlice::new(45, 7), value: StrSlice { off: 53, len: 0, present: 1 } },
        ]);
    }

    #[test]
    fn query_decode_in_place() {
        let (r, b) = run("GET /s?q=a+b&x=%41%42&flag&empty= HTTP/1.1\n");
        assert_eq!(r.status, PARSE_OK);
        assert_eq!(r.params.len(), 4);
        let s = |sl: StrSlice| -> Vec<u8> {
            if sl.present == 0 { return b"<absent>".to_vec(); }
            b[sl.off as usize..(sl.off + sl.len) as usize].to_vec()
        };
        assert_eq!(s(r.params[0].name), b"q");
        assert_eq!(s(r.params[0].value), b"a b");
        assert_eq!(s(r.params[1].name), b"x");
        assert_eq!(s(r.params[1].value), b"AB");
        assert_eq!(s(r.params[2].name), b"flag");
        assert_eq!(r.params[2].value, StrSlice::absent());
        assert_eq!(s(r.params[3].name), b"empty");
        assert_eq!(r.params[3].value.present, 1);
        assert_eq!(s(r.params[3].value), b"");
    }

    #[test]
    fn errors() {
        assert_eq!(run("GET / HTTP/1.1").0.status, PARSE_INCOMPLETE);
        assert_eq!(run("GET / HTTP/1.1\r\nHost: a").0.status, PARSE_INCOMPLETE);
        assert_eq!(run("GET  / HTTP/1.1\n").0.status, PARSE_MALFORMED_REQUEST);
        assert_eq!(run("GET / HTTP/1.1 \n").0.status, PARSE_MALFORMED_REQUEST);
        assert_eq!(run("G@T / HTTP/1.1\n").0.status, PARSE_MALFORMED_REQUEST);
        assert_eq!(run("GET / HTTP/2.0\n").0.status, PARSE_MALFORMED_REQUEST);
        assert_eq!(run("GET / HTTP/1.1\nNoColon\n").0.status, PARSE_MALFORMED_HEADER);
        assert_eq!(run("GET / HTTP/1.1\n: v\n").0.status, PARSE_MALFORMED_HEADER);
        assert_eq!(run("GET / HTTP/1.1\nBad Name: v\n").0.status, PARSE_MALFORMED_HEADER);
        assert_eq!(run("GET /?a=1&&b=2 HTTP/1.1\n").0.status, PARSE_MALFORMED_QUERY);
        assert_eq!(run("GET /?a=1& HTTP/1.1\n").0.status, PARSE_MALFORMED_QUERY);
        assert_eq!(run("GET /?&a=1 HTTP/1.1\n").0.status, PARSE_MALFORMED_QUERY);
        assert_eq!(run("GET /?a=%4 HTTP/1.1\n").0.status, PARSE_INVALID_ESCAPE);
        assert_eq!(run("GET /?a=%ZZ HTTP/1.1\n").0.status, PARSE_INVALID_ESCAPE);
    }

    #[test]
    fn finds_in_header_region() {
        let mut b = b"GET / HTTP/1.1\nSet-Cookie: a=1\nSet-Cookie: b=2\n".to_vec();
        // query absent
        let r = parse_in_place(&mut b, b"Set-Cookie: ");
        assert_eq!(r.finds, vec![StrSlice::new(15, 12), StrSlice::new(31, 12)]);
        // alone in target must not match
        let mut b2 = b"GET /Set-Cookie: HTTP/1.1\n".to_vec();
        let r2 = parse_in_place(&mut b2, b"Set-Cookie: ");
        assert!(r2.finds.is_empty());
    }

    #[test]
    fn limits() {
        let mut long = b"GET /?k=".to_vec();
        long.extend(std::iter::repeat(b'a').take(MAX_QUERY_FIELD + 1));
        long.extend(b" HTTP/1.1\n");
        assert_eq!(parse_in_place(&mut long, b"").status, PARSE_LIMIT_EXCEEDED);
    }
}
