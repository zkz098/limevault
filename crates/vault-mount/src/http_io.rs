//! Bounded HTTP/1.1 head parsing, chunked transfer decoding, and response helpers.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;

pub(crate) const MAX_REQ_LINE: usize = 8 * 1024;
pub(crate) const MAX_HEADERS: usize = 64;
pub(crate) const MAX_PUT_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety cap per PUT
const MAX_CONTROL_BODY: u64 = 1024 * 1024; // 1 MiB for PROPFIND/LOCK bodies

pub(crate) struct HttpRequestHead {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
}

pub(crate) enum ReadHeadOutcome {
    Eof,
    Head(HttpRequestHead),
    Error {
        status: &'static str,
        message: &'static str,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum BodyEncoding {
    Empty,
    ContentLength(u64),
    Chunked,
}

enum LineRead {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_len: usize) -> io::Result<LineRead> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line(String::from_utf8_lossy(&out).into_owned()))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_len {
                reader.consume(take);
                return Ok(LineRead::TooLong);
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(LineRead::Line(String::from_utf8_lossy(&out).into_owned()));
        }
        if out.len() + buf.len() > max_len {
            let n = buf.len();
            reader.consume(n);
            return Ok(LineRead::TooLong);
        }
        out.extend_from_slice(buf);
        let n = buf.len();
        reader.consume(n);
    }
}

pub(crate) fn read_request_head(reader: &mut BufReader<TcpStream>) -> io::Result<ReadHeadOutcome> {
    let line = match read_bounded_line(reader, MAX_REQ_LINE)? {
        LineRead::Eof => return Ok(ReadHeadOutcome::Eof),
        LineRead::TooLong => {
            return Ok(ReadHeadOutcome::Error {
                status: "414 URI Too Long",
                message: "Request line too long",
            });
        }
        LineRead::Line(s) => s,
    };
    let mut parts = line.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let target = parts.next().unwrap_or("/").to_string();
    if method.is_empty() {
        return Ok(ReadHeadOutcome::Eof);
    }

    let mut headers = BTreeMap::new();
    for count in 0..=MAX_HEADERS {
        let h = match read_bounded_line(reader, MAX_REQ_LINE)? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                return Ok(ReadHeadOutcome::Error {
                    status: "431 Request Header Fields Too Large",
                    message: "Header line too long",
                });
            }
            LineRead::Line(s) => s,
        };
        let trimmed = h.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Ok(ReadHeadOutcome::Head(HttpRequestHead {
                method,
                target,
                headers,
            }));
        }
        if count == MAX_HEADERS {
            return Ok(ReadHeadOutcome::Error {
                status: "431 Request Header Fields Too Large",
                message: "Too many headers",
            });
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok(ReadHeadOutcome::Head(HttpRequestHead {
        method,
        target,
        headers,
    }))
}

pub(crate) fn body_encoding(
    headers: &BTreeMap<String, String>,
) -> Result<BodyEncoding, &'static str> {
    if let Some(te) = headers.get("transfer-encoding")
        && te
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    {
        return Ok(BodyEncoding::Chunked);
    }
    match headers.get("content-length") {
        Some(raw) => {
            let len = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| "Invalid Content-Length")?;
            if len == 0 {
                Ok(BodyEncoding::Empty)
            } else {
                Ok(BodyEncoding::ContentLength(len))
            }
        }
        None => Ok(BodyEncoding::Empty),
    }
}

pub(crate) fn expect_100_continue(headers: &BTreeMap<String, String>) -> bool {
    headers
        .get("expect")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("100-continue"))
}

pub(crate) struct ExactBodyReader<'a, R> {
    inner: &'a mut R,
    remaining: u64,
}

impl<'a, R: Read> ExactBodyReader<'a, R> {
    pub(crate) fn new(inner: &'a mut R, len: u64) -> Self {
        Self {
            inner,
            remaining: len,
        }
    }
}

impl<R: Read> Read for ExactBodyReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = (self.remaining as usize).min(buf.len());
        let n = self.inner.read(&mut buf[..max])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed before completing Content-Length body",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

pub(crate) struct ChunkedReader<'a, R> {
    inner: &'a mut R,
    chunk_rem: u64,
    total_read: u64,
    max_total: u64,
    done: bool,
}

impl<'a, R: BufRead> ChunkedReader<'a, R> {
    pub(crate) fn new(inner: &'a mut R, max_total: u64) -> Self {
        Self {
            inner,
            chunk_rem: 0,
            total_read: 0,
            max_total,
            done: false,
        }
    }

    fn read_next_chunk_header(&mut self) -> io::Result<u64> {
        let LineRead::Line(line) = read_bounded_line(self.inner, 256)? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk header",
            ));
        };
        let size_hex = line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = u64::from_str_radix(size_hex, 16).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid chunked encoding size")
        })?;
        if self.total_read.saturating_add(size) > self.max_total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked payload exceeds max size",
            ));
        }
        Ok(size)
    }

    fn consume_trailers(&mut self) -> io::Result<()> {
        for _ in 0..=MAX_HEADERS {
            match read_bounded_line(self.inner, MAX_REQ_LINE)? {
                LineRead::Line(line) => {
                    if line.trim_end_matches(['\r', '\n']).is_empty() {
                        return Ok(());
                    }
                }
                LineRead::Eof => return Ok(()),
                LineRead::TooLong => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailer too long",
                    ));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many chunk trailers",
        ))
    }
}

impl<R: BufRead> Read for ChunkedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.chunk_rem == 0 {
            let size = self.read_next_chunk_header()?;
            if size == 0 {
                self.done = true;
                self.consume_trailers()?;
                return Ok(0);
            }
            self.chunk_rem = size;
        }
        let max = (self.chunk_rem as usize).min(buf.len());
        let n = self.inner.read(&mut buf[..max])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunked body",
            ));
        }
        self.chunk_rem -= n as u64;
        self.total_read += n as u64;
        if self.chunk_rem == 0 {
            let mut crlf = [0u8; 2];
            self.inner.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after chunk payload",
                ));
            }
        }
        Ok(n)
    }
}

/// Drain non-PUT control bodies so HTTP/1.1 keep-alive stays synchronized.
/// Returns `Ok(false)` if the body is too large to drain and the connection must close.
pub(crate) fn drain_control_body(
    reader: &mut BufReader<TcpStream>,
    enc: BodyEncoding,
) -> io::Result<bool> {
    match enc {
        BodyEncoding::Empty => Ok(true),
        BodyEncoding::ContentLength(len) => {
            if len > MAX_CONTROL_BODY {
                return Ok(false);
            }
            let mut r = ExactBodyReader::new(reader, len);
            io::copy(&mut r, &mut io::sink())?;
            Ok(true)
        }
        BodyEncoding::Chunked => {
            let mut r = ChunkedReader::new(reader, MAX_CONTROL_BODY);
            match io::copy(&mut r, &mut io::sink()) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
}

pub(crate) fn send_empty(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(resp.as_bytes())
}

pub(crate) fn send_simple(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)
}

pub(crate) fn send_simple_close(
    stream: &mut TcpStream,
    status: &str,
    body: &[u8],
) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)
}

pub(crate) fn parse_range(header: &str, total: u64) -> Option<Option<(u64, u64)>> {
    let spec = header.trim().strip_prefix("bytes=")?.trim();
    if total == 0 {
        return Some(None);
    }
    let (s_raw, e_raw) = spec.split_once('-')?;
    let s_str = s_raw.trim();
    let e_str = e_raw.trim();
    if s_str.is_empty() {
        let suffix = e_str.parse::<u64>().ok()?;
        if suffix == 0 {
            return Some(None);
        }
        let start = total.saturating_sub(suffix);
        return Some(Some((start, total - 1)));
    }
    let start = s_str.parse::<u64>().ok()?;
    let end = if e_str.is_empty() {
        total - 1
    } else {
        e_str.parse::<u64>().ok()?.min(total - 1)
    };
    if start > end || start >= total {
        Some(None)
    } else {
        Some(Some((start, end)))
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn b64_encode(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            A[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
