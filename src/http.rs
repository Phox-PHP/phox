//! Reads what PHP sends to a site, to be sure that it is requests to that site and nothing else.
//!
//! The server at the other end reads the same bytes. If it could understand them differently, a
//! script could hide a request in another one. So this takes only what has one meaning, which is
//! also all that curl sends, and refuses the rest.
#![forbid(unsafe_code)]

use crate::policy::Origin;

/// Longer than any server accepts.
const MAX_HEAD: usize = 256 << 10;
const NOT_HTTP: &str = "this is not an HTTP/1.1 request";

pub struct Filter {
    sites: Vec<Origin>,
    /// Of the next request, as far as it has come.
    head: Vec<u8>,
    state: State,
}

/// What has to come next.
#[derive(Clone, Copy)]
enum State {
    Head,
    /// This many bytes of a body.
    Body(u64),
    /// The size of a chunk. What it is so far, and how many digits it had.
    Size(u64, u32),
    /// This many bytes of a chunk.
    Data(u64),
    /// Just these bytes.
    Exactly(&'static [u8], Then),
}

#[derive(Clone, Copy)]
enum Then {
    Head,
    Size,
    Data(u64),
}

#[derive(Debug)]
pub struct Request<'a> {
    pub site: &'a Origin,
    pub method: &'a str,
    /// The path and query, as the server gets them.
    pub target: &'a [u8],
    pub headers: Vec<(&'a str, &'a [u8])>,
}

impl Filter {
    pub fn new(sites: Vec<Origin>) -> Self {
        Self { sites, head: vec![], state: State::Head }
    }

    /// Add to `out` what may go to the server now. An error means that nothing more may.
    pub fn push(
        &mut self,
        mut bytes: &[u8],
        out: &mut Vec<u8>,
        permit: impl Fn(&Request) -> Result<(), String>,
    ) -> Result<(), String> {
        while let Some(&first) = bytes.first() {
            let pass;
            (pass, self.state) = match self.state {
                State::Head => {
                    let Some(n) = self.read_head(bytes)? else { return Ok(()) };
                    let (request, body) = parse(&self.head, &self.sites)?;
                    permit(&request)?;
                    out.append(&mut self.head);
                    bytes = &bytes[n..];
                    self.state = body;
                    continue;
                }
                State::Body(left) | State::Data(left) => {
                    let n = bytes.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    let left = left - n as u64;
                    (n, match self.state {
                        State::Body(_) if left == 0 => State::Head,
                        State::Body(_) => State::Body(left),
                        _ if left == 0 => State::Exactly(b"\r\n", Then::Size),
                        _ => State::Data(left),
                    })
                }
                State::Size(size, digits) => (1, match (first as char).to_digit(16) {
                    Some(digit) if digits < 15 => State::Size(size << 4 | u64::from(digit), digits + 1),
                    None if first == b'\r' && digits > 0 && size > 0 => State::Exactly(b"\n", Then::Data(size)),
                    None if first == b'\r' && digits > 0 => State::Exactly(b"\n\r\n", Then::Head),
                    _ => return Err("a chunk of the body has no proper size".into()),
                }),
                State::Exactly(expected, then) => {
                    if first != expected[0] {
                        return Err("the chunks of the body do not fit together".into());
                    }
                    (1, match (&expected[1..], then) {
                        ([], Then::Head) => State::Head,
                        ([], Then::Size) => State::Size(0, 0),
                        ([], Then::Data(size)) => State::Data(size),
                        (rest, then) => State::Exactly(rest, then),
                    })
                }
            };
            out.extend_from_slice(&bytes[..pass]);
            bytes = &bytes[pass..];
        }
        Ok(())
    }

    /// Returns how many of the bytes belong to the head, once all of it is there.
    fn read_head(&mut self, bytes: &[u8]) -> Result<Option<usize>, String> {
        let before = self.head.len();
        self.head.extend_from_slice(bytes);
        let from = before.saturating_sub(3);
        let end = self.head[from..].windows(4).position(|w| w == b"\r\n\r\n");
        if end.map_or(self.head.len(), |n| from + n) > MAX_HEAD {
            return Err("the headers are too long".into());
        }
        let Some(n) = end else {
            // Do not keep someone waiting who speaks another protocol.
            let line = self.head.iter().position(|b| *b == b'\n').map(|n| &self.head[..n]);
            if !is_token(&self.head[..1]) || line.is_some_and(|l| !l[..l.len().saturating_sub(2)].ends_with(b" HTTP/1.")) {
                return Err(NOT_HTTP.into());
            }
            return Ok(None);
        };
        self.head.truncate(from + n + 4);
        Ok(Some(self.head.len() - before))
    }
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// Returns the request, and what follows its head.
fn parse<'a>(head: &'a [u8], sites: &'a [Origin]) -> Result<(Request<'a>, State), String> {
    let lines: Option<Vec<&[u8]>> =
        head[..head.len() - 2].split_inclusive(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r\n")).collect();
    let lines = lines.ok_or("a line does not end as it should")?;
    let mut parts = lines[0].split(|b| *b == b' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(NOT_HTTP.into());
    };
    if !is_token(method) || !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") {
        return Err(NOT_HTTP.into());
    }
    let method = std::str::from_utf8(method).unwrap();
    // A target such as http://other.example/ would overrule the Host header.
    if target.first() != Some(&b'/') || target.iter().any(|b| *b <= b' ' || *b == 0x7f || *b == b'#') {
        return Err(format!("{method} needs a path that starts with a slash"));
    }

    let mut headers = Vec::new();
    for line in &lines[1..] {
        let colon = line.iter().position(|b| *b == b':').unwrap_or(0);
        let (name, value) = line.split_at(colon);
        if !is_token(name) || value.iter().any(|b| *b < b' ' && *b != b'\t' || *b == 0x7f) {
            return Err("a header is not written properly".into());
        }
        headers.push((std::str::from_utf8(name).unwrap(), value[1..].trim_ascii()));
    }
    let one = |name: &str| {
        let mut all = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| *v);
        match (all.next(), all.next()) {
            (value, None) => Ok(value),
            _ => Err(format!("there is more than one {name} header")),
        }
    };

    let host = one("Host")?.ok_or("there is no Host header")?;
    let is_host = |s: &&Origin| {
        let name = s.authority();
        host.eq_ignore_ascii_case(name.as_bytes())
            || s.port == s.scheme.port() && host.eq_ignore_ascii_case(format!("{name}:{}", s.port).as_bytes())
    };
    let site = sites.iter().find(is_host).ok_or_else(|| {
        let all: Vec<_> = sites.iter().map(Origin::to_string).collect();
        let host = String::from_utf8_lossy(host);
        format!("the Host header says {host:?}, but the connection is for {}", all.join(" and "))
    })?;
    if one("Upgrade")?.is_some() {
        return Err("phox cannot read what comes after an Upgrade".into());
    }
    let body = match (one("Content-Length")?, one("Transfer-Encoding")?) {
        (None, None) => State::Head,
        (Some(length), None) => {
            let digits = !length.is_empty() && length.len() < 19 && length.iter().all(u8::is_ascii_digit);
            match std::str::from_utf8(length).unwrap_or_default().parse() {
                Ok(0) if digits => State::Head,
                Ok(length) if digits => State::Body(length),
                _ => return Err("the Content-Length is not a number".into()),
            }
        }
        (None, Some(coding)) if coding.eq_ignore_ascii_case(b"chunked") && version == b"HTTP/1.1" => State::Size(0, 0),
        _ => return Err("it is not clear how long the body is".into()),
    };
    Ok((Request { site, method, target, headers }, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Scheme;

    fn sites() -> Vec<Origin> {
        let site = |scheme, host: &str, port| Origin { scheme, host: host.into(), port };
        vec![site(Scheme::Https, "a.example", 443), site(Scheme::Https, "b.example", 8443)]
    }

    /// Pushes the text in pieces. What comes out has to be what went in.
    fn push(text: &str, piece: usize) -> Result<Vec<String>, String> {
        let requests = std::cell::RefCell::new(vec![]);
        let mut filter = Filter::new(sites());
        let mut out = vec![];
        for bytes in text.as_bytes().chunks(piece) {
            filter.push(bytes, &mut out, |r| {
                let target = String::from_utf8_lossy(r.target);
                requests.borrow_mut().push(format!("{} {}{target}", r.method, r.site));
                Ok(())
            })?;
        }
        assert!(text.as_bytes().starts_with(&out));
        assert!(matches!(filter.state, State::Head) && filter.head.is_empty(), "something is missing: {text:?}");
        assert_eq!(out.len(), text.len());
        Ok(requests.into_inner())
    }

    #[test]
    fn what_curl_sends_goes_through_unchanged() {
        let text = "GET /a?b=c HTTP/1.1\r\nHost: a.example\r\nAccept: */*\r\n\r\n\
            POST /p HTTP/1.1\r\nhost: A.example:443\r\nContent-Length: 20\r\nExpect: 100-continue\r\n\r\nGET / HTTP/1.1\r\n\r\n..\
            PUT /q HTTP/1.1\r\nHost:b.example:8443\r\nTransfer-Encoding: chunked\r\n\r\n\
            5\r\nhello\r\n1A\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\n\r\n\
            HEAD /h\u{e9} HTTP/1.0\r\nHost: a.example\r\nContent-Length: 0\r\nX-Empty:\r\n\r\n";
        for piece in 1..=text.len() {
            assert_eq!(push(text, piece).unwrap(), [
                "GET https://a.example/a?b=c", "POST https://a.example/p",
                "PUT https://b.example:8443/q", "HEAD https://a.example/h\u{e9}",
            ]);
        }
    }

    #[test]
    fn what_could_mean_something_else_does_not() {
        let head = |rest: &str| format!("POST / HTTP/1.1\r\nHost: a.example\r\n{rest}");
        let chunked = |body: &str| head(&format!("Transfer-Encoding: chunked\r\n\r\n{body}"));
        for bad in [
            // Another site.
            "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n".into(),
            "GET / HTTP/1.1\r\nHost: b.example\r\n\r\n".into(),
            "GET / HTTP/1.1\r\n\r\n".into(),
            "GET / HTTP/1.1\r\nHost: a.example\r\nHost: evil.example\r\n\r\n".into(),
            "GET / HTTP/1.1\r\nHost: a.example, evil.example\r\n\r\n".into(),
            "GET / HTTP/1.1\r\nHost: a.example@evil.example\r\n\r\n".into(),
            "GET http://evil.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n".into(),
            "CONNECT evil.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n".into(),
            // Something else than requests.
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".into(),
            "GET /\r\n\r\n".into(),
            "GET  / HTTP/1.1\r\nHost: a.example\r\n\r\n".into(),
            "GET / HTTP/1.1 \r\nHost: a.example\r\n\r\n".into(),
            "GET /\t HTTP/1.1\r\nHost: a.example\r\n\r\n".into(),
            "GET / HTTP/2\r\nHost: a.example\r\n\r\n".into(),
            "\r\n\r\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n".into(),
            head("Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"),
            // Headers that not everyone reads the same way.
            head("X: a\n\r\n\r\n"), head("X: a\rb\r\n\r\n"), head("X: a\0b\r\n\r\n"),
            head(" folded\r\n\r\n"), head("X : a\r\n\r\n"), head(": a\r\n\r\n"), head("no colon\r\n\r\n"),
            "GET / HTTP/1.1\nHost: a.example\n\r\n\r\n".into(),
            // Bodies of which the end is not clear.
            head("Content-Length: 1\r\nContent-Length: 1\r\n\r\n."),
            head("Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            head("Content-Length: +1\r\n\r\n."), head("Content-Length: 0x1\r\n\r\n."),
            head("Content-Length: 1, 1\r\n\r\n."), head("Content-Length:\r\n\r\n"),
            head("Content-Length: 18446744073709551616\r\n\r\n"),
            head("Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"), head("Transfer-Encoding: identity\r\n\r\n"),
            head("Transfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n0\r\n\r\n"),
            "POST / HTTP/1.0\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".into(),
            chunked("\r\n"), chunked("5;a=b\r\nhello\r\n0\r\n\r\n"), chunked("5\nhello\r\n0\r\n\r\n"),
            chunked("5\r\nhello!\r\n0\r\n\r\n"), chunked("-1\r\n"), chunked("0x5\r\nhello\r\n0\r\n\r\n"),
            chunked(" 5\r\nhello\r\n0\r\n\r\n"), chunked("0\r\nTrailer: x\r\n\r\n"), chunked("10000000000000005\r\n"),
        ] {
            for piece in [1, 7, bad.len()] {
                assert!(push(&bad, piece).is_err(), "{bad:?}");
            }
        }
    }

    #[test]
    fn other_protocols_are_refused_at_once() {
        for text in ["EHLO me\r\n", "\x16\x03\x01", "\0", "SELECT 1;\n", "\r\n", "GET /\r\n", "\n"] {
            assert!(Filter::new(sites()).push(text.as_bytes(), &mut vec![], |_| Ok(())).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_head_without_an_end_stays_here() {
        let mut out = vec![];
        let mut filter = Filter::new(sites());
        filter.push(b"GET / HTTP/1.1\r\nHost: a.example\r\nX: ", &mut out, |_| Ok(())).unwrap();
        let result = (0..MAX_HEAD).try_for_each(|_| filter.push(b"xy", &mut out, |_| Ok(())));
        assert!(result.is_err() && out.is_empty());
    }
}
