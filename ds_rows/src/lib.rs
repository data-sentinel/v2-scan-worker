//! ds_rows 2026.49.3 - Data Sentinel scan: a workbook's sheet in, its rows out as cleaned text columns.
//!
//! The rules are scan 2026.49.2's own, written out again: _xl_shared_strings, _xl_typed_rows, _xl_render_cell,
//! _xl_render_date and clean_text. Python's zipfile finds each member (scan passes its offset, sizes, method and CRC);
//! this library inflates it, checks it as lxml would and walks it in steps, so a reader holds a step's rows, never a
//! whole sheet, and scan checks a stop between steps.
//!
//! What it can't read exactly as 2026.49.2 reads it, it refuses with RowsError and a code, and scan reads that workbook
//! the present way. Nothing here ends the process: a fault comes back as RowsError("fault"). No path, no network, no
//! log, and no content in an error: the codes are fixed words.
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyTuple};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

create_exception!(ds_rows, RowsError, PyException, "The compiled walk can't read this exactly as scan's own walk would.");

const T_STR: u8 = 0;
const T_NUM: u8 = 1;
const T_DATE: u8 = 2;
const T_BOOL: u8 = 3;
const T_ERR: u8 = 4;
const TYPE_CODES: [&str; 5] = ["s", "n", "d", "b", "e"];
/// A column index past this, Python would pad a list to (and may run out of memory): the present way reads it.
const COLUMN_INDEX_MAX: i128 = 1_000_000;

// ---------------------------------------------------------------------------------------------------------------------
// Failures: fixed codes, never content
// ---------------------------------------------------------------------------------------------------------------------
#[derive(Debug, Clone, Copy)]
enum Fail {
    Xml,
    Io,
    Crc,
    Utf8,
    Encoding,
    Chars,
    SharedLimit,
    Unsure,
    Changed,
    TooLarge,
}

impl Fail {
    fn code(self) -> &'static str {
        match self {
            Fail::Xml => "xml",
            Fail::Io => "io",
            Fail::Crc => "crc",
            Fail::Utf8 => "utf8",
            Fail::Encoding => "encoding",
            Fail::Chars => "chars",
            Fail::SharedLimit => "shared_limit",
            Fail::Unsure => "unsure",
            Fail::Changed => "changed",
            Fail::TooLarge => "too_large",
        }
    }
    fn from_code(s: &str) -> Option<Fail> {
        Some(match s {
            "xml" => Fail::Xml,
            "crc" => Fail::Crc,
            "utf8" => Fail::Utf8,
            "encoding" => Fail::Encoding,
            "chars" => Fail::Chars,
            _ => return None,
        })
    }
    fn io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self.code())
    }
}

fn from_io(e: &io::Error) -> Fail {
    if e.kind() == io::ErrorKind::InvalidData {
        if let Some(inner) = e.get_ref() {
            if let Some(f) = Fail::from_code(&inner.to_string()) {
                return f;
            }
        }
        return Fail::Xml;
    }
    Fail::Io
}

fn from_xml(e: &quick_xml::Error) -> Fail {
    match e {
        quick_xml::Error::Io(ioe) => from_io(ioe),
        _ => Fail::Xml,
    }
}

type R<T> = Result<T, Fail>;

fn py_err(f: Fail) -> PyErr {
    RowsError::new_err(f.code())
}

/// Every call from Python goes through here: a panic comes back as RowsError("fault"), never through the process.
fn guard<T>(f: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err(RowsError::new_err("fault")),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Bytes: a file the worker opened (its own duplicate descriptor, read by position, never by path) or bytes in memory
// ---------------------------------------------------------------------------------------------------------------------
enum Src {
    File(File),
    Mem(Vec<u8>),
}

impl Src {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Src::File(f) => {
                use std::os::unix::fs::FileExt;
                f.read_at(buf, pos)
            }
            Src::Mem(d) => {
                if pos >= d.len() as u64 {
                    return Ok(0);
                }
                let start = pos as usize;
                let n = buf.len().min(d.len() - start);
                buf[..n].copy_from_slice(&d[start..start + n]);
                Ok(n)
            }
        }
    }
}

/// The member's stored bytes: from its data offset, its compressed size at most.
struct Stored {
    src: Arc<Src>,
    pos: u64,
    end: u64,
}

impl Read for Stored {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.end - self.pos) as usize;
        let n = self.src.read_at(self.pos, &mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Where scan's zipfile found a member: (data offset, compressed size, size, method, crc).
type MemberInfo = (u64, u64, u64, u32, u32);

/// A member as Python's ZipExtFile reads it: at most its declared size, its CRC checked at the end. On the way, what
/// lxml would refuse is refused here: bytes that aren't UTF-8, and characters XML 1.0 doesn't allow. A UTF-8 BOM at
/// the start is dropped, as lxml drops it.
struct Member {
    inner: Box<dyn Read + Send + Sync>,
    left: u64,
    crc: crc32fast::Hasher,
    want_crc: u32,
    pend: Vec<u8>,
    at_start: bool,
    done: bool,
    inflated: Arc<std::sync::atomic::AtomicU64>,
}

impl Member {
    fn open(src: &Arc<Src>, m: MemberInfo) -> R<Member> {
        let (offset, csize, size, method, crc) = m;
        let stored = Stored { src: src.clone(), pos: offset, end: offset.saturating_add(csize) };
        let inner: Box<dyn Read + Send + Sync> = match method {
            0 => Box::new(stored),
            8 => Box::new(flate2::read::DeflateDecoder::new(BufReader::with_capacity(256 * 1024, stored))),
            _ => return Err(Fail::Unsure),
        };
        Ok(Member { inner, left: size, crc: crc32fast::Hasher::new(), want_crc: crc, pend: Vec::new(), at_start: true, done: false,
                    inflated: Arc::new(std::sync::atomic::AtomicU64::new(0)) })
    }

    fn finish(&mut self) -> io::Result<()> {
        self.done = true;
        if !self.pend.is_empty() {
            return Err(Fail::Utf8.io());
        }
        let crc = std::mem::replace(&mut self.crc, crc32fast::Hasher::new()).finalize();
        if crc != self.want_crc {
            return Err(Fail::Crc.io());
        }
        Ok(())
    }

    /// UTF-8, and XML 1.0's characters: no control character but TAB, LF and CR; no U+FFFE or U+FFFF.
    fn check(&mut self, data: &[u8]) -> io::Result<()> {
        let mut d = data;
        if !self.pend.is_empty() {
            let need = utf8_len(self.pend[0]).ok_or_else(|| Fail::Utf8.io())?;
            let take = (need - self.pend.len()).min(d.len());
            self.pend.extend_from_slice(&d[..take]);
            d = &d[take..];
            if self.pend.len() < need {
                return Ok(());
            }
            let s = std::str::from_utf8(&self.pend).map_err(|_| Fail::Utf8.io())?;
            check_chars(s.as_bytes())?;
            self.pend.clear();
        }
        match std::str::from_utf8(d) {
            Ok(_) => check_chars(d),
            Err(e) => {
                if e.error_len().is_some() {
                    return Err(Fail::Utf8.io());
                }
                let ok = e.valid_up_to();
                check_chars(&d[..ok])?;
                self.pend.extend_from_slice(&d[ok..]);
                Ok(())
            }
        }
    }
}

fn utf8_len(b: u8) -> Option<usize> {
    match b {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

fn check_chars(b: &[u8]) -> io::Result<()> {
    if !b.iter().all(|&c| c >= 0x20 || c == 9 || c == 10 || c == 13) {
        return Err(Fail::Chars.io());
    }
    if !b.is_ascii() {
        let n = b.len();
        let mut i = 0;
        while let Some(off) = b[i..].iter().position(|&c| c == 0xef) {
            let j = i + off;
            if j + 2 < n && b[j + 1] == 0xbf && (b[j + 2] == 0xbe || b[j + 2] == 0xbf) {
                return Err(Fail::Chars.io());
            }
            i = j + 1;
        }
    }
    Ok(())
}

impl Read for Member {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.done {
                return Ok(0);
            }
            let want = (out.len() as u64).min(self.left) as usize;
            if want == 0 {
                if out.is_empty() {
                    return Ok(0);
                }
                self.finish()?;
                return Ok(0);
            }
            let mut n = match self.inner.read(&mut out[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::InvalidInput || e.kind() == io::ErrorKind::InvalidData => return Err(Fail::Crc.io()),
                Err(e) => return Err(e),
            };
            if n == 0 {
                self.finish()?;
                return Ok(0);
            }
            self.crc.update(&out[..n]);
            self.left -= n as u64;
            self.inflated.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            if self.at_start {
                self.at_start = false;
                if n >= 3 && out[..3] == [0xef, 0xbb, 0xbf] {
                    out.copy_within(3..n, 0);
                    n -= 3;
                }
            }
            if n == 0 {
                continue;
            }
            self.check(&out[..n])?;
            return Ok(n);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// XML, as strictly as lxml takes it: what lxml refuses, refused here; anything this walk isn't sure of, refused too.
// Nothing is copied that a walk doesn't keep: an element's name is known by its local name, and only the attributes
// a walk reads (r, t, s) are kept, each checked like every other.
// ---------------------------------------------------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Row,
    C,
    V,
    Is,
    T,
    Si,
    RPh,
    Other,
}

fn name_of(local: &[u8]) -> Name {
    match local {
        b"row" => Name::Row,
        b"c" => Name::C,
        b"v" => Name::V,
        b"is" => Name::Is,
        b"t" => Name::T,
        b"si" => Name::Si,
        b"rPh" => Name::RPh,
        _ => Name::Other,
    }
}

/// What a row's or a cell's attributes say, as _xl_attr(elem, name) finds r, t and s (the attribute of exactly that
/// name, else the first whose local name it is), decided while their text is still the event's own.
#[derive(Clone, Copy)]
enum Num {
    Absent,
    Val(i128),
    Bad,
    Unsure,
}

#[derive(Clone, Copy)]
struct Kept {
    /// a row: int(r) when r is there and not empty
    row: Num,
    /// a cell: its column from r's letters, when r is there and not empty
    col: Option<i128>,
    ctype: CType,
    /// a cell: int(s), asked only if a value needs it
    style: Num,
}

impl Kept {
    fn none() -> Kept {
        Kept { row: Num::Absent, col: None, ctype: CType::Num, style: Num::Absent }
    }
}

fn num_of(s: Option<&str>) -> Num {
    match s {
        None => Num::Absent,
        Some(t) => match py_int(t) {
            Ok(Some(v)) => Num::Val(v),
            Ok(None) => Num::Bad,
            Err(_) => Num::Unsure,
        },
    }
}

enum Ev {
    Start { name: Name, kept: Kept, empty: bool },
    End,
    Text(String),
    /// A comment or a processing instruction inside an element: lxml counts it a child, so an element's text stops there.
    Mark,
    Eof,
}

const XML_NS: &[u8] = b"http://www.w3.org/XML/1998/namespace";
const MAX_PREFIXED: usize = 32;

struct Xml {
    rd: Reader<BufReader<Member>>,
    buf: Vec<u8>,
    depth: usize,
    seen_root: bool,
    first: bool,
    ns: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    inflated: Arc<std::sync::atomic::AtomicU64>,
    keep_attrs: bool,
}

fn local_of(name: &[u8]) -> &[u8] {
    match name.iter().position(|&c| c == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

fn prefix_of(name: &[u8]) -> Option<&[u8]> {
    name.iter().position(|&c| c == b':').map(|i| &name[..i])
}

/// Text as the parser gives it: line ends made LF (CRLF and a lone CR), then references replaced.
fn text_value(raw: &[u8]) -> R<String> {
    let s = std::str::from_utf8(raw).map_err(|_| Fail::Utf8)?;
    let s: Cow<str> = if s.contains('\r') { Cow::Owned(s.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(s) };
    let u = quick_xml::escape::unescape(&s).map_err(|_| Fail::Xml)?;
    if let Cow::Owned(ref o) = u {
        check_text(o)?;
    }
    Ok(u.into_owned())
}

/// An attribute's value as XML normalizes it: each literal TAB, LF and CR (a CRLF once) is a space, then references.
fn attr_value(raw: &[u8]) -> R<Cow<'_, str>> {
    let s = std::str::from_utf8(raw).map_err(|_| Fail::Utf8)?;
    if s.as_bytes().contains(&b'<') {
        return Err(Fail::Xml);
    }
    if s.as_bytes().iter().any(|&c| c == b'\r' || c == b'\n' || c == b'\t' || c == b'&') {
        let n: String = s.replace("\r\n", " ").replace(['\r', '\n', '\t'], " ");
        let u = quick_xml::escape::unescape(&n).map_err(|_| Fail::Xml)?.into_owned();
        check_text(&u)?;
        return Ok(Cow::Owned(u));
    }
    Ok(Cow::Borrowed(s))
}

/// An XML name as lxml takes it, ASCII only (a name with any other character is left to lxml: Unsure). At most one
/// colon, and not at either end.
fn check_name(n: &[u8]) -> R<()> {
    if n.is_empty() {
        return Err(Fail::Xml);
    }
    if !n.is_ascii() {
        return Err(Fail::Unsure);
    }
    let first = n[0];
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return Err(Fail::Xml);
    }
    if !n.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b':' || c == b'.' || c == b'-') {
        return Err(Fail::Xml);
    }
    let colons = n.iter().filter(|&&c| c == b':').count();
    if colons > 1 {
        return Err(Fail::Unsure);
    }
    if colons == 1 && (n[0] == b':' || n[n.len() - 1] == b':') {
        return Err(Fail::Xml);
    }
    Ok(())
}

fn is_ws(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\n' || c == b'\r'
}

/// A start tag's text (its name and attributes, as the parser hands it) checked as XML's grammar has it: a name, then
/// each attribute after white space, as name = "value" or name = 'value', with no '<' in a value. Gives the attributes'
/// names and values, raw.
fn check_tag(t: &[u8]) -> R<Vec<(&[u8], &[u8])>> {
    let n = t.len();
    let mut i = 0;
    while i < n && !is_ws(t[i]) {
        i += 1;
    }
    check_name(&t[..i])?;
    let mut out = Vec::new();
    loop {
        let ws_start = i;
        while i < n && is_ws(t[i]) {
            i += 1;
        }
        if i == n {
            return Ok(out);
        }
        if i == ws_start {
            return Err(Fail::Xml);
        }
        let k0 = i;
        while i < n && !is_ws(t[i]) && t[i] != b'=' {
            i += 1;
        }
        let key = &t[k0..i];
        check_name(key)?;
        while i < n && is_ws(t[i]) {
            i += 1;
        }
        if i == n || t[i] != b'=' {
            return Err(Fail::Xml);
        }
        i += 1;
        while i < n && is_ws(t[i]) {
            i += 1;
        }
        if i == n || (t[i] != b'"' && t[i] != b'\'') {
            return Err(Fail::Xml);
        }
        let q = t[i];
        i += 1;
        let v0 = i;
        while i < n && t[i] != q {
            if t[i] == b'<' {
                return Err(Fail::Xml);
            }
            i += 1;
        }
        if i == n {
            return Err(Fail::Xml);
        }
        out.push((key, &t[v0..i]));
        i += 1;
    }
}

/// A namespace's URI of a form lxml surely takes: http(s)://host/path or urn:name:rest, in plain characters. Any other
/// is left to lxml (Unsure); an empty default namespace is allowed.
fn check_ns_uri(u: &[u8], default: bool) -> R<()> {
    if u.is_empty() && default {
        return Ok(());
    }
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"._~/-".contains(&c);
    let ok = if let Some(rest) = u.strip_prefix(b"http://").or_else(|| u.strip_prefix(b"https://")) {
        let host_end = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
        let host = &rest[..host_end];
        !host.is_empty() && host.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-') && rest[host_end..].iter().all(|&c| plain(c))
    } else if let Some(rest) = u.strip_prefix(b"urn:") {
        !rest.is_empty() && rest[0].is_ascii_alphanumeric() && rest.iter().all(|&c| plain(c) || c == b':')
    } else {
        false
    };
    if ok { Ok(()) } else { Err(Fail::Unsure) }
}

/// The XML declaration as lxml surely takes it: version 1.0, then perhaps UTF-8, then perhaps standalone yes or no.
fn check_decl(t: &[u8]) -> R<()> {
    let attrs = check_tag(t)?;
    let mut k = 0;
    let get = |k: usize, name: &[u8]| attrs.get(k).filter(|(key, _)| *key == name).map(|(_, v)| *v);
    match get(k, b"version") {
        Some(b"1.0") => k += 1,
        _ => return Err(Fail::Unsure),
    }
    if let Some(enc) = get(k, b"encoding") {
        let e = String::from_utf8_lossy(enc).to_ascii_lowercase();
        if e != "utf-8" && e != "utf8" {
            return Err(Fail::Encoding);
        }
        k += 1;
    }
    if let Some(sa) = get(k, b"standalone") {
        if sa != b"yes" && sa != b"no" {
            return Err(Fail::Unsure);
        }
        k += 1;
    }
    if k != attrs.len() {
        return Err(Fail::Unsure);
    }
    Ok(())
}

/// A character a reference brought in must be one XML allows.
fn check_text(s: &str) -> R<()> {
    for c in s.chars() {
        let u = c as u32;
        if (u < 0x20 && u != 9 && u != 10 && u != 13) || u == 0xfffe || u == 0xffff {
            return Err(Fail::Chars);
        }
    }
    Ok(())
}

fn find_ns<'a>(prefix: &[u8], scope: &'a [(Vec<u8>, Vec<u8>)], ns: &'a [Vec<(Vec<u8>, Vec<u8>)>]) -> Option<&'a [u8]> {
    if prefix == b"xml" {
        return Some(XML_NS);
    }
    for (p, u) in scope.iter().rev() {
        if p.as_slice() == prefix {
            return Some(u);
        }
    }
    for level in ns.iter().rev() {
        for (p, u) in level.iter().rev() {
            if p.as_slice() == prefix {
                return Some(u);
            }
        }
    }
    None
}

impl Xml {
    fn open(src: &Arc<Src>, m: MemberInfo) -> R<Xml> {
        let member = Member::open(src, m)?;
        let inflated = member.inflated.clone();
        let mut rd = Reader::from_reader(BufReader::with_capacity(256 * 1024, member));
        {
            let c = rd.config_mut();
            c.trim_text(false);
            c.check_end_names = true;
            c.check_comments = true;
            c.expand_empty_elements = false;
            c.allow_unmatched_ends = false;
        }
        Ok(Xml { rd, buf: Vec::with_capacity(4096), depth: 0, seen_root: false, first: true, ns: Vec::new(), inflated,
                 keep_attrs: true })
    }

    /// An element's start: its name, the attributes a walk reads, and every check lxml makes of it.
    fn start(&mut self, e: &BytesStart, empty: bool) -> R<Ev> {
        if self.depth == 0 {
            if self.seen_root {
                return Err(Fail::Xml);
            }
            self.seen_root = true;
        }
        let raw_tag: &[u8] = e;
        check_tag(raw_tag)?;
        let qname = e.name();
        let qname = qname.as_ref();
        let name = name_of(local_of(qname));
        let want = self.keep_attrs && (name == Name::C || name == Name::Row);
        let mut slots: [Option<Cow<str>>; 6] = [None, None, None, None, None, None];
        let mut scope: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut prefixed: [(&[u8], &[u8]); MAX_PREFIXED] = [(b"", b""); MAX_PREFIXED];
        let mut n_prefixed = 0usize;
        for a in e.attributes().with_checks(true) {
            let a = a.map_err(|_| Fail::Xml)?;
            let key: &[u8] = a.key.into_inner();
            let raw: &[u8] = match a.value {
                Cow::Borrowed(b) => b,
                Cow::Owned(_) => return Err(Fail::Unsure),
            };
            let value = attr_value(raw)?;
            if key == b"xmlns" {
                check_ns_uri(value.as_bytes(), true)?;
                scope.push((Vec::new(), value.into_owned().into_bytes()));
                continue;
            }
            let (prefix, local) = match prefix_of(key) {
                Some(p) => (Some(p), local_of(key)),
                None => (None, key),
            };
            if let Some(p) = prefix {
                if p == b"xmlns" {
                    if value.is_empty() || local == b"xmlns" || local.is_empty() {
                        return Err(Fail::Xml);
                    }
                    if local == b"xml" {
                        return Err(Fail::Unsure);
                    }
                    check_ns_uri(value.as_bytes(), false)?;
                    scope.push((local.to_vec(), value.into_owned().into_bytes()));
                    continue;
                }
                if p.is_empty() {
                    return Err(Fail::Xml);
                }
                if n_prefixed == MAX_PREFIXED {
                    return Err(Fail::Unsure);
                }
                // the key's bytes live in the event, as long as this call: kept by position for the check below
                prefixed[n_prefixed] = (p, local);
                n_prefixed += 1;
            }
            if want {
                let k = match local {
                    b"r" => 0,
                    b"t" => 1,
                    b"s" => 2,
                    _ => 9,
                };
                if k < 3 {
                    if prefix.is_none() {
                        slots[k] = Some(value);
                    } else if slots[k + 3].is_none() {
                        slots[k + 3] = Some(value);
                    }
                }
            }
        }
        let mut kept = Kept::none();
        if want {
            let pick = |i: usize| slots[i].as_deref().or(slots[i + 3].as_deref());
            let r = pick(0).filter(|v| !v.is_empty());
            if name == Name::Row {
                kept.row = num_of(r);
            } else {
                kept.col = match r {
                    Some(r) => {
                        let cut = r.find(|ch: char| ch.is_ascii_digit()).unwrap_or(r.len());
                        Some(col2idx(&r[..cut]) - 1)
                    }
                    None => None,
                };
                kept.ctype = ctype_of(pick(1));
                kept.style = num_of(pick(2));
            }
        }
        // every prefix bound, and no two attributes with the same name once their prefixes are resolved
        if let Some(p) = prefix_of(qname) {
            if p.is_empty() || p == b"xmlns" || find_ns(p, &scope, &self.ns).is_none() {
                return Err(Fail::Xml);
            }
        }
        for i in 0..n_prefixed {
            let (p, l) = prefixed[i];
            let u = find_ns(p, &scope, &self.ns).ok_or(Fail::Xml)?;
            for &(p2, l2) in prefixed.iter().take(i) {
                if l2 == l && find_ns(p2, &scope, &self.ns) == Some(u) {
                    return Err(Fail::Xml);
                }
            }
        }
        if !empty {
            self.depth += 1;
            self.ns.push(scope);
        }
        Ok(Ev::Start { name, kept, empty })
    }

    fn next(&mut self) -> R<Ev> {
        let mut buf = std::mem::take(&mut self.buf);
        let out = self.next_into(&mut buf);
        self.buf = buf;
        out
    }

    fn next_into(&mut self, buf: &mut Vec<u8>) -> R<Ev> {
        loop {
            buf.clear();
            let ev = self.rd.read_event_into(buf).map_err(|e| from_xml(&e))?;
            let first = std::mem::replace(&mut self.first, false);
            match ev {
                Event::Decl(d) => {
                    if !first {
                        return Err(Fail::Xml);
                    }
                    let raw: &[u8] = &d;
                    check_decl(raw)?;
                    continue;
                }
                Event::DocType(_) => return Err(Fail::Unsure),
                Event::PI(p) => {
                    if p.target().eq_ignore_ascii_case(b"xml") {
                        return Err(Fail::Xml);
                    }
                    check_name(p.target())?;
                    if p.target().contains(&b':') {
                        return Err(Fail::Unsure);
                    }
                    if self.depth > 0 {
                        return Ok(Ev::Mark);
                    }
                    continue;
                }
                Event::Comment(c) => {
                    let raw: &[u8] = &c;
                    if raw.last() == Some(&b'-') {
                        return Err(Fail::Xml);
                    }
                    if self.depth > 0 {
                        return Ok(Ev::Mark);
                    }
                    continue;
                }
                Event::Start(e) => return self.start(&e, false),
                Event::Empty(e) => return self.start(&e, true),
                Event::End(_) => {
                    if self.depth == 0 {
                        return Err(Fail::Xml);
                    }
                    self.depth -= 1;
                    self.ns.pop();
                    return Ok(Ev::End);
                }
                Event::Text(t) => {
                    let raw: &[u8] = &t;
                    if raw.windows(3).any(|w| w == b"]]>") {
                        return Err(Fail::Xml);
                    }
                    if self.depth == 0 {
                        if raw.iter().all(|&c| c == b' ' || c == b'\t' || c == b'\n' || c == b'\r') {
                            continue;
                        }
                        return Err(Fail::Xml);
                    }
                    return Ok(Ev::Text(text_value(raw)?));
                }
                Event::CData(c) => {
                    if self.depth == 0 {
                        return Err(Fail::Xml);
                    }
                    let s = std::str::from_utf8(&c).map_err(|_| Fail::Utf8)?;
                    let s = if s.contains('\r') { s.replace("\r\n", "\n").replace('\r', "\n") } else { s.to_string() };
                    return Ok(Ev::Text(s));
                }
                Event::Eof => {
                    if self.depth != 0 || !self.seen_root {
                        return Err(Fail::Xml);
                    }
                    return Ok(Ev::Eof);
                }
            }
        }
    }

    fn inflated(&self) -> u64 {
        self.inflated.load(std::sync::atomic::Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Python's own conversions, where they decide a cell: unsure of any text that isn't ASCII
// ---------------------------------------------------------------------------------------------------------------------
fn py_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\x1f')
}

/// Python's int(text): Ok(None) where Python raises ValueError; Unsure where it isn't ASCII.
fn py_int(s: &str) -> R<Option<i128>> {
    if !s.is_ascii() {
        return Err(Fail::Unsure);
    }
    let t = s.trim_matches(py_ws);
    if t.is_empty() {
        return Ok(None);
    }
    let (neg, digits) = match t.as_bytes()[0] {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return Ok(None);
    }
    let clean: String = digits.chars().filter(|&c| c != '_').collect();
    if !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    // past i128, Python's int is still an int: these callers only compare it with small numbers
    let v = match clean.trim_start_matches('0').len() {
        0 => 0,
        n if n > 37 => return Ok(Some(if neg { i128::MIN } else { i128::MAX })),
        _ => clean.parse::<i128>().map_err(|_| Fail::Unsure)?,
    };
    Ok(Some(if neg { -v } else { v }))
}

/// Python's float(text): Ok(None) where Python raises ValueError; Unsure where it isn't ASCII.
fn py_float(s: &str) -> R<Option<f64>> {
    if !s.is_ascii() {
        return Err(Fail::Unsure);
    }
    let t = s.trim_matches(py_ws);
    if t.is_empty() {
        return Ok(None);
    }
    let body = t.strip_prefix(['+', '-']).unwrap_or(t);
    let lower = body.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" || lower == "nan" {
        let v = if lower == "nan" { f64::NAN } else { f64::INFINITY };
        return Ok(Some(if t.starts_with('-') { -v } else { v }));
    }
    // digits, one point, an exponent: an underscore only between two digits
    let b = body.as_bytes();
    let mut out = String::with_capacity(b.len() + 1);
    if t.starts_with('-') {
        out.push('-');
    }
    let mut i = 0;
    let mut digits_before = 0;
    let mut digits_after = 0;
    let mut seen_point = false;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_' || b[i] == b'.') {
        let c = b[i];
        if c == b'_' {
            if i == 0 || !b[i - 1].is_ascii_digit() || i + 1 >= b.len() || !b[i + 1].is_ascii_digit() {
                return Ok(None);
            }
        } else if c == b'.' {
            if seen_point {
                return Ok(None);
            }
            seen_point = true;
            out.push('.');
        } else {
            if seen_point {
                digits_after += 1;
            } else {
                digits_before += 1;
            }
            out.push(c as char);
        }
        i += 1;
    }
    if digits_before + digits_after == 0 {
        return Ok(None);
    }
    if i < b.len() {
        if b[i] != b'e' && b[i] != b'E' {
            return Ok(None);
        }
        out.push('e');
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            out.push(b[i] as char);
            i += 1;
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            if b[i] == b'_' {
                if i == start || !b[i - 1].is_ascii_digit() || i + 1 >= b.len() || !b[i + 1].is_ascii_digit() {
                    return Ok(None);
                }
            } else {
                out.push(b[i] as char);
            }
            i += 1;
        }
        if i == start || i < b.len() {
            return Ok(None);
        }
    }
    out.parse::<f64>().map(Some).map_err(|_| Fail::Unsure)
}

fn round_half_even(x: f64) -> f64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 {
        2.0 * (x / 2.0).round()
    } else {
        r
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// _xl_render_date, with datetime's range and timedelta's rounding: None where Python raises.
fn render_date(serial: f64, date1904: bool) -> Option<String> {
    if !serial.is_finite() {
        return None;
    }
    if (0.0..1.0).contains(&serial) {
        let total = round_half_even(serial * 86400.0) as i64;
        let (h, rem) = (total / 3600, total % 3600);
        return Some(format!("{:02}:{:02}:{:02}", h, rem / 60, rem % 60));
    }
    let ip = serial.trunc();
    let fp = serial - ip;
    if ip.abs() > 1e9 {
        return None;
    }
    let p = fp * 86_400_000_000.0;
    let pi = p.trunc();
    let pf = p - pi;
    let us: i128 = (ip as i128) * 86_400_000_000 + (pi as i128) + (round_half_even(pf) as i128);
    let epoch_days = if date1904 { days_from_civil(1904, 1, 1) } else { days_from_civil(1899, 12, 30) };
    let day_us: i128 = 86_400_000_000;
    let total_days = epoch_days as i128 + us.div_euclid(day_us);
    let in_day = us.rem_euclid(day_us);
    let (y, m, d) = civil_from_days(total_days as i64);
    if !(1..=9999).contains(&y) {
        return None;
    }
    // strftime's %Y as glibc writes it: the year's digits, not padded (513, not 0513)
    if (serial - serial.trunc()).abs() < 1e-9 {
        return Some(format!("{}-{:02}-{:02}", y, m, d));
    }
    let secs = (in_day / 1_000_000) as i64;
    Some(format!("{}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, secs / 3600, (secs % 3600) / 60, secs % 60))
}

/// clean_text: controls become spaces (LF kept, CRLF and CR become LF, TAB a space), NFC.
fn clean(s: &str) -> Cow<'_, str> {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Cow::Borrowed(s);
    }
    let mut t: String = if s.contains('\r') { s.replace("\r\n", "\n") } else { s.to_string() };
    if !t.is_ascii() {
        t = t.nfc().collect();
    }
    Cow::Owned(
        t.chars()
            .map(|c| {
                let u = c as u32;
                if u == 10 || u == 13 {
                    '\n'
                } else if u < 32 || (127..160).contains(&u) {
                    ' '
                } else {
                    c
                }
            })
            .collect(),
    )
}

fn col2idx(letters: &str) -> i128 {
    let mut idx: i128 = 0;
    for ch in letters.chars() {
        idx = idx.saturating_mul(26).saturating_add((ch as i128) - 65 + 1);
    }
    idx
}

// ---------------------------------------------------------------------------------------------------------------------
// Shared strings: _xl_shared_strings, in steps
// ---------------------------------------------------------------------------------------------------------------------
struct SiNode {
    is_t: bool,
    under_rph: bool,
    had_child: bool,
}

struct SharedState {
    xml: Xml,
    out: Vec<String>,
    total: u64,
    in_si: Option<usize>,
    stack: Vec<SiNode>,
    cur: String,
    done: bool,
    max_entries: usize,
    max_chars: u64,
}

impl SharedState {
    /// Up to `max_si` strings more; true when the member is through.
    fn step(&mut self, max_si: usize) -> R<bool> {
        let mut k = 0;
        while !self.done && k < max_si {
            match self.xml.next()? {
                Ev::Start { name, empty, .. } => {
                    if self.in_si.is_none() {
                        if name == Name::Si {
                            if empty {
                                self.push_si(String::new())?;
                                k += 1;
                            } else {
                                self.in_si = Some(self.xml.depth);
                                self.stack.clear();
                                self.cur.clear();
                            }
                        }
                        continue;
                    }
                    if name == Name::Si {
                        return Err(Fail::Unsure);
                    }
                    let parent_rph = match self.stack.last_mut() {
                        Some(top) => {
                            top.had_child = true;
                            top.under_rph
                        }
                        None => false,
                    };
                    if !empty {
                        self.stack.push(SiNode { is_t: name == Name::T, under_rph: parent_rph || name == Name::RPh, had_child: false });
                    }
                }
                Ev::Mark => {
                    if let Some(top) = self.stack.last_mut() {
                        top.had_child = true;
                    }
                }
                Ev::Text(t) => {
                    if self.in_si.is_some() {
                        if let Some(top) = self.stack.last() {
                            if top.is_t && !top.under_rph && !top.had_child {
                                self.cur.push_str(&t);
                            }
                        }
                    }
                }
                Ev::End => {
                    if let Some(d) = self.in_si {
                        if self.xml.depth + 1 == d {
                            self.in_si = None;
                            let s = std::mem::take(&mut self.cur);
                            self.push_si(s)?;
                            k += 1;
                        } else {
                            self.stack.pop();
                        }
                    }
                }
                Ev::Eof => self.done = true,
            }
        }
        Ok(self.done)
    }

    fn push_si(&mut self, s: String) -> R<()> {
        self.total += s.chars().count() as u64;
        self.out.push(s);
        if self.out.len() > self.max_entries || self.total > self.max_chars {
            return Err(Fail::SharedLimit);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// A sheet: _xl_typed_rows and _xl_render_cell, a row at a time
// ---------------------------------------------------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq)]
enum CType {
    Num,
    S,
    Str,
    B,
    E,
    Inline,
}

/// A cell's own attributes as _xl_render_cell reads them: ctype from t ("" and anything else is a number), the
/// style as int(s) would give it (decided only if a value needs it).
struct Cell {
    ctype: CType,
    style: Num,
    raw: Option<String>,
    inline: Option<String>,
}

fn ctype_of(t: Option<&str>) -> CType {
    match t.unwrap_or("") {
        "s" => CType::S,
        "str" => CType::Str,
        "b" => CType::B,
        "e" => CType::E,
        "inlineStr" => CType::Inline,
        _ => CType::Num,
    }
}

struct Book {
    shared: Vec<String>,
    date_xf: HashSet<i128>,
    date1904: bool,
}

/// _xl_render_cell. With `value` false, only whether there is a value, and its type: what the first walk needs past
/// the rows it keeps. Every question Python would raise on is asked either way, so both walks refuse alike.
fn render(c: &Cell, book: &Book, value: bool) -> R<Option<(String, u8)>> {
    if c.ctype == CType::Inline {
        return Ok(match &c.inline {
            Some(s) if !s.is_empty() => Some((if value { s.clone() } else { String::new() }, T_STR)),
            _ => None,
        });
    }
    let raw = match &c.raw {
        Some(r) if !r.is_empty() => r,
        _ => return Ok(None),
    };
    let keep = |s: &String| if value { s.clone() } else { String::new() };
    Ok(match c.ctype {
        CType::S => {
            let text: &String = match py_int(raw)? {
                Some(i) => {
                    let n = book.shared.len() as i128;
                    let k = if i < 0 { i + n } else { i };
                    if k >= 0 && k < n { &book.shared[k as usize] } else { raw }
                }
                None => raw,
            };
            if text.is_empty() { None } else { Some((keep(text), T_STR)) }
        }
        CType::Str => Some((keep(raw), T_STR)),
        CType::B => {
            if !raw.is_ascii() {
                return Err(Fail::Unsure);
            }
            Some((if !value { String::new() } else if raw.trim_matches(py_ws) == "1" { "TRUE".into() } else { "FALSE".into() }, T_BOOL))
        }
        CType::E => Some((keep(raw), T_ERR)),
        CType::Num | CType::Inline => {
            let date = match c.style {
                Num::Val(si) => book.date_xf.contains(&si),
                Num::Absent | Num::Bad => false,
                Num::Unsure => return Err(Fail::Unsure),
            };
            if date {
                if let Some(f) = py_float(raw)? {
                    if let Some(d) = render_date(f, book.date1904) {
                        return Ok(Some((if value { d } else { String::new() }, T_DATE)));
                    }
                }
            }
            Some((keep(raw), T_NUM))
        }
    })
}

/// One row with something in it: its number, and its cells with a value, each at its place in the row (values only
/// where the walk keeps them).
struct Row {
    num: i64,
    cells: Vec<(usize, String, u8)>,
    len: usize,
}

struct SheetState {
    xml: Xml,
    book: Arc<Book>,
    /// whether the rows' values are kept (the second walk, and the first walk's first rows)
    values: bool,
    seq_row: i64,
    row_depth: Option<usize>,
    row_len: usize,
    row_cells: Vec<(usize, String, u8)>,
    row_last: usize,
    seq_col: i128,
    cell: Option<Cell>,
    cell_ref: Option<i128>,
    cell_depth: usize,
    // below the cell: each element's name and whether a child has started (lxml's .text is the text before it)
    path: Vec<(Name, bool)>,
    v_text: Option<String>,
    is_parts: String,
    in_is: bool,
    done: bool,
}

impl SheetState {
    fn new(mut xml: Xml, book: Arc<Book>) -> SheetState {
        xml.keep_attrs = true;
        SheetState { xml, book, values: true, seq_row: 0, row_depth: None, row_len: 0, row_cells: Vec::new(), row_last: 0, seq_col: -1,
                     cell: None, cell_ref: None, cell_depth: 0, path: Vec::new(), v_text: None, is_parts: String::new(), in_is: false,
                     done: false }
    }

    /// The cell's column: from its reference's letters (as _xl_col2idx counts them), else the one after the last.
    fn column_of(&self, col: Option<i128>) -> R<i128> {
        let ci = match col {
            Some(c) => c,
            None => self.seq_col + 1,
        };
        if ci > COLUMN_INDEX_MAX {
            return Err(Fail::Unsure);
        }
        Ok(ci)
    }

    fn place(&mut self, ci: i128, c: Cell) -> R<()> {
        self.seq_col = ci;
        let val = render(&c, &self.book, self.values)?;
        let p = (self.row_len as i128).max(ci) as usize;
        self.row_len = p + 1;
        if let Some((v, t)) = val {
            self.row_last = p + 1;
            if self.values {
                self.row_cells.push((p, v, t));
            } else {
                self.row_cells.clear();
                self.row_cells.push((p, v, t));
            }
        }
        Ok(())
    }

    /// The next row with something in it, or None when the sheet is through.
    fn next_row(&mut self) -> R<Option<Row>> {
        while !self.done {
            match self.xml.next()? {
                Ev::Start { name, kept, empty } => {
                    if self.cell.is_some() {
                        let depth_in = self.xml.depth - if empty { 0 } else { 1 } - self.cell_depth;
                        if let Some(top) = self.path.last_mut() {
                            top.1 = true;
                        }
                        if depth_in == 0 {
                            if name == Name::Is {
                                self.in_is = true;
                                self.is_parts.clear();
                                if empty {
                                    self.cell.as_mut().unwrap().inline = Some(String::new());
                                    self.in_is = false;
                                }
                            } else if name == Name::V {
                                self.v_text = None;
                                if empty {
                                    self.cell.as_mut().unwrap().raw = None;
                                }
                            }
                        }
                        if !empty {
                            self.path.push((name, false));
                        }
                        continue;
                    }
                    if name == Name::Row {
                        if self.row_depth.is_some() {
                            return Err(Fail::Unsure);
                        }
                        self.seq_row = match kept.row {
                            Num::Absent => self.seq_row.checked_add(1).ok_or(Fail::Unsure)?,
                            Num::Val(v) if v >= i64::MIN as i128 && v <= i64::MAX as i128 => v as i64,
                            _ => return Err(Fail::Unsure),
                        };
                        self.row_len = 0;
                        self.row_last = 0;
                        self.row_cells.clear();
                        self.seq_col = -1;
                        if !empty {
                            self.row_depth = Some(self.xml.depth);
                        }
                        continue;
                    }
                    if let Some(rd) = self.row_depth {
                        let d = self.xml.depth - if empty { 0 } else { 1 };
                        if name == Name::C && d == rd {
                            let ci = self.column_of(kept.col)?;
                            let c = Cell { ctype: kept.ctype, style: kept.style, raw: None, inline: None };
                            if empty {
                                self.place(ci, c)?;
                            } else {
                                self.cell = Some(c);
                                self.cell_ref = Some(ci);
                                self.cell_depth = self.xml.depth;
                                self.path.clear();
                                self.v_text = None;
                                self.in_is = false;
                            }
                        }
                    }
                }
                Ev::Mark => {
                    if self.cell.is_some() {
                        if let Some(top) = self.path.last_mut() {
                            top.1 = true;
                        }
                    }
                }
                Ev::Text(txt) => {
                    if self.cell.is_some() {
                        if let Some((name, child)) = self.path.last() {
                            if !*child {
                                if self.path.len() == 1 && *name == Name::V {
                                    match &mut self.v_text {
                                        Some(v) => v.push_str(&txt),
                                        None => self.v_text = Some(txt),
                                    }
                                } else if self.in_is && *name == Name::T {
                                    self.is_parts.push_str(&txt);
                                }
                            }
                        }
                    }
                }
                Ev::End => {
                    if self.cell.is_some() {
                        if self.path.is_empty() {
                            let c = self.cell.take().unwrap();
                            let ci = self.cell_ref.take().unwrap_or(self.seq_col + 1);
                            self.place(ci, c)?;
                            continue;
                        }
                        let (name, _) = self.path.pop().unwrap();
                        if self.path.is_empty() {
                            if name == Name::V {
                                self.cell.as_mut().unwrap().raw = self.v_text.take();
                            } else if name == Name::Is {
                                let joined = std::mem::take(&mut self.is_parts);
                                self.cell.as_mut().unwrap().inline = Some(joined);
                                self.in_is = false;
                            }
                        }
                        continue;
                    }
                    if let Some(rd) = self.row_depth {
                        if self.xml.depth + 1 == rd {
                            self.row_depth = None;
                            if self.row_last > 0 {
                                let cells = std::mem::take(&mut self.row_cells);
                                return Ok(Some(Row { num: self.seq_row, cells, len: self.row_last }));
                            }
                        }
                    }
                }
                Ev::Eof => self.done = true,
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------------------------------
/// One workbook: its bytes, then its shared strings, its date styles and its date system.
#[pyclass(module = "ds_rows")]
struct Workbook {
    src: Arc<Src>,
    book: Option<Arc<Book>>,
    shared: Option<SharedState>,
    date_xf: HashSet<i128>,
    date1904: bool,
}

#[pymethods]
impl Workbook {
    /// fd: a descriptor of the caller's own (a duplicate), owned and closed here; or data: the bytes.
    #[new]
    #[pyo3(signature = (fd, data, date_xf, date1904))]
    fn new(fd: Option<i32>, data: Option<Vec<u8>>, date_xf: Vec<i64>, date1904: bool) -> PyResult<Workbook> {
        guard(|| {
            let src = match (fd, data) {
                (Some(fd), _) => {
                    use std::os::fd::FromRawFd;
                    if fd < 0 {
                        return Err(py_err(Fail::Io));
                    }
                    Src::File(unsafe { File::from_raw_fd(fd) })
                }
                (None, Some(d)) => Src::Mem(d),
                _ => return Err(py_err(Fail::Io)),
            };
            Ok(Workbook { src: Arc::new(src), book: None, shared: None, date_xf: date_xf.into_iter().map(|v| v as i128).collect(), date1904 })
        })
    }

    /// The shared strings member, read in steps of `step` with `limits` as _xl_shared_strings has them. None: there are none.
    #[pyo3(signature = (member, max_entries, max_chars))]
    fn shared_begin(&mut self, member: Option<MemberInfo>, max_entries: usize, max_chars: u64) -> PyResult<()> {
        guard(|| {
            match member {
                None => {
                    self.book = Some(Arc::new(Book { shared: Vec::new(), date_xf: self.date_xf.clone(), date1904: self.date1904 }));
                }
                Some(m) => {
                    let xml = Xml::open(&self.src, m).map_err(py_err)?;
                    self.shared = Some(SharedState { xml, out: Vec::new(), total: 0, in_si: None, stack: Vec::new(), cur: String::new(), done: false,
                                                     max_entries, max_chars });
                }
            }
            Ok(())
        })
    }

    /// Reads up to `max_si` more shared strings; True when they are all in.
    fn shared_step(&mut self, py: Python<'_>, max_si: usize) -> PyResult<bool> {
        guard(|| {
            if self.book.is_some() {
                return Ok(true);
            }
            let st = self.shared.as_mut().ok_or_else(|| py_err(Fail::Io))?;
            let done = py.allow_threads(|| st.step(max_si)).map_err(|f| {
                self.shared = None;
                py_err(f)
            })?;
            if done {
                let st = self.shared.take().unwrap();
                self.book = Some(Arc::new(Book { shared: st.out, date_xf: self.date_xf.clone(), date1904: self.date1904 }));
            }
            Ok(done)
        })
    }

    fn shared_inflated(&self) -> u64 {
        self.shared.as_ref().map(|s| s.xml.inflated()).unwrap_or(0)
    }

    /// A sheet's first walk: its rows with something in them, its width and its first `lookahead` rows.
    fn prescan(&self, member: MemberInfo, lookahead: usize) -> PyResult<Prescan> {
        guard(|| {
            let book = self.book.clone().ok_or_else(|| py_err(Fail::Io))?;
            let xml = Xml::open(&self.src, member).map_err(py_err)?;
            Ok(Prescan { st: Some(SheetState::new(xml, book)), rows: 0, width: 0, look: Vec::new(), lookahead, inflated: 0, done: false })
        })
    }

    /// A sheet's second walk: its rows from the `skip`th on, as `width` text columns, a part at a time.
    fn rows(&self, member: MemberInfo, skip: usize, width: usize) -> PyResult<Rows> {
        guard(|| {
            let book = self.book.clone().ok_or_else(|| py_err(Fail::Io))?;
            let xml = Xml::open(&self.src, member).map_err(py_err)?;
            Ok(Rows { st: Some(SheetState::new(xml, book)), skip, width, counts: vec![[0i64; 5]; width], inflated: 0, done: false })
        })
    }
}

#[pyclass(module = "ds_rows")]
struct Prescan {
    st: Option<SheetState>,
    rows: u64,
    width: usize,
    look: Vec<Row>,
    lookahead: usize,
    inflated: u64,
    done: bool,
}

#[pymethods]
impl Prescan {
    /// Walks up to `max_rows` more rows; True when the sheet is through.
    fn step(&mut self, py: Python<'_>, max_rows: usize) -> PyResult<bool> {
        guard(|| {
            if self.done {
                return Ok(true);
            }
            let st = self.st.as_mut().ok_or_else(|| py_err(Fail::Io))?;
            let rows = &mut self.rows;
            let width = &mut self.width;
            let look = &mut self.look;
            let lookahead = self.lookahead;
            let res = py.allow_threads(|| -> R<bool> {
                let mut k = 0;
                while k < max_rows {
                    st.values = look.len() < lookahead;
                    match st.next_row()? {
                        Some(row) => {
                            *rows += 1;
                            if row.len > *width {
                                *width = row.len;
                            }
                            if look.len() < lookahead {
                                look.push(row);
                            }
                            k += 1;
                        }
                        None => return Ok(true),
                    }
                }
                Ok(false)
            });
            self.inflated = st.xml.inflated();
            match res {
                Ok(done) => {
                    if done {
                        self.done = true;
                        self.st = None;
                    }
                    Ok(done)
                }
                Err(f) => {
                    self.st = None;
                    Err(py_err(f))
                }
            }
        })
    }

    #[getter]
    fn inflated(&self) -> u64 {
        self.st.as_ref().map(|s| s.xml.inflated()).unwrap_or(self.inflated)
    }

    /// (rows, width, the first rows as (length, [(place, value, type), ...])), once the sheet is through.
    fn result<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        guard(|| {
            if !self.done {
                return Err(py_err(Fail::Io));
            }
            let look = PyList::empty(py);
            for row in &self.look {
                let cells = PyList::empty(py);
                for (p, v, t) in &row.cells {
                    cells.append((*p, v.as_str(), TYPE_CODES[*t as usize]))?;
                }
                look.append((row.len, cells))?;
            }
            PyTuple::new(py, [self.rows.into_pyobject(py)?.into_any(), self.width.into_pyobject(py)?.into_any(), look.into_any()])
        })
    }
}

/// One text column of a part being built, as Arrow lays out a string array.
struct Col {
    offsets: Vec<u8>,
    data: Vec<u8>,
    valid: Vec<u8>,
    nulls: usize,
    n: usize,
}

impl Col {
    fn new() -> Col {
        Col { offsets: 0i32.to_le_bytes().to_vec(), data: Vec::new(), valid: Vec::new(), nulls: 0, n: 0 }
    }
    fn push(&mut self, v: Option<&str>) -> R<()> {
        if self.n % 8 == 0 {
            self.valid.push(0);
        }
        match v {
            Some(s) => {
                self.data.extend_from_slice(s.as_bytes());
                let k = self.n / 8;
                self.valid[k] |= 1 << (self.n % 8);
            }
            None => self.nulls += 1,
        }
        if self.data.len() > i32::MAX as usize {
            return Err(Fail::TooLarge);
        }
        self.offsets.extend_from_slice(&(self.data.len() as i32).to_le_bytes());
        self.n += 1;
        Ok(())
    }
}

#[pyclass(module = "ds_rows")]
struct Rows {
    st: Option<SheetState>,
    skip: usize,
    width: usize,
    counts: Vec<[i64; 5]>,
    inflated: u64,
    done: bool,
}

type Part = (Vec<Col>, Vec<u8>, Vec<u8>, usize);

#[pymethods]
impl Rows {
    /// The next part: up to `max_rows` rows or `max_chars` characters, as (columns, row numbers, each row's characters),
    /// each column (offsets, data, validity, nulls) and the numbers little-endian int64; None when the sheet is through.
    fn next_part<'py>(&mut self, py: Python<'py>, max_rows: usize, max_chars: u64) -> PyResult<Option<Bound<'py, PyTuple>>> {
        guard(|| {
            if self.done {
                return Ok(None);
            }
            let st = self.st.as_mut().ok_or_else(|| py_err(Fail::Io))?;
            let width = self.width;
            let skip = &mut self.skip;
            let counts = &mut self.counts;
            let res = py.allow_threads(|| -> R<Option<Part>> {
                let mut cols: Vec<Col> = (0..width).map(|_| Col::new()).collect();
                let mut nums: Vec<u8> = Vec::new();
                let mut chars: Vec<u8> = Vec::new();
                let mut n = 0usize;
                let mut total: u64 = 0;
                while n < max_rows && total < max_chars {
                    let row = match st.next_row()? {
                        Some(r) => r,
                        None => {
                            return Ok(if n == 0 { None } else { Some((cols, nums, chars, n)) });
                        }
                    };
                    if *skip > 0 {
                        *skip -= 1;
                        continue;
                    }
                    if row.len > width {
                        return Err(Fail::Changed);
                    }
                    let mut row_chars: i64 = 0;
                    let mut j = 0usize;
                    for (p, v, t) in &row.cells {
                        while j < *p {
                            cols[j].push(None)?;
                            j += 1;
                        }
                        let cv = clean(v);
                        row_chars += cv.chars().count() as i64;
                        cols[j].push(Some(&cv))?;
                        counts[j][*t as usize] += 1;
                        j += 1;
                    }
                    while j < width {
                        cols[j].push(None)?;
                        j += 1;
                    }
                    nums.extend_from_slice(&row.num.to_le_bytes());
                    chars.extend_from_slice(&row_chars.to_le_bytes());
                    total += row_chars as u64;
                    n += 1;
                }
                Ok(Some((cols, nums, chars, n)))
            });
            self.inflated = st.xml.inflated();
            let part = match res {
                Ok(p) => p,
                Err(f) => {
                    self.st = None;
                    self.done = true;
                    return Err(py_err(f));
                }
            };
            let (cols, nums, chars, n) = match part {
                Some(p) => p,
                None => {
                    self.done = true;
                    self.st = None;
                    return Ok(None);
                }
            };
            let out = PyList::empty(py);
            for c in &cols {
                out.append((PyBytes::new(py, &c.offsets), PyBytes::new(py, &c.data), PyBytes::new(py, &c.valid), c.nulls))?;
            }
            Ok(Some(PyTuple::new(py, [out.into_any(), PyBytes::new(py, &nums).into_any(), PyBytes::new(py, &chars).into_any(),
                                      n.into_pyobject(py)?.into_any()])?))
        })
    }

    /// Each column's cells by type: (string, number, date, boolean, error), counted over the rows given so far.
    fn counts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for c in &self.counts {
            out.append((c[0], c[1], c[2], c[3], c[4]))?;
        }
        Ok(out)
    }

    #[getter]
    fn inflated(&self) -> u64 {
        self.st.as_ref().map(|s| s.xml.inflated()).unwrap_or(self.inflated)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// For the kept test: the conversions, so they can be compared with Python's own over many texts
// ---------------------------------------------------------------------------------------------------------------------
#[pyfunction]
fn _float_text(s: &str) -> PyResult<Option<f64>> {
    guard(|| py_float(s).map_err(py_err))
}

#[pyfunction]
fn _int_text(s: &str) -> PyResult<Option<i128>> {
    guard(|| py_int(s).map_err(py_err))
}

#[pyfunction]
fn _render_date(serial: f64, date1904: bool) -> PyResult<Option<String>> {
    guard(|| Ok(render_date(serial, date1904)))
}

#[pyfunction]
fn _clean(s: &str) -> PyResult<String> {
    guard(|| Ok(clean(s).into_owned()))
}

#[pyfunction]
fn _fault() -> PyResult<()> {
    guard(|| -> PyResult<()> { panic!("a fault on purpose, for the test that nothing ends the process") })
}

#[pymodule]
fn ds_rows(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // a fault is caught and comes back as RowsError("fault"): nothing is printed, so nothing reaches a log
    std::panic::set_hook(Box::new(|_| {}));
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("RowsError", m.py().get_type::<RowsError>())?;
    m.add_class::<Workbook>()?;
    m.add_class::<Prescan>()?;
    m.add_class::<Rows>()?;
    m.add_function(wrap_pyfunction!(_float_text, m)?)?;
    m.add_function(wrap_pyfunction!(_int_text, m)?)?;
    m.add_function(wrap_pyfunction!(_render_date, m)?)?;
    m.add_function(wrap_pyfunction!(_clean, m)?)?;
    m.add_function(wrap_pyfunction!(_fault, m)?)?;
    m.add("__all__", vec!["__version__", "RowsError", "Workbook", "Prescan", "Rows", "_float_text", "_int_text", "_render_date", "_clean", "_fault"])?;
    let _ = (T_STR, T_NUM, T_DATE, T_BOOL, T_ERR);
    Ok(())
}
