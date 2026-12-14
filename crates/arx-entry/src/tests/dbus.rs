//! Test-side D-Bus marshalling: an encoder for PID 1's replies and signals,
//! and a strict decoder for the method calls entry sends.

use std::string::String;
use std::vec::Vec;

/// A little-endian D-Bus message body or header builder. Alignment is
/// relative to the start of `buf`, which is the message start.
#[derive(Default)]
pub(crate) struct Enc {
    pub buf: Vec<u8>,
}

impl Enc {
    pub fn align(&mut self, n: usize) {
        while !self.buf.len().is_multiple_of(n) {
            self.buf.push(0);
        }
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.u32(v as u32);
    }
    pub fn u64(&mut self, v: u64) {
        self.align(8);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn boolean(&mut self, v: bool) {
        self.u32(u32::from(v));
    }
    pub fn string(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s);
        self.buf.push(0);
    }
    pub fn sig(&mut self, s: &[u8]) {
        self.buf.push(s.len() as u8);
        self.buf.extend_from_slice(s);
        self.buf.push(0);
    }
    /// An array: `elements` writes the elements; `align` is the element
    /// alignment.
    pub fn array(&mut self, align: usize, elements: impl FnOnce(&mut Enc)) {
        self.align(4);
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        self.align(align);
        let start = self.buf.len();
        elements(self);
        let len = (self.buf.len() - start) as u32;
        self.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
    }
}

/// A typed property value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Val {
    S(String),
    U(u32),
    T(u64),
    B(bool),
    I(i32),
    As(Vec<String>),
    Asb(Vec<(String, bool)>),
    Ay(Vec<u8>),
    StopPost(Vec<StopPost>),
    /// A value with an arbitrary signature and raw bytes appended right after
    /// the variant signature, padding included.
    Raw(Vec<u8>, Vec<u8>),
}

/// One `ExecStopPost` record, `(sasbttttuii)`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct StopPost {
    pub path: String,
    pub argv: Vec<String>,
    pub ignore: bool,
    pub start_realtime: u64,
    pub start_monotonic: u64,
    pub exit_realtime: u64,
    pub exit_monotonic: u64,
    pub pid: u32,
    pub code: i32,
    pub status: i32,
}

impl Val {
    pub fn signature(&self) -> Vec<u8> {
        match self {
            Val::S(_) => b"s".to_vec(),
            Val::U(_) => b"u".to_vec(),
            Val::T(_) => b"t".to_vec(),
            Val::B(_) => b"b".to_vec(),
            Val::I(_) => b"i".to_vec(),
            Val::As(_) => b"as".to_vec(),
            Val::Asb(_) => b"a(sb)".to_vec(),
            Val::Ay(_) => b"ay".to_vec(),
            Val::StopPost(_) => b"a(sasbttttuii)".to_vec(),
            Val::Raw(sig, _) => sig.clone(),
        }
    }

    pub fn put(&self, e: &mut Enc) {
        match self {
            Val::S(s) => e.string(s.as_bytes()),
            Val::U(v) => e.u32(*v),
            Val::T(v) => e.u64(*v),
            Val::B(v) => e.boolean(*v),
            Val::I(v) => e.i32(*v),
            Val::As(items) => e.array(4, |e| {
                for s in items {
                    e.string(s.as_bytes());
                }
            }),
            Val::Asb(items) => e.array(8, |e| {
                for (s, b) in items {
                    e.align(8);
                    e.string(s.as_bytes());
                    e.boolean(*b);
                }
            }),
            Val::Ay(bytes) => {
                e.u32(bytes.len() as u32);
                e.buf.extend_from_slice(bytes);
            }
            Val::StopPost(entries) => e.array(8, |e| {
                for x in entries {
                    e.align(8);
                    e.string(x.path.as_bytes());
                    e.array(4, |e| {
                        for a in &x.argv {
                            e.string(a.as_bytes());
                        }
                    });
                    e.boolean(x.ignore);
                    e.u64(x.start_realtime);
                    e.u64(x.start_monotonic);
                    e.u64(x.exit_realtime);
                    e.u64(x.exit_monotonic);
                    e.u32(x.pid);
                    e.i32(x.code);
                    e.i32(x.status);
                }
            }),
            Val::Raw(_, bytes) => e.buf.extend_from_slice(bytes),
        }
    }
}

/// Header options of an encoded message.
#[derive(Clone)]
pub(crate) struct Head {
    pub kind: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub signature: Option<Vec<u8>>,
    pub unix_fds: Option<u32>,
    pub error_name: Option<Vec<u8>>,
    pub sender: Option<Vec<u8>>,
    pub path: Option<Vec<u8>>,
    pub interface: Option<Vec<u8>>,
    pub member: Option<Vec<u8>>,
    /// Extra raw header fields `(code, signature, value)`.
    pub extra: Vec<(u8, Vec<u8>, Val)>,
    pub endian: u8,
    pub version: u8,
}

impl Head {
    pub fn reply(serial: u32, reply_serial: u32, signature: &[u8]) -> Head {
        Head {
            kind: 2,
            serial,
            reply_serial: Some(reply_serial),
            signature: if signature.is_empty() {
                None
            } else {
                Some(signature.to_vec())
            },
            unix_fds: None,
            error_name: None,
            sender: None,
            path: None,
            interface: None,
            member: None,
            extra: Vec::new(),
            endian: b'l',
            version: 1,
        }
    }
}

/// Encode a whole message with `body` (already marshalled from an
/// 8-aligned start).
pub(crate) fn message(h: &Head, body: &[u8]) -> Vec<u8> {
    let mut e = Enc::default();
    e.u8(h.endian);
    e.u8(h.kind);
    e.u8(0);
    e.u8(h.version);
    e.u32(body.len() as u32);
    e.u32(h.serial);
    e.array(8, |e| {
        let field = |e: &mut Enc, code: u8, sig: &[u8], v: &Val| {
            e.align(8);
            e.u8(code);
            e.sig(sig);
            v.put(e);
        };
        let s = |b: &[u8]| Val::S(String::from_utf8(b.to_vec()).unwrap());
        if let Some(p) = &h.path {
            e.align(8);
            e.u8(1);
            e.sig(b"o");
            e.string(p);
        }
        if let Some(v) = &h.interface {
            field(e, 2, b"s", &s(v));
        }
        if let Some(v) = &h.member {
            field(e, 3, b"s", &s(v));
        }
        if let Some(v) = &h.error_name {
            field(e, 4, b"s", &s(v));
        }
        if let Some(v) = h.reply_serial {
            field(e, 5, b"u", &Val::U(v));
        }
        if let Some(v) = &h.sender {
            field(e, 7, b"s", &s(v));
        }
        if let Some(v) = &h.signature {
            e.align(8);
            e.u8(8);
            e.sig(b"g");
            e.sig(v);
        }
        if let Some(v) = h.unix_fds {
            field(e, 9, b"u", &Val::U(v));
        }
        for (code, sig, v) in &h.extra {
            field(e, *code, sig, v);
        }
    });
    e.align(8);
    e.buf.extend_from_slice(body);
    e.buf
}

/// The body of a `Properties.Get` reply: one variant.
pub(crate) fn variant_body(v: &Val) -> Vec<u8> {
    let mut e = Enc::default();
    e.sig(&v.signature());
    v.put(&mut e);
    e.buf
}

/// A signal from PID 1 carrying an `ay` body of `pad` bytes.
pub(crate) fn signal(serial: u32, pad: usize) -> Vec<u8> {
    let mut body = Enc::default();
    body.u32(pad as u32);
    body.buf.resize(4 + pad, 0x5a);
    let h = Head {
        kind: 4,
        serial,
        reply_serial: None,
        signature: Some(b"ay".to_vec()),
        unix_fds: None,
        error_name: None,
        sender: None,
        path: Some(b"/org/freedesktop/systemd1/unit/arxd_2eservice".to_vec()),
        interface: Some(b"org.freedesktop.DBus.Properties".to_vec()),
        member: Some(b"PropertiesChanged".to_vec()),
        extra: Vec::new(),
        endian: b'l',
        version: 1,
    };
    message(&h, &body.buf)
}

/// A decoded method call from entry.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub serial: u32,
    pub path: Vec<u8>,
    pub interface: Vec<u8>,
    pub member: Vec<u8>,
    pub destination: Vec<u8>,
    pub signature: Vec<u8>,
    pub unix_fds: u32,
    /// `Get(interface, property)` arguments, or the `h` index.
    pub args: Vec<Vec<u8>>,
    pub fd_index: Option<u32>,
}

struct Dec<'a> {
    m: &'a [u8],
    pos: usize,
}

impl Dec<'_> {
    fn align(&mut self, n: usize) {
        while !self.pos.is_multiple_of(n) {
            assert_eq!(self.m[self.pos], 0, "nonzero padding in a call from entry");
            self.pos += 1;
        }
    }
    fn u8(&mut self) -> u8 {
        let v = self.m[self.pos];
        self.pos += 1;
        v
    }
    fn u32(&mut self) -> u32 {
        self.align(4);
        let v = u32::from_le_bytes(self.m[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        v
    }
    fn string(&mut self) -> Vec<u8> {
        let n = self.u32() as usize;
        let s = self.m[self.pos..self.pos + n].to_vec();
        assert_eq!(self.m[self.pos + n], 0);
        self.pos += n + 1;
        s
    }
    fn sig(&mut self) -> Vec<u8> {
        let n = self.u8() as usize;
        let s = self.m[self.pos..self.pos + n].to_vec();
        assert_eq!(self.m[self.pos + n], 0);
        self.pos += n + 1;
        s
    }
}

/// The length of the complete message at the start of `buf`, if complete.
pub(crate) fn complete(buf: &[u8]) -> Option<usize> {
    if buf.len() < 16 {
        return None;
    }
    let body = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
    let fields = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    let total = 16 + fields.div_ceil(8) * 8 + body;
    (buf.len() >= total).then_some(total)
}

/// Strictly decode one method call from entry.
pub(crate) fn decode_call(m: &[u8]) -> Call {
    let mut d = Dec { m, pos: 0 };
    assert_eq!(d.u8(), b'l', "entry writes little-endian messages");
    assert_eq!(d.u8(), 1, "entry sends method calls only");
    assert_eq!(d.u8(), 0, "entry sends no flags");
    assert_eq!(d.u8(), 1, "protocol version 1");
    let body_len = d.u32() as usize;
    let serial = d.u32();
    let fields_len = d.u32() as usize;
    let fields_end = 16 + fields_len;
    let mut call = Call {
        serial,
        path: Vec::new(),
        interface: Vec::new(),
        member: Vec::new(),
        destination: Vec::new(),
        signature: Vec::new(),
        unix_fds: 0,
        args: Vec::new(),
        fd_index: None,
    };
    while d.pos < fields_end {
        d.align(8);
        let code = d.u8();
        let sig = d.sig();
        match (code, sig.as_slice()) {
            (1, b"o") => call.path = d.string(),
            (2, b"s") => call.interface = d.string(),
            (3, b"s") => call.member = d.string(),
            (6, b"s") => call.destination = d.string(),
            (8, b"g") => call.signature = d.sig(),
            (9, b"u") => call.unix_fds = d.u32(),
            other => panic!("unexpected header field {other:?}"),
        }
    }
    assert_eq!(d.pos, fields_end, "field array length");
    d.align(8);
    let body_start = d.pos;
    match call.signature.as_slice() {
        b"ss" => {
            call.args.push(d.string());
            call.args.push(d.string());
        }
        b"h" => call.fd_index = Some(d.u32()),
        other => panic!("unexpected call signature {other:?}"),
    }
    assert_eq!(d.pos - body_start, body_len, "body length");
    assert_eq!(d.pos, m.len(), "message length");
    call
}
