//! RFC 6455 WebSocket client (`wss://` with system trust, `ws://`, and Unix sockets)
//! for `vcoder-runner` outbound tunnel connections (interoperates with Go `gorilla/websocket`).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use rustls::pki_types::ServerName;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

enum RawTransport {
    Tcp(TcpStream),
    Tls(TlsTransport),
    #[cfg(unix)]
    Unix(UnixStream),
    StdioRead(io::Stdin),
    StdioWrite(io::Stdout),
}

impl RawTransport {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
            Self::Tls(s) => Ok(Self::Tls(TlsTransport {
                session: s.session.clone(),
                output: s.output.clone(),
                stream: s.stream.try_clone()?,
                pending: io::Cursor::new(Vec::new()),
            })),
            #[cfg(unix)]
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
            Self::StdioRead(_) | Self::StdioWrite(_) => Ok(Self::StdioWrite(io::stdout())),
        }
    }

    fn shutdown(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::Tls(s) => {
                let _ = s.stream.shutdown(std::net::Shutdown::Both);
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::StdioRead(_) | Self::StdioWrite(_) => {}
        }
    }
}

impl Read for RawTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::StdioRead(s) => s.read(buf),
            Self::StdioWrite(_) => Err(io::Error::new(io::ErrorKind::Unsupported, "write-only stdio")),
        }
    }
}

impl Write for RawTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::StdioWrite(s) => s.write(buf),
            Self::StdioRead(_) => Err(io::Error::new(io::ErrorKind::Unsupported, "read-only stdio")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Tls(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::StdioWrite(s) => s.flush(),
            Self::StdioRead(_) => Ok(()),
        }
    }
}

/// Keep TLS record state shared, but never hold it while waiting for socket input.
/// A Runner must send heartbeats/tool output while its main thread waits for commands.
struct TlsTransport {
    session: Arc<Mutex<ClientConnection>>,
    output: mpsc::Sender<TlsWriteRequest>,
    stream: TcpStream,
    pending: io::Cursor<Vec<u8>>,
}

struct TlsWriteRequest {
    records: Vec<u8>,
    completed: Option<mpsc::Sender<io::Result<()>>>,
}

impl TlsTransport {
    fn new(session: ClientConnection, stream: TcpStream) -> io::Result<Self> {
        let mut socket = stream.try_clone()?;
        let (output, queued) = mpsc::channel::<TlsWriteRequest>();
        std::thread::spawn(move || {
            while let Ok(request) = queued.recv() {
                let result = socket.write_all(&request.records).and_then(|_| socket.flush());
                let failed = result.is_err();
                if let Some(completed) = request.completed { let _ = completed.send(result); }
                if failed {
                    let _ = socket.shutdown(std::net::Shutdown::Both);
                    // Dropping the receiver also releases all pending write waiters.
                    break;
                }
            }
        });
        Ok(Self {
            session: Arc::new(Mutex::new(session)),
            output,
            stream,
            pending: io::Cursor::new(Vec::new()),
        })
    }

    /// Call only with the session lock held: this orders TLS records from both
    /// application writes and read-generated protocol responses. Queueing never
    /// waits for TCP, so a full send buffer cannot prevent decryption of input.
    fn queue_records(&self, session: &mut ClientConnection, completed: Option<mpsc::Sender<io::Result<()>>>) -> io::Result<()> {
        let mut records = Vec::new();
        while session.wants_write() {
            session.write_tls(&mut records)?;
        }
        if records.is_empty() && completed.is_none() { return Ok(()); }
        self.output.send(TlsWriteRequest { records, completed })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TLS writer closed"))
    }

    fn wait_for_write(completed: mpsc::Receiver<io::Result<()>>) -> io::Result<()> {
        completed.recv().map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TLS writer closed"))?
    }
}

impl Read for TlsTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        loop {
            {
                let mut session = self.session.lock().unwrap();
                match session.reader().read(buf) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => return result,
                }
            }
            if self.pending.position() as usize == self.pending.get_ref().len() {
                let encrypted = self.pending.get_mut();
                encrypted.resize(16 * 1024, 0);
                let count = self.stream.read(encrypted)?;
                encrypted.truncate(count);
                self.pending.set_position(0);
            }
            let mut session = self.session.lock().unwrap();
            // rustls can accept fewer ciphertext bytes than a socket read; retain
            // the remainder across plaintext reads instead of dropping records.
            session.read_tls(&mut self.pending)?;
            session.process_new_packets().map_err(io::Error::other)?;
            self.queue_records(&mut session, None)?;
            // read_tls marks TCP EOF, so the next plaintext read either returns
            // remaining bytes, a clean close, or UnexpectedEof for truncation.
        }
    }
}

impl Write for TlsTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (done, completed) = mpsc::channel();
        let count = {
            let mut session = self.session.lock().unwrap();
            let count = session.writer().write(buf)?;
            self.queue_records(&mut session, Some(done))?;
            count
        };
        Self::wait_for_write(completed)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        let (done, completed) = mpsc::channel();
        {
            let mut session = self.session.lock().unwrap();
            self.queue_records(&mut session, Some(done))?;
        }
        Self::wait_for_write(completed)
    }
}

fn system_tls_config() -> io::Result<Arc<ClientConfig>> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() { return Ok(config.clone()); }
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(loaded.certs);
    if roots.is_empty() {
        return Err(io::Error::other("no trusted system TLS certificates available"));
    }
    let config = Arc::new(ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth());
    let _ = CONFIG.set(config.clone());
    Ok(config)
}

pub struct WsClient {
    reader: BufReader<RawTransport>,
    writer: Arc<Mutex<RawTransport>>,
}

#[derive(Debug)]
pub enum WsFrame {
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

impl WsClient {
    /// Connects to `wss://host/path`, `ws://host:port/path`, `ws+unix:///tmp/agent.sock:/ws/runner`,
    /// or `ws+stdio:///ws/runner` and validates the server's `Sec-WebSocket-Accept`.
    pub fn connect(url: &str, bearer_token: Option<&str>) -> io::Result<Self> {
        Self::connect_controlled(url, bearer_token, |_| Ok(()))
    }

    /// Publishes a shutdown handle before waiting for the peer's upgrade response.
    pub fn connect_controlled<F>(url: &str, bearer_token: Option<&str>, on_transport: F) -> io::Result<Self>
    where F: FnOnce(WsConnectionControl) -> io::Result<()> {
        Self::connect_with_tls_config(url, bearer_token, on_transport, None)
    }

    // The configurable trust store is private and used only by local TLS tests.
    fn connect_with_tls_config<F>(url: &str, bearer_token: Option<&str>, on_transport: F, tls_config: Option<Arc<ClientConfig>>) -> io::Result<Self>
    where F: FnOnce(WsConnectionControl) -> io::Result<()> {
        if bearer_token.is_some_and(|token| token.contains(['\r', '\n'])) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid bearer token"));
        }
        let (read_transport, mut write_half, host_header, path) =
            if let Some(req_path) = url.strip_prefix("ws+stdio://") {
                (
                    RawTransport::StdioRead(io::stdin()),
                    RawTransport::StdioWrite(io::stdout()),
                    "localhost".to_string(),
                    if req_path.is_empty() { "/" } else { req_path }.to_string(),
                )
            } else if let Some(rest) = url.strip_prefix("ws+unix://") {
                #[cfg(unix)]
                {
                    let (sock_path, req_path) = match rest.find(':') {
                        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
                        None => (rest, "/"),
                    };
                    let stream = UnixStream::connect(sock_path)?;
                    let w = RawTransport::Unix(stream.try_clone()?);
                    (
                        RawTransport::Unix(stream),
                        w,
                        "localhost".to_string(),
                        if req_path.is_empty() { "/" } else { req_path }.to_string(),
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = rest;
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "ws+unix:// is only supported on unix platforms",
                    ));
                }
            } else if url.starts_with("ws://") || url.starts_with("wss://") {
                let endpoint = url::Url::parse(url).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WebSocket URL"))?;
                if !endpoint.username().is_empty() || endpoint.password().is_some() || endpoint.fragment().is_some() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "WebSocket URL must not contain credentials or a fragment"));
                }
                let host = endpoint.host_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WebSocket host is missing"))?;
                let port = endpoint.port_or_known_default().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WebSocket port is missing"))?;
                // url::Url includes brackets in IPv6 host_str; socket/SNI use the bare address.
                let socket_host = host.trim_start_matches('[').trim_end_matches(']');
                let stream = TcpStream::connect((socket_host, port))?;
                stream.set_nodelay(true)?;
                let transport = if endpoint.scheme() == "wss" {
                    let config = match tls_config { Some(config) => config, None => system_tls_config()? };
                    let name = ServerName::try_from(socket_host.to_string())
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
                    let session = ClientConnection::new(config, name).map_err(io::Error::other)?;
                    RawTransport::Tls(TlsTransport::new(session, stream)?)
                } else {
                    RawTransport::Tcp(stream)
                };
                let w = transport.try_clone()?;
                (
                    transport,
                    w,
                    endpoint[url::Position::BeforeHost..url::Position::AfterPort].to_string(),
                    endpoint[url::Position::BeforePath..url::Position::AfterQuery].to_string(),
                )
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected wss://, ws://, ws+unix://, or ws+stdio:// URL",
                ));
            };

        on_transport(WsConnectionControl { transport: write_half.try_clone()? })?;
        if let RawTransport::Tls(tls) = &mut write_half {
            // The shutdown control above can interrupt a stalled TLS handshake.
            tls.session.lock().unwrap().complete_io(&mut tls.stream)?;
        }
        let mut reader = BufReader::new(read_transport);

        let nonce_seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(42);
        let key_bytes = nonce_seed.to_le_bytes();
        let sec_key = BASE64.encode(key_bytes);
        let expected_accept = compute_ws_accept(&sec_key);

        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {sec_key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        if let Some(tok) = bearer_token {
            if !tok.is_empty() {
                req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
            }
        }
        req.push_str("\r\n");

        write_half.write_all(req.as_bytes())?;
        write_half.flush()?;

        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        if !status_line.starts_with("HTTP/1.1 101") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("websocket upgrade rejected: {}", status_line.trim()),
            ));
        }

        let mut got_accept = None;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Sec-WebSocket-Accept") {
                    got_accept = Some(v.trim().to_string());
                }
            }
        }

        if got_accept.as_deref() != Some(expected_accept.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Sec-WebSocket-Accept mismatch",
            ));
        }

        Ok(Self {
            reader,
            writer: Arc::new(Mutex::new(write_half)),
        })
    }

    pub fn try_clone_sender(&self) -> io::Result<WsSender> {
        Ok(WsSender {
            writer: self.writer.clone(),
        })
    }

    pub fn read_frame(&mut self) -> io::Result<WsFrame> {
        let mut message_buf = Vec::new();
        let mut message_opcode = 0u8;

        loop {
            let mut hdr = [0u8; 2];
            self.reader.read_exact(&mut hdr)?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7F) as u64;

            if len == 126 {
                let mut ext = [0u8; 2];
                self.reader.read_exact(&mut ext)?;
                len = u16::from_be_bytes(ext) as u64;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                self.reader.read_exact(&mut ext)?;
                len = u64::from_be_bytes(ext);
            }

            let mut mask_key = [0u8; 4];
            if masked {
                self.reader.read_exact(&mut mask_key)?;
            }

            let mut payload = vec![0u8; len as usize];
            self.reader.read_exact(&mut payload)?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i & 3];
                }
            }

            match opcode {
                0x8 => return Ok(WsFrame::Close),
                0x9 => return Ok(WsFrame::Ping(payload)),
                0xA => return Ok(WsFrame::Pong(payload)),
                0x1 | 0x2 => {
                    message_opcode = opcode;
                    message_buf.extend_from_slice(&payload);
                    if fin {
                        let s = String::from_utf8(message_buf)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        return Ok(WsFrame::Text(s));
                    }
                }
                0x0 => {
                    message_buf.extend_from_slice(&payload);
                    if fin && message_opcode != 0 {
                        let s = String::from_utf8(message_buf)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        return Ok(WsFrame::Text(s));
                    }
                }
                _ => {}
            }
        }
    }
}

pub struct WsConnectionControl {
    transport: RawTransport,
}

impl WsConnectionControl {
    /// Does not acquire the sender's write mutex, so a blocked write cannot prevent cancellation.
    pub fn shutdown(&self) { self.transport.shutdown(); }
}

pub struct WsSender {
    writer: Arc<Mutex<RawTransport>>,
}

impl WsSender {
    pub fn send_text(&self, text: &str) -> io::Result<()> {
        self.write_masked_frame(0x1, text.as_bytes())
    }

    pub fn send_pong(&self, payload: &[u8]) -> io::Result<()> {
        self.write_masked_frame(0xA, payload)
    }

    pub fn send_close(&self) -> io::Result<()> {
        let _ = self.write_masked_frame(0x8, &[]);
        if let Ok(sock) = self.writer.lock() {
            sock.shutdown();
        }
        Ok(())
    }

    fn write_masked_frame(&self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F)); // FIN = 1

        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }

        // RFC 6455 §5.3: Client-to-Server frames MUST be masked.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0x5A3C_9E11);
        let mask = seed.to_be_bytes();
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }

        let mut w = self.writer.lock().unwrap();
        w.write_all(&frame)?;
        w.flush()
    }
}

/// Pure safe Rust SHA-1 exclusively for RFC 6455 `Sec-WebSocket-Accept` handshake.
pub fn compute_ws_accept(sec_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    BASE64.encode(digest)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use rustls::{ServerConfig, ServerConnection, StreamOwned};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    fn tls_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = certificate.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions().unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (Arc::new(client), Arc::new(server))
    }

    fn accept_tls(listener: TcpListener, config: Arc<ServerConfig>) -> StreamOwned<ServerConnection, TcpStream> {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        StreamOwned::new(ServerConnection::new(config).unwrap(), stream)
    }

    fn accept_wss(listener: TcpListener, config: Arc<ServerConfig>) -> BufReader<StreamOwned<ServerConnection, TcpStream>> {
        let mut peer = BufReader::new(accept_tls(listener, config));
        peer.get_mut().sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        peer.get_mut().sock.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut key = None;
        loop {
            let mut line = String::new();
            peer.read_line(&mut line).unwrap();
            if line == "\r\n" { break; }
            if let Some(value) = line.strip_prefix("Sec-WebSocket-Key: ") { key = Some(value.trim().to_string()); }
        }
        let accept = compute_ws_accept(&key.unwrap());
        write!(peer.get_mut(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
        peer.get_mut().flush().unwrap();
        peer
    }

    #[test]
    fn wss_transfers_large_messages_in_both_directions_without_locking_out_reads() {
        const BYTES: usize = 16 * 1024 * 1024;
        let (config, server_config) = tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (begin_tx, begin_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut peer = accept_wss(listener, server_config);
            begin_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            // Deliberately finish a large write before reading client output. A
            // client that holds its TLS state while writing will deadlock here.
            peer.get_mut().write_all(&[0x81, 127]).unwrap();
            peer.get_mut().write_all(&(BYTES as u64).to_be_bytes()).unwrap();
            peer.get_mut().write_all(&vec![b's'; BYTES]).unwrap();
            peer.get_mut().flush().unwrap();

            let mut header = [0u8; 2];
            let mut length = [0u8; 8];
            let mut mask = [0u8; 4];
            peer.read_exact(&mut header).unwrap();
            peer.read_exact(&mut length).unwrap();
            peer.read_exact(&mut mask).unwrap();
            assert_eq!(header, [0x81, 0xff]);
            assert_eq!(u64::from_be_bytes(length), BYTES as u64);
            let mut payload = vec![0u8; BYTES];
            peer.read_exact(&mut payload).unwrap();
            assert!(payload.iter().enumerate().all(|(index, byte)| byte ^ mask[index % 4] == b'c'));
        });
        let mut client = WsClient::connect_with_tls_config(
            &format!("wss://localhost:{port}/ws/runner"), None, |_| Ok(()), Some(config),
        ).unwrap();
        let sender = client.try_clone_sender().unwrap();
        let (sent_tx, sent_rx) = mpsc::channel();
        let writer = thread::spawn(move || {
            begin_tx.send(()).unwrap();
            sent_tx.send(sender.send_text(&"c".repeat(BYTES))).unwrap();
        });
        // Let both directions fill TCP send buffers before consuming input.
        thread::sleep(Duration::from_millis(100));
        let frame = client.read_frame().unwrap();
        assert!(matches!(frame, WsFrame::Text(text) if text.len() == BYTES && text.bytes().all(|byte| byte == b's')));
        sent_rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        writer.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn shutdown_releases_a_large_tls_write_to_a_peer_that_does_not_read() {
        let (config, server_config) = tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release_tx, release_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let _peer = accept_wss(listener, server_config);
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        let (control_tx, control_rx) = mpsc::channel();
        let client = WsClient::connect_with_tls_config(
            &format!("wss://localhost:{port}/ws/runner"), None,
            |control| { control_tx.send(control).unwrap(); Ok(()) }, Some(config),
        ).unwrap();
        let control = control_rx.recv().unwrap();
        let sender = client.try_clone_sender().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let writer = thread::spawn(move || { done_tx.send(sender.send_text(&"x".repeat(16 * 1024 * 1024))).unwrap(); });
        assert!(matches!(done_rx.recv_timeout(Duration::from_millis(200)), Err(mpsc::RecvTimeoutError::Timeout)));
        control.shutdown();
        assert!(done_rx.recv_timeout(Duration::from_secs(3)).unwrap().is_err());
        release_tx.send(()).unwrap();
        writer.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn trusted_wss_upgrades_and_sends_while_waiting_for_commands() {
        let (client_config, server_config) = tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut peer = BufReader::new(accept_tls(listener, server_config));
            let mut request = String::new();
            peer.read_line(&mut request).unwrap();
            assert_eq!(request, "GET /ws/runner?device=test HTTP/1.1\r\n");
            let mut key = None;
            let mut authorized = false;
            loop {
                let mut line = String::new();
                peer.read_line(&mut line).unwrap();
                if line == "\r\n" { break; }
                if let Some(value) = line.strip_prefix("Sec-WebSocket-Key: ") { key = Some(value.trim().to_string()); }
                if line == "Authorization: Bearer test-token\r\n" { authorized = true; }
            }
            assert!(authorized);
            let accept = compute_ws_accept(&key.unwrap());
            write!(peer.get_mut(), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
            peer.get_mut().flush().unwrap();
            let mut header = [0u8; 2];
            peer.read_exact(&mut header).unwrap();
            assert_eq!(header, [0x81, 0x80 | 9]);
            let mut mask = [0u8; 4];
            let mut message = [0u8; 9];
            peer.read_exact(&mut mask).unwrap();
            peer.read_exact(&mut message).unwrap();
            for (index, byte) in message.iter_mut().enumerate() { *byte ^= mask[index % 4]; }
            assert_eq!(&message, b"heartbeat");
            let response = "ready".repeat(20_000);
            peer.get_mut().write_all(&[0x81, 127]).unwrap();
            peer.get_mut().write_all(&(response.len() as u64).to_be_bytes()).unwrap();
            peer.get_mut().write_all(response.as_bytes()).unwrap();
            peer.get_mut().flush().unwrap();
        });
        let mut client = WsClient::connect_with_tls_config(
            &format!("wss://localhost:{port}/ws/runner?device=test"),
            Some("test-token"), |_| Ok(()), Some(client_config),
        ).unwrap();
        let sender = client.try_clone_sender().unwrap();
        let (result_tx, result_rx) = mpsc::channel();
        let receiver = thread::spawn(move || { result_tx.send(client.read_frame()).unwrap(); });
        sender.send_text("heartbeat").unwrap();
        assert!(matches!(result_rx.recv_timeout(Duration::from_secs(4)).unwrap().unwrap(), WsFrame::Text(text) if text == "ready".repeat(20_000)));
        receiver.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn wss_rejects_untrusted_certificates_and_wrong_hostnames() {
        for wrong_hostname in [false, true] {
            let (trusted, server_config) = tls_configs();
            let client_config = if wrong_hostname { trusted } else {
                Arc::new(ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_safe_default_protocol_versions().unwrap()
                    .with_root_certificates(RootCertStore::empty())
                    .with_no_client_auth())
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let mut peer = accept_tls(listener, server_config);
                // Verification fails before any HTTP credentials are sent.
                assert!(peer.read(&mut [0u8; 1]).is_err());
            });
            let host = if wrong_hostname { "127.0.0.1" } else { "localhost" };
            let result = WsClient::connect_with_tls_config(
                &format!("wss://{host}:{port}/ws/runner"), Some("must-not-send"), |_| Ok(()), Some(client_config),
            );
            assert!(result.is_err(), "TLS certificate verification must fail");
            server.join().unwrap();
        }
    }

    #[test]
    fn shutdown_interrupts_a_stalled_tls_handshake() {
        let (config, _) = tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (control_tx, control_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let connector = thread::spawn(move || {
            let result = WsClient::connect_with_tls_config(
                &format!("wss://localhost:{port}/ws/runner"), None,
                |control| { control_tx.send(control).unwrap(); Ok(()) }, Some(config),
            );
            done_tx.send(result.is_err()).unwrap();
        });
        let (_peer, _) = listener.accept().unwrap();
        let control = control_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        control.shutdown();
        assert!(done_rx.recv_timeout(Duration::from_secs(3)).unwrap());
        connector.join().unwrap();
    }

    #[test]
    fn bearer_headers_cannot_inject_a_second_http_header() {
        let result = WsClient::connect("ws://127.0.0.1:1/ws/runner", Some("token\r\nInjected: yes"));
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
    }

    #[test]
    fn rfc6455_test_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
