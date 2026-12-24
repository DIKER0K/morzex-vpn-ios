//! Клиентская часть собственного транспорта hermes-tunnel.
//!
//! Поднимает локальный SOCKS5 (127.0.0.1:<port>), а каждый CONNECT-запрос
//! отправляет на сервер через один WebSocket+TLS канал (мультиплекс):
//!   TEXT {"type":"hello","token":...} -> {"type":"hello_ok"}
//!   BIN  [type u8][stream_id u32 BE][payload]
//!        OPEN(0x01) JSON {"host","port"} | DATA(0x02) | CLOSE(0x03)
//!        PING(0x04) | PONG(0x05) | OPEN_OK(0x06) | OPEN_ERR(0x07)

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message;

const T_OPEN: u8 = 0x01;
const T_DATA: u8 = 0x02;
const T_CLOSE: u8 = 0x03;
const T_PING: u8 = 0x04;
const T_PONG: u8 = 0x05;
const T_OPEN_OK: u8 = 0x06;
const T_OPEN_ERR: u8 = 0x07;
const T_PADDING: u8 = 0x08;
const T_UDP_OPEN: u8 = 0x09;
const T_UDP_DATA: u8 = 0x0a;
const T_UDP_CLOSE: u8 = 0x0b;

type Streams = Arc<Mutex<HashMap<u32, mpsc::Sender<(u32, Vec<u8>)>>>>;
type Pending = Arc<Mutex<HashMap<u32, oneshot::Sender<Result<(), String>>>>>;


/// Простой xorshift-PRNG для шейпинга (не криптография).
fn rnd(max: u32) -> u32 {
    use std::sync::atomic::AtomicU64;
    static SEED: AtomicU64 = AtomicU64::new(0);
    let mut x = SEED.load(Ordering::Relaxed);
    if x == 0 {
        x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15)
            | 1;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    SEED.store(x, Ordering::Relaxed);
    (x % (max.max(1) as u64)) as u32
}


enum Io2 {
    Tcp(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl tokio::io::AsyncRead for Io2 {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Io2::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Io2::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Io2 {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Io2::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Io2::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Io2::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            Io2::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Io2::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Io2::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Подключение к WS-серверу вручную: TCP на host:port, при wss:// — TLS с
/// проверкой сертификата по SNI (sni из профиля, если адрес — IP, иначе host).
async fn connect_ws(
    url: &str,
    sni: Option<&str>,
) -> Result<tokio_tungstenite::WebSocketStream<Io2>, String> {
    let is_tls = url.starts_with("wss://");
    let rest = url.splitn(2, "://").nth(1).unwrap_or(url);
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port): (&str, u16) = match hostport.rfind(':') {
        Some(i) => (&hostport[..i], hostport[i + 1..].parse().unwrap_or(if is_tls { 443 } else { 80 })),
        None => (hostport, if is_tls { 443 } else { 80 }),
    };
    let tcp = TcpStream::connect((host, port)).await.map_err(|e| format!("tcp {host}:{port}: {e}"))?;
    let host_header;
    let stream = if is_tls {
        let name = sni.filter(|s| !s.is_empty()).unwrap_or(host);
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let domain = tokio_rustls::rustls::pki_types::ServerName::try_from(name.to_string())
            .map_err(|e| format!("sni: {e}"))?;
        let tls = connector.connect(domain, tcp).await.map_err(|e| format!("tls: {e}"))?;
        host_header = name.to_string();
        Io2::Tls(tls)
    } else {
        host_header = host.to_string();
        Io2::Tcp(tcp)
    };
    let scheme = if is_tls { "wss" } else { "ws" };
    let (ws, _) = tokio_tungstenite::client_async(format!("{scheme}://{host_header}{path}"), stream)
        .await
        .map_err(|e| format!("ws: {e}"))?;
    Ok(ws)
}

fn frame(typ: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + payload.len());
    f.push(typ);
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Запускает туннель в отдельном потоке со своим tokio-runtime.
pub fn spawn(ws_url: String, sni: Option<String>, token: String, socks_port: u16, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("tunnel: runtime: {e}");
                return;
            }
        };
        rt.block_on(async move { run(ws_url, sni, token, socks_port, stop).await });
    });
}

async fn run(ws_url: String, sni: Option<String>, token: String, socks_port: u16, stop: Arc<AtomicBool>) {
    let listener = loop {
        match TcpListener::bind(("127.0.0.1", socks_port)).await {
            Ok(l) => break l,
            Err(e) => {
                eprintln!("tunnel: bind 127.0.0.1:{socks_port}: {e}");
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    };
    let sid_counter = Arc::new(AtomicU32::new(1));

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let ws = match connect_ws(&ws_url, sni.as_deref()).await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("tunnel: connect {ws_url}: {e}");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        let (mut sink, mut rd) = ws.split();
        // hello
        let hello = json!({"type": "hello", "v": 1, "token": token}).to_string();
        if let Err(e) = sink.send(Message::Text(hello)).await {
            eprintln!("tunnel: hello send: {e}");
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(10), rd.next()).await {
            Ok(Some(Ok(Message::Text(t)))) if t.contains("hello_ok") => {}
            other => {
                eprintln!("tunnel: auth failed: {other:?}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        }
        println!("tunnel: connected {ws_url}");

        let (tx_ws, mut rx_ws) = mpsc::channel::<Message>(512);
        let trace_w = std::env::var("HERMES_TUNNEL_TRACE").is_ok();
        tokio::spawn(async move {
            while let Some(m) = rx_ws.recv().await {
                let kind = match &m { Message::Text(_) => "text", Message::Binary(b) if !b.is_empty() => match b[0] { 1 => "OPEN", 2 => "DATA", 3 => "CLOSE", 8 => "PAD", _ => "bin" }, Message::Ping(_) => "ping", Message::Pong(_) => "pong", _ => "other" };
                match tokio::time::timeout(Duration::from_secs(5), sink.send(m)).await {
                    Ok(Ok(())) => { if trace_w { eprintln!("TRACE tx {kind}"); } }
                    Ok(Err(e)) => { eprintln!("tunnel: ws send error: {e}"); break; }
                    Err(_) => { eprintln!("tunnel: WS WRITER BLOCKED on {kind}"); break; }
                }
            }
        });

        // шейпинг: редкие пустые PADDING-фреймы со случайной длиной
        let shaping = std::env::var("HERMES_SHAPING").unwrap_or_else(|_| "1".into());
        if shaping != "0" && shaping != "chunk" {
            let tx_pad = tx_ws.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(700 + rnd(1800) as u64)).await;
                    let len = 8 + rnd(56) as usize;
                    let pad: Vec<u8> = (0..len).map(|_| rnd(256) as u8).collect();
                    if tx_pad.send(Message::Binary(frame(T_PADDING, 0, &pad))).await.is_err() {
                        break;
                    }
                }
            });
        }

        let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));

        let tx_rd = tx_ws.clone();
        let streams_rd = streams.clone();
        let pending_rd = pending.clone();
        let mut rd_task = tokio::spawn(async move {
            while let Some(msg) = rd.next().await {
                let msg = match msg {
                    Ok(m) => m,
                    Err(_) => break,
                };
                match msg {
                    Message::Binary(b) if b.len() >= 5 => {
                        let typ = b[0];
                        let sid = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
                        let payload = b[5..].to_vec();
                        if std::env::var("HERMES_TUNNEL_TRACE").is_ok() {
                            if typ != T_DATA {
                                eprintln!("TRACE rx typ={typ} sid={sid} len={}", payload.len());
                            } else {
                                eprintln!("TRACE rx data sid={sid} {} bytes", payload.len());
                            }
                        }
                        match typ {
                            T_DATA | T_UDP_DATA => {
                                let tx = streams_rd.lock().await.get(&sid).cloned();
                                if let Some(tx) = tx {
                                    // никогда не блокируем читатель WS: переполненный
                                    // буфер получателя = поток закрываем
                                    if tx.try_send((sid, payload)).is_err() {
                                        streams_rd.lock().await.remove(&sid);
                                        let _ = tx_rd.send(Message::Binary(frame(T_CLOSE, sid, &[]))).await;
                                    }
                                }
                            }
                            T_OPEN_OK => {
                                if let Some(p) = pending_rd.lock().await.remove(&sid) {
                                    let _ = p.send(Ok(()));
                                }
                            }
                            T_OPEN_ERR => {
                                if let Some(p) = pending_rd.lock().await.remove(&sid) {
                                    let _ = p.send(Err(String::from_utf8_lossy(&payload).to_string()));
                                }
                            }
                            T_CLOSE | T_UDP_CLOSE => {
                                streams_rd.lock().await.remove(&sid);
                            }
                            T_PING => {
                                let _ = tx_rd.send(Message::Binary(frame(T_PONG, sid, &[]))).await;
                            }
                            _ => {}
                        }
                    }
                    Message::Ping(p) => {
                        let _ = tx_rd.send(Message::Pong(p)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });

        loop {
            tokio::select! {
                _ = &mut rd_task => { eprintln!("tunnel: connection closed"); break; }
                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                    if stop.load(Ordering::Relaxed) { return; }
                }
                res = listener.accept() => {
                    if let Ok((sock, _)) = res {
                        let tx = tx_ws.clone();
                        let streams = streams.clone();
                        let pending = pending.clone();
                        let counter = sid_counter.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_socks(sock, tx, streams, pending, counter).await {
                                eprintln!("tunnel: socks: {e}");
                            }
                        });
                    }
                }
            }
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn handle_socks(
    mut sock: TcpStream,
    tx_ws: mpsc::Sender<Message>,
    streams: Streams,
    pending: Pending,
    counter: Arc<AtomicU32>,
) -> Result<(), String> {
    // greeting
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[0] != 5 {
        return Err("not socks5".into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods).await.map_err(|e| e.to_string())?;
    sock.write_all(&[5, 0]).await.map_err(|e| e.to_string())?;

    // request
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[0] == 5 && req[1] == 3 {
        // UDP ASSOCIATE: читаем адрес из запроса (обычно 0.0.0.0:0) и уходим в udp-режим
        match req[3] {
            1 => { let mut b = [0u8; 6]; let _ = sock.read_exact(&mut b).await; }
            4 => { let mut b = [0u8; 18]; let _ = sock.read_exact(&mut b).await; }
            3 => { let mut l = [0u8; 1]; let _ = sock.read_exact(&mut l).await; let mut b = vec![0u8; l[0] as usize + 2]; let _ = sock.read_exact(&mut b).await; }
            _ => {}
        }
        return handle_udp_associate(sock, tx_ws, streams, counter).await;
    }
    if req[0] != 5 || req[1] != 1 {
        let _ = sock.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            sock.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        3 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut d = vec![0u8; l[0] as usize];
            sock.read_exact(&mut d).await.map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            sock.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            let segs: Vec<String> = b.chunks(2).map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]]))).collect();
            segs.join(":")
        }
        _ => return Err("bad atyp".into()),
    };
    let mut pb = [0u8; 2];
    sock.read_exact(&mut pb).await.map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(pb);

    let sid = counter.fetch_add(1, Ordering::Relaxed);
    let (otx, orx) = oneshot::channel();
    pending.lock().await.insert(sid, otx);
    let open_payload = json!({"host": host, "port": port}).to_string();
    if tx_ws
        .send(Message::Binary(frame(T_OPEN, sid, open_payload.as_bytes())))
        .await
        .is_err()
    {
        return Err("ws closed".into());
    }
    let trace = std::env::var("HERMES_TUNNEL_TRACE").is_ok();
    if trace { eprintln!("TRACE open sid={sid} {host}:{port}"); }
    match tokio::time::timeout(Duration::from_secs(15), orx).await {
        Ok(Ok(Ok(()))) => { if trace { eprintln!("TRACE open_ok sid={sid}"); } }
        other => {
            pending.lock().await.remove(&sid);
            let _ = sock.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("open failed: {other:?}"));
        }
    }
    sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.map_err(|e| e.to_string())?;

    let (wtx, mut wrx) = mpsc::channel::<(u32, Vec<u8>)>(256);
    streams.lock().await.insert(sid, wtx);

    let (mut sr, mut sw) = sock.into_split();
    let shaping = std::env::var("HERMES_SHAPING").unwrap_or_else(|_| "1".into());
    let tx_data = tx_ws.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match sr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // шейпинг: режем поток на куски случайного размера с джиттером
                    if shaping == "0" || shaping == "pad" {
                        if tx_data.send(Message::Binary(frame(T_DATA, sid, &buf[..n]))).await.is_err() { break; }
                        continue;
                    }
                    let mut off = 0usize;
                    let mut broken = false;
                    while off < n {
                        let remaining = n - off;
                        let chunk = if remaining > 4096 { 512 + rnd(3584) as usize } else { remaining };
                        let chunk = chunk.min(remaining);
                        if tx_data
                            .send(Message::Binary(frame(T_DATA, sid, &buf[off..off + chunk])))
                            .await
                            .is_err()
                        {
                            broken = true;
                            break;
                        }
                        off += chunk;
                        if off < n {
                            tokio::time::sleep(Duration::from_millis(rnd(8) as u64)).await;
                        }
                    }
                    if broken {
                        break;
                    }
                }
            }
        }
        let _ = tx_data.send(Message::Binary(frame(T_CLOSE, sid, &[]))).await;
        let _ = tx_data.send(Message::Binary(frame(T_CLOSE, sid, &[]))).await;
    });

    while let Some((_sid, data)) = wrx.recv().await {
        if sw.write_all(&data).await.is_err() {
            break;
        }
    }
    let _ = sw.shutdown().await;
    Ok(())
}

/// SOCKS5 UDP ASSOCIATE: приложение шлёт датаграммы на наш локальный UDP-сокет
/// (с SOCKS5-заголовком назначения), мы упаковываем их в T_UDP_DATA через туннель.
async fn handle_udp_associate(
    mut sock: TcpStream,
    tx_ws: mpsc::Sender<Message>,
    streams: Streams,
    counter: Arc<AtomicU32>,
) -> Result<(), String> {
    let udp = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.map_err(|e| e.to_string())?;
    let port = udp.local_addr().map_err(|e| e.to_string())?.port();
    sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, (port & 0xff) as u8])
        .await
        .map_err(|e| e.to_string())?;

    let (tx_assoc, mut rx_assoc) = mpsc::channel::<(u32, Vec<u8>)>(256);
    let dests: Arc<Mutex<HashMap<u32, (String, u16)>>> = Arc::new(Mutex::new(HashMap::new()));
    let client_addr: Arc<Mutex<Option<std::net::SocketAddr>>> = Arc::new(Mutex::new(None));
    let mut dest_to_sid: HashMap<(String, u16), u32> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut ctrl = [0u8; 16];

    loop {
        tokio::select! {
            // контрольное TCP-соединение закрылось -> конец ассоциации
            r = sock.read(&mut ctrl) => {
                match r { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
            r = udp.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                if n < 10 { continue; }
                let atyp = buf[3];
                let (host, port, skip) = match atyp {
                    1 => (format!("{}.{}.{}.{}", buf[4], buf[5], buf[6], buf[7]), u16::from_be_bytes([buf[8], buf[9]]), 10usize),
                    4 => {
                        let segs: Vec<String> = (0..8).map(|i| format!("{:x}", u16::from_be_bytes([buf[4 + i * 2], buf[5 + i * 2]]))).collect();
                        (segs.join(":"), u16::from_be_bytes([buf[20], buf[21]]), 22usize)
                    }
                    3 => {
                        let l = buf[4] as usize;
                        if n < 5 + l + 2 { continue; }
                        (String::from_utf8_lossy(&buf[5..5 + l]).to_string(), u16::from_be_bytes([buf[5 + l], buf[6 + l]]), 5 + l + 2)
                    }
                    _ => continue,
                };
                if n <= skip { continue; }
                *client_addr.lock().await = Some(from);
                let key = (host.clone(), port);
                let sid = match dest_to_sid.get(&key) {
                    Some(s) => *s,
                    None => {
                        let s = counter.fetch_add(1, Ordering::Relaxed);
                        dest_to_sid.insert(key, s);
                        dests.lock().await.insert(s, (host.clone(), port));
                        streams.lock().await.insert(s, tx_assoc.clone());
                        let payload = json!({"host": host, "port": port}).to_string();
                        let _ = tx_ws.send(Message::Binary(frame(T_UDP_OPEN, s, payload.as_bytes()))).await;
                        s
                    }
                };
                let _ = tx_ws.send(Message::Binary(frame(T_UDP_DATA, sid, &buf[skip..n]))).await;
            }
            m = rx_assoc.recv() => {
                match m {
                    Some((sid, data)) => {
                        let dest = dests.lock().await.get(&sid).cloned();
                        let addr = *client_addr.lock().await;
                        if let (Some((host, port)), Some(a)) = (dest, addr) {
                            let mut p: Vec<u8> = vec![0, 0, 0];
                            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                                p.push(1);
                                p.extend_from_slice(&ip.octets());
                            } else {
                                p.push(3);
                                p.push(host.len() as u8);
                                p.extend_from_slice(host.as_bytes());
                            }
                            p.extend_from_slice(&port.to_be_bytes());
                            p.extend_from_slice(&data);
                            let _ = udp.send_to(&p, a).await;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let mut ids: Vec<u32> = dests.lock().await.keys().cloned().collect();
    ids.sort();
    for s in ids {
        streams.lock().await.remove(&s);
        let _ = tx_ws.send(Message::Binary(frame(T_UDP_CLOSE, s, &[]))).await;
    }
    Ok(())
}
