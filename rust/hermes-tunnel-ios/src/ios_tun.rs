//! iOS-мост: TUN-пакеты <-> netstack (smoltcp) <-> локальный SOCKS5 hermes-tunnel.
//! C API вызывается из Swift (PacketTunnelProvider). Фича `ios_tun`.

use std::ffi::CStr;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as TokioTcp;
use tokio::sync::mpsc;

use netstack_smoltcp::{AnyIpPktFrame, StackBuilder};

static IN_TX: Mutex<Option<mpsc::Sender<Vec<u8>>>> = Mutex::new(None);
static OUT_RX: Mutex<Option<mpsc::Receiver<Vec<u8>>>> = Mutex::new(None);
static STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);
static LAST_ERR: Mutex<Option<String>> = Mutex::new(None);

fn set_err(msg: impl Into<String>) {
    let m = msg.into();
    eprintln!("[ios_tun] {m}");
    *LAST_ERR.lock().unwrap() = Some(m.chars().take(300).collect());
}

/// Последняя ошибка (для логов в Swift). Возвращает длину строки.
#[no_mangle]
pub extern "C" fn hmt_last_error(buf: *mut c_char, max: c_int) -> c_int {
    if buf.is_null() || max <= 1 {
        return 0;
    }
    let msg = LAST_ERR.lock().unwrap().clone().unwrap_or_default();
    let bytes = msg.as_bytes();
    let n = bytes.len().min((max - 1) as usize);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
    n as c_int
}

fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().to_string()
}

/// Запускает hermes-tunnel (локальный SOCKS5 на 127.0.0.1:socks_port) + netstack.
/// Возвращает 0 при успехе, 1 — уже запущено, 2 — ошибка.
#[no_mangle]
pub extern "C" fn hmt_start(ws_url: *const c_char, sni: *const c_char, token: *const c_char, socks_port: u16) -> c_int {
    let ws = cstr(ws_url);
    let sni = cstr(sni);
    let token = cstr(token);
    if ws.is_empty() || token.is_empty() {
        set_err("empty ws_url or token");
        return 2;
    }
    {
        let g = STOP.lock().unwrap();
        if g.is_some() {
            return 1;
        }
    }
    crate::init_crypto();
    let stop = Arc::new(AtomicBool::new(false));
    crate::tunnel::spawn(
        ws,
        if sni.is_empty() { None } else { Some(sni) },
        token,
        socks_port,
        stop.clone(),
    );
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    *IN_TX.lock().unwrap() = Some(in_tx);
    *OUT_RX.lock().unwrap() = Some(out_rx);
    *STOP.lock().unwrap() = Some(stop.clone());

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("[ios_tun] runtime: {e}");
                return;
            }
        };
        rt.block_on(async move {
            if let Err(e) = run_stack(in_rx, out_tx, socks_port, stop).await {
                set_err(format!("stack: {e}"));
            }
        });
    });
    0
}

#[no_mangle]
pub extern "C" fn hmt_stop() {
    if let Some(flag) = STOP.lock().unwrap().take() {
        flag.store(true, Ordering::Relaxed);
    }
    *IN_TX.lock().unwrap() = None;
    *OUT_RX.lock().unwrap() = None;
}

#[no_mangle]
pub extern "C" fn hmt_connected() -> c_int {
    if STOP.lock().unwrap().is_some() { 1 } else { 0 }
}

/// Пакет от устройства (IPv4) -> в netstack.
#[no_mangle]
pub extern "C" fn hmt_write_packet(buf: *const u8, len: c_int) {
    if buf.is_null() || len < 20 {
        return;
    }
    let data = unsafe { std::slice::from_raw_parts(buf, len as usize) }.to_vec();
    if let Some(tx) = IN_TX.lock().unwrap().as_ref() {
        let _ = tx.try_send(data);
    }
}

/// Пакет из netstack -> устройству. Неблокирующий опрос; 0 — пусто/стоп.
#[no_mangle]
pub extern "C" fn hmt_read_packet(buf: *mut u8, max: c_int) -> c_int {
    if buf.is_null() || max <= 0 {
        return 0;
    }
    loop {
        match STOP.lock().unwrap().as_ref() {
            Some(flag) if !flag.load(Ordering::Relaxed) => {}
            _ => return 0,
        }
        let pkt = {
            let mut g = OUT_RX.lock().unwrap();
            match g.as_mut() {
                Some(rx) => rx.try_recv().ok(),
                None => return 0,
            }
        };
        if let Some(p) = pkt {
            let n = p.len().min(max as usize);
            unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), buf, n) };
            return n as c_int;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ─────────────────────────── netstack ───────────────────────────

async fn run_stack(
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    socks_port: u16,
    stop: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(1500)
        .build()?;
    if let Some(r) = runner {
        tokio::spawn(async move {
            let _ = r.await;
        });
    }
    let (mut sink, mut stream) = stack.split();

    // устройство -> netstack
    tokio::spawn(async move {
        while let Some(pkt) = in_rx.recv().await {
            let frame: AnyIpPktFrame = pkt;
            if sink.send(frame).await.is_err() {
                break;
            }
        }
    });

    // netstack -> устройство
    tokio::spawn(async move {
        while let Some(res) = stream.next().await {
            if let Ok(pkt) = res {
                if out_tx.try_send(pkt).is_err() {
                    // очередь устройства переполнена — пакет теряем (TCP ретранслирует)
                }
            }
        }
    });

    // TCP: каждая входящая «сессия» из netstack -> SOCKS5 CONNECT к нашему туннелю
    if let Some(mut listener) = tcp_listener {
        tokio::spawn(async move {
            while let Some((mut conn, _local, remote)) = listener.next().await {
                tokio::spawn(async move {
                    match socks_connect(socks_port, remote).await {
                        Ok(mut up) => {
                            let _ = tokio::io::copy_bidirectional(&mut conn, &mut up).await;
                        }
                        Err(e) => {
                            set_err(format!("tcp {remote}: {e}"));
                        }
                    }
                });
            }
        });
    }

    // UDP: DNS (53) через DoT поверх туннеля; остальное — дроп
    if let Some(udp) = udp_socket {
        let (mut udp_rd, mut udp_wr) = udp.split();
        tokio::spawn(async move {
            while let Some((payload, local, remote)) = udp_rd.next().await {
                if remote.port() != 53 || payload.len() < 12 {
                    continue;
                }
                let q = payload.clone();
                let socks_port = socks_port;
                let reply = tokio::spawn(async move { dns_dot(socks_port, &q).await }).await;
                if let Ok(Ok(resp)) = reply {
                    if !resp.is_empty() {
                        let _ = udp_wr.send((resp, remote, local)).await;
                    }
                }
            }
        });
    }

    while !stop.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

// ─────────────────────────── SOCKS5 клиент ───────────────────────────

async fn socks_connect(port: u16, target: SocketAddr) -> std::io::Result<TokioTcp> {
    let mut s = TokioTcp::connect(("127.0.0.1", port)).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r[0] != 5 || r[1] != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, "socks: auth"));
    }
    let mut req = vec![5u8, 1, 0];
    match target {
        SocketAddr::V4(v4) => {
            req.push(1);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(4);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::Other, format!("socks: rep {}", hdr[1])));
    }
    let addr_len = match hdr[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        _ => 0,
    };
    let mut skip = vec![0u8; addr_len + 2];
    s.read_exact(&mut skip).await?;
    Ok(s)
}

// ─────────────────────────── DNS через DoT ───────────────────────────

async fn dns_dot(socks_port: u16, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let server: SocketAddr = "1.1.1.1:853".parse().unwrap();
    let tcp = socks_connect(socks_port, server).await?;
    let roots = webpki_roots::TLS_SERVER_ROOTS;
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore { roots: roots.to_vec() })
        .with_no_client_auth();
    cfg.alpn_protocols = vec![];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("cloudflare-dns.com")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let mut tls = connector.connect(name, tcp).await?;
    let mut msg = Vec::with_capacity(2 + query.len());
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    tls.write_all(&msg).await?;
    let mut l = [0u8; 2];
    tls.read_exact(&mut l).await?;
    let n = u16::from_be_bytes(l) as usize;
    let mut resp = vec![0u8; n];
    tls.read_exact(&mut resp).await?;
    Ok(resp)
}
