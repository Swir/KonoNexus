// GitHub diagnostic for the selected release source. Included only in an isolated test build.
use super::{KonoNode, RelayAppHandle};
use crate::{NodeIdentity, RelayAppEvent};
use rand::random;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use tokio::net::{lookup_host, UdpSocket};
use tokio::time::{sleep_until, timeout, timeout_at, Instant};

const COOKIE: u32 = 0x2112_a442;
const LIFETIME: Duration = Duration::from_secs(240);
const SCHEMA: &str = "kononexus/cloud-windows-udp/v1";

enum Error {
    Fail(&'static str),
    Inconclusive(&'static str),
}
use Error::{Fail, Inconclusive};
type Result<T> = std::result::Result<T, Error>;

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || a == 100 && (64..128).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..32).contains(&b)
        || a == 192 && (b == 168 || b == 0 && (c == 0 || c == 2) || b == 88 && c == 99)
        || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113)
}

fn mapped_address(packet: &[u8], transaction: &[u8; 12]) -> Option<SocketAddrV4> {
    if packet.len() < 20
        || packet[..2] != [1, 1]
        || packet[4..8] != COOKIE.to_be_bytes()
        || &packet[8..20] != transaction
    {
        return None;
    }
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if length % 4 != 0 || length + 20 != packet.len() {
        return None;
    }
    let mut attributes = &packet[20..];
    let mut mapped = None;
    while !attributes.is_empty() {
        let header = attributes.get(..4)?;
        let size = u16::from_be_bytes([header[2], header[3]]) as usize;
        let value = attributes.get(4..4 + size)?;
        if header[..2] == [0, 0x20] && mapped.is_none() {
            if value.len() != 8 || value[1] != 1 {
                return None;
            }
            let ip = Ipv4Addr::from(u32::from_be_bytes(value[4..8].try_into().ok()?) ^ COOKIE);
            let port = u16::from_be_bytes([value[2], value[3]]) ^ (COOKIE >> 16) as u16;
            if !public_v4(ip) || port == 0 {
                return None;
            }
            mapped = Some(SocketAddrV4::new(ip, port));
        }
        attributes = attributes.get(4 + size.next_multiple_of(4)..)?;
    }
    mapped
}

async fn discover(socket: &UdpSocket) -> Option<SocketAddrV4> {
    let mut addresses = timeout(
        Duration::from_secs(3),
        lookup_host(("stun.cloudflare.com", 3478)),
    )
    .await
    .ok()?
    .ok()?;
    let server = addresses.find(|a| matches!(a, SocketAddr::V4(v4) if public_v4(*v4.ip())))?;
    // The STUN request contains just the RFC 8489 header and a random transaction ID.
    let transaction = random::<[u8; 12]>();
    let mut request = [0; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE.to_be_bytes());
    request[8..].copy_from_slice(&transaction);
    let mut buf = [0; 2048];
    for millis in [500, 1000, 2000] {
        socket.send_to(&request, server).await.ok()?;
        let deadline = Instant::now() + Duration::from_millis(millis);
        while let Ok(Ok((size, source))) = timeout_at(deadline, socket.recv_from(&mut buf)).await {
            if source == server && size < buf.len() {
                if let Some(mapped) = mapped_address(&buf[..size], &transaction) {
                    return Some(mapped);
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }
    }
    None
}

fn atomic_json(dir: &Path, name: &str, value: &Value) -> std::io::Result<()> {
    let mut file = NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut file, value)?;
    file.flush()?;
    file.persist_noclobber(dir.join(name))?;
    Ok(())
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

async fn exchange(app: &mut RelayAppHandle, peer: &str, marker: &str) -> Result<String> {
    let initial = loop {
        let message = app.recv().await.ok_or(Fail("runtime-channel-closed"))?;
        if message.peer_node_id == peer {
            break message.data;
        }
    };
    let prefix = format!("{SCHEMA}|{marker}|request|");
    let challenge = std::str::from_utf8(&initial)
        .ok()
        .and_then(|data| data.strip_prefix(&prefix))
        .filter(|s| lower_hex(s, 64))
        .ok_or(Fail("wrong-challenge-bytes"))?;
    let reply = format!("{SCHEMA}|{marker}|reply|{challenge}").into_bytes();
    let finish = format!("{SCHEMA}|{marker}|finish|{challenge}").into_bytes();
    let id = app
        .send(peer.to_owned(), reply)
        .await
        .map_err(|_| Fail("sdk-send-rejected"))?;
    let (mut delivered, mut finished) = (false, false);
    while !(delivered && finished) {
        match app
            .next_event()
            .await
            .ok_or(Fail("runtime-channel-closed"))?
        {
            RelayAppEvent::Delivered(r) if r.peer_node_id == peer && r.message_id == id => {
                delivered = true
            }
            RelayAppEvent::Failed(f) if f.peer_node_id == peer && f.message_id == id => {
                return Err(Inconclusive("udp-delivery-unconfirmed"))
            }
            RelayAppEvent::Message(m) if m.peer_node_id == peer => {
                if m.data != finish {
                    return Err(Fail("wrong-message-bytes"));
                }
                finished = true;
            }
            _ => {}
        }
    }
    Ok(hex::encode(Sha256::digest(format!("{marker}/{challenge}"))))
}

async fn run(output: &Path) -> Result<Value> {
    let peer = std::env::var("KN_PEER").map_err(|_| Fail("invalid-client-id"))?;
    if !peer.strip_prefix("knp1").is_some_and(|s| lower_hex(s, 40)) {
        return Err(Fail("invalid-client-id"));
    }
    let run_number = |name| {
        std::env::var(name)
            .ok()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 20
                    && !s.starts_with('0')
                    && s.bytes().all(|c| c.is_ascii_digit())
            })
            .ok_or(Fail("invalid-run-metadata"))
    };
    let run_id = run_number("GITHUB_RUN_ID")?;
    let run_attempt = run_number("GITHUB_RUN_ATTEMPT")?;
    let identity = NodeIdentity::generate();
    let server_id = identity.node_id();
    let mut node = KonoNode::bind(
        identity,
        (Ipv4Addr::UNSPECIFIED, 0).into(),
        vec![],
        Duration::from_secs(2),
    )
    .await
    .map_err(|_| Fail("udp-bind-failed"))?;
    let mapped = discover(&node.socket)
        .await
        .ok_or(Inconclusive("stun-mapping-unavailable"))?;
    let mut app = node
        .configure_relay_app_handle(64)
        .map_err(|_| Fail("runtime-setup-failed"))?;
    let marker = hex::encode(random::<[u8; 32]>());
    let issued = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Fail("clock-error"))?
        .as_millis() as u64;
    let deadline = Instant::now() + LIFETIME;
    // Moving the node to its normal runtime preserves the bound socket and NAT mapping.
    let mut runtime = tokio::spawn(node.run());
    let serve = async {
        atomic_json(output, "ready.json", &json!({
            "schema": SCHEMA, "run_id": run_id, "run_attempt": run_attempt, "issued_at_ms": issued,
            "expires_at_ms": issued + LIFETIME.as_millis() as u64, "ipv4": mapped.ip(), "udp_port": mapped.port(),
            "marker": marker, "server_node_id": server_id, "client_node_id": peer,
        })).map_err(|_| Fail("ready-write-error"))?;
        let digest = timeout_at(deadline, exchange(&mut app, &peer, &marker))
            .await
            .map_err(|_| Inconclusive("exchange-timeout"))??;
        // Allow retransmission if the client's final receipt was lost.
        sleep_until(deadline.min(Instant::now() + Duration::from_secs(2))).await;
        Ok(
            json!({"status": "PASS", "run_id": run_id, "run_attempt": run_attempt, "exchange_sha256": digest}),
        )
    };
    let result = tokio::select! {
        result = serve => result,
        _ = &mut runtime => return Err(Fail("runtime-stopped")),
    };
    runtime.abort();
    let _ = runtime.await;
    result
}

#[tokio::test]
#[ignore = "live GitHub runner diagnostic requiring a fresh output directory and an expected peer"]
async fn cloud_exchange() {
    let output = std::env::var_os("KN_OUTPUT").expect("missing-output-directory");
    let output = Path::new(&output);
    let outcome = match run(output).await {
        Ok(report) => report,
        Err(Inconclusive(reason)) => json!({"status": "INCONCLUSIVE", "reason": reason}),
        Err(Fail(reason)) => json!({"status": "FAIL", "reason": reason}),
    };
    assert!(
        atomic_json(output, "result.json", &outcome).is_ok(),
        "result-write-error"
    );
    assert_ne!(outcome["status"], "FAIL", "cloud-exchange-failed");
}
