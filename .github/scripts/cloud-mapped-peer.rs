// GitHub diagnostic for the selected release source. Included only in an isolated test build.
use super::{KonoNode, RelayAppHandle};
use crate::{
    NetworkDiagnosticsHandle, NodeIdentity, PathMethod, RelayAppEvent, RelayAppFailureReason,
};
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

fn valid_node_id(id: &str) -> bool {
    id.strip_prefix("knp1").is_some_and(|s| lower_hex(s, 40))
}

fn run_number(name: &str) -> Result<String> {
    std::env::var(name)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 20
                && !s.starts_with('0')
                && s.bytes().all(|c| c.is_ascii_digit())
        })
        .ok_or(Fail("invalid-run-metadata"))
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Fail("clock-error"))?
        .as_millis() as u64)
}

// A receipt and the peer's next message may arrive in either order.
#[derive(Default, serde::Serialize)]
struct Progress {
    phase: &'static str,
    request_received: bool,
    reply_received: bool,
    finish_received: bool,
    measured_send_confirmed: bool,
    send_failure: Option<&'static str>,
}

async fn send_confirmed(
    app: &mut RelayAppHandle,
    peer: &str,
    data: String,
    expect: Option<String>,
    phase: &'static str,
    progress: &mut Progress,
) -> Result<()> {
    progress.phase = phase;
    progress.measured_send_confirmed = false;
    let id = app
        .send(peer.to_owned(), data.into_bytes())
        .await
        .map_err(|_| Fail("sdk-send-rejected"))?;
    let (mut delivered, mut received) = (false, expect.is_none());
    while !(delivered && received) {
        match app
            .next_event()
            .await
            .ok_or(Fail("runtime-channel-closed"))?
        {
            RelayAppEvent::Delivered(r) if r.peer_node_id == peer && r.message_id == id => {
                delivered = true;
                progress.measured_send_confirmed = true;
            }
            RelayAppEvent::Failed(f) if f.peer_node_id == peer && f.message_id == id => {
                progress.send_failure = Some(match f.reason {
                    RelayAppFailureReason::RetriesExhausted => "retries-exhausted",
                    RelayAppFailureReason::Expired => "expired",
                });
                return Err(Inconclusive("udp-delivery-unconfirmed"));
            }
            RelayAppEvent::Message(m) if m.peer_node_id == peer => {
                if expect.as_deref().map(str::as_bytes) != Some(m.data.as_slice()) {
                    return Err(Fail("wrong-message-bytes"));
                }
                received = true;
                if phase == "send-request" {
                    progress.reply_received = true;
                }
                if phase == "send-reply" {
                    progress.finish_received = true;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn exchange(
    app: &mut RelayAppHandle,
    peer: &str,
    schema: &str,
    marker: &str,
    initiator: bool,
    small: bool,
    progress: &mut Progress,
) -> Result<String> {
    let prefix = if small {
        "Q".to_owned()
    } else {
        format!("{schema}|{marker}|request|")
    };
    progress.phase = "wait-request";
    let challenge = if initiator {
        if small {
            hex::encode(random::<[u8; 7]>())
        } else {
            hex::encode(random::<[u8; 32]>())
        }
    } else {
        let initial = loop {
            let message = app.recv().await.ok_or(Fail("runtime-channel-closed"))?;
            if message.peer_node_id == peer {
                break message.data;
            }
        };
        let decoded = std::str::from_utf8(&initial)
            .ok()
            .and_then(|data| data.strip_prefix(&prefix))
            .filter(|s| lower_hex(s, if small { 14 } else { 64 }))
            .ok_or(Fail("wrong-challenge-bytes"))?;
        progress.request_received = true;
        decoded.to_owned()
    };
    let (reply, finish) = if small {
        (format!("R{challenge}"), format!("F{challenge}"))
    } else {
        (
            format!("{schema}|{marker}|reply|{challenge}"),
            format!("{schema}|{marker}|finish|{challenge}"),
        )
    };
    // The extra 15-byte ready message keeps a reordered receipt from mixing the two trials.
    let ready = small.then(|| format!("G{challenge}"));
    if initiator {
        send_confirmed(
            app,
            peer,
            format!("{prefix}{challenge}"),
            Some(reply),
            "send-request",
            progress,
        )
        .await?;
        send_confirmed(app, peer, finish, ready, "send-finish", progress).await?;
    } else {
        send_confirmed(app, peer, reply, Some(finish), "send-reply", progress).await?;
        if let Some(ready) = ready {
            progress.phase = "release-next-trial";
            app.send(peer.to_owned(), ready.into_bytes())
                .await
                .map_err(|_| Fail("sdk-send-rejected"))?;
        }
    }
    Ok(hex::encode(Sha256::digest(format!("{marker}/{challenge}"))))
}

const PAIR_SCHEMA: &str = "kononexus/cloud-pair-udp/v1";

#[derive(Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    A,
    B,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PairReady {
    schema: String,
    run_id: String,
    run_attempt: String,
    role: Role,
    node_id: String,
    ipv4: Ipv4Addr,
    udp_port: u16,
    marker: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

async fn remote_manifest(output: &Path) -> Result<PairReady> {
    use std::io::{ErrorKind, Read};
    let path = output.join("remote.json");
    loop {
        match std::fs::File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(4097)
                    .read_to_end(&mut bytes)
                    .map_err(|_| Fail("remote-read-error"))?;
                if bytes.len() > 4096 {
                    return Err(Fail("invalid-remote-rendezvous"));
                }
                return serde_json::from_slice(&bytes)
                    .map_err(|_| Fail("invalid-remote-rendezvous"));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(_) => return Err(Fail("remote-read-error")),
        }
    }
}

async fn pair_exchange(
    app: &mut RelayAppHandle,
    diagnostics: &NetworkDiagnosticsHandle,
    output: &Path,
    local: &PairReady,
    deadline: Instant,
) -> Result<String> {
    let remote = timeout_at(deadline, remote_manifest(output))
        .await
        .map_err(|_| Inconclusive("remote-rendezvous-timeout"))??;
    let now = now_ms()?;
    if remote.schema != PAIR_SCHEMA
        || remote.run_id != local.run_id
        || remote.run_attempt != local.run_attempt
        || remote.role == local.role
        || remote.node_id == local.node_id
        || !valid_node_id(&remote.node_id)
        || !lower_hex(&remote.marker, 64)
        || remote.marker == local.marker
        || !public_v4(remote.ipv4)
        || remote.udp_port == 0
        || (remote.ipv4, remote.udp_port) == (local.ipv4, local.udp_port)
        || remote.expires_at_ms.checked_sub(remote.issued_at_ms)
            != Some(LIFETIME.as_millis() as u64)
        || remote.issued_at_ms > now.saturating_add(10_000)
    {
        return Err(Fail("invalid-remote-rendezvous"));
    }
    if now >= remote.expires_at_ms {
        return Err(Inconclusive("remote-rendezvous-expired"));
    }
    let end = deadline.min(Instant::now() + Duration::from_millis(remote.expires_at_ms - now));
    let (a, b) = if local.role == Role::A {
        (local, &remote)
    } else {
        (&remote, local)
    };
    let marker = format!("{}/{}", a.marker, b.marker);
    measured_pair(
        app,
        diagnostics,
        output,
        &remote.node_id,
        SocketAddrV4::new(remote.ipv4, remote.udp_port).into(),
        &marker,
        local.role == Role::A,
        end,
    )
    .await
}

async fn measured_pair(
    app: &mut RelayAppHandle,
    diagnostics: &NetworkDiagnosticsHandle,
    output: &Path,
    peer: &str,
    endpoint: SocketAddr,
    marker: &str,
    initiator: bool,
    deadline: Instant,
) -> Result<String> {
    let started = Instant::now();
    let path_deadline = deadline.min(started + Duration::from_secs(40));
    timeout_at(path_deadline, app.connect(peer.to_owned(), vec![endpoint]))
        .await
        .map_err(|_| Inconclusive("exchange-timeout"))?
        .map_err(|_| Fail("sdk-connect-rejected"))?;
    let path = loop {
        if let Some(path) = diagnostics.snapshot().active_paths.into_iter().find(|p| {
            p.peer_node_id == peer && matches!(p.method, PathMethod::Direct | PathMethod::HolePunch)
        }) {
            break Some(path);
        }
        if Instant::now() >= path_deadline {
            break None;
        }
        sleep_until(path_deadline.min(Instant::now() + Duration::from_millis(250))).await;
    };
    let mut summary =
        json!({"ready": path.is_some(), "elapsed_ms": started.elapsed().as_millis() as u64});
    if let Some(ref p) = path {
        summary["method"] = json!(if p.method == PathMethod::Direct {
            "direct"
        } else {
            "hole-punch"
        });
        summary["ip_matches"] = json!(p.endpoint.ip() == endpoint.ip());
        summary["port_matches"] = json!(p.endpoint.port() == endpoint.port());
    }
    atomic_json(output, "path-stage.json", &summary).map_err(|_| Fail("stage-write-error"))?;
    if path.is_none() {
        return Err(Inconclusive("peer-path-not-ready"));
    }
    for small in [true, false] {
        let end = if small {
            deadline.min(Instant::now() + Duration::from_secs(60))
        } else {
            deadline
        };
        let mut progress = Progress::default();
        let started = Instant::now();
        let result = timeout_at(
            end,
            exchange(
                app,
                peer,
                PAIR_SCHEMA,
                marker,
                initiator,
                small,
                &mut progress,
            ),
        )
        .await
        .unwrap_or(Err(Inconclusive("exchange-timeout")));
        let mut summary = match &result {
            Ok(digest) => json!({"status": "PASS", "exchange_sha256": digest}),
            Err(Inconclusive(reason)) => json!({"status": "INCONCLUSIVE", "reason": reason}),
            Err(Fail(reason)) => json!({"status": "FAIL", "reason": reason}),
        };
        summary["progress"] = json!(progress);
        summary["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
        atomic_json(
            output,
            if small {
                "small-stage.json"
            } else {
                "large-stage.json"
            },
            &summary,
        )
        .map_err(|_| Fail("stage-write-error"))?;
        if !small {
            return result;
        }
        result?;
    }
    unreachable!()
}

enum Participant {
    External(String),
    Pair(Role),
}

async fn run(output: &Path, participant: Participant) -> Result<Value> {
    let run_id = run_number("GITHUB_RUN_ID")?;
    let run_attempt = run_number("GITHUB_RUN_ATTEMPT")?;
    let identity = NodeIdentity::generate();
    let node_id = identity.node_id();
    let mut node = KonoNode::bind(
        identity,
        (Ipv4Addr::UNSPECIFIED, 0).into(),
        vec![],
        Duration::from_secs(2),
    )
    .await
    .map_err(|_| Fail("udp-bind-failed"))?;
    let diagnostics = if matches!(participant, Participant::Pair(_)) {
        let port = node
            .local_addr()
            .map_err(|_| Fail("local-socket-error"))?
            .port();
        atomic_json(output, "local-socket.json", &json!({"udp_port": port}))
            .map_err(|_| Fail("local-socket-write-error"))?;
        Some(
            node.configure_diagnostics_handle()
                .map_err(|_| Fail("runtime-setup-failed"))?,
        )
    } else {
        None
    };
    let mapped = discover(&node.socket)
        .await
        .ok_or(Inconclusive("stun-mapping-unavailable"))?;
    let mut app = node
        .configure_relay_app_handle(64)
        .map_err(|_| Fail("runtime-setup-failed"))?;
    let marker = hex::encode(random::<[u8; 32]>());
    let issued = now_ms()?;
    let expires = issued + LIFETIME.as_millis() as u64;
    let deadline = Instant::now() + LIFETIME;
    // Moving the node to its normal runtime preserves the bound socket and NAT mapping.
    let mut runtime = tokio::spawn(node.run());
    let serve = async {
        let publish = |manifest| {
            atomic_json(output, "ready.json", &manifest).map_err(|_| Fail("ready-write-error"))
        };
        let digest = match participant {
            Participant::External(peer) => {
                publish(json!({
                    "schema": SCHEMA, "run_id": run_id, "run_attempt": run_attempt, "issued_at_ms": issued,
                    "expires_at_ms": expires, "ipv4": mapped.ip(), "udp_port": mapped.port(),
                    "marker": marker, "server_node_id": node_id, "client_node_id": peer,
                }))?;
                timeout_at(
                    deadline,
                    exchange(
                        &mut app,
                        &peer,
                        SCHEMA,
                        &marker,
                        false,
                        false,
                        &mut Progress::default(),
                    ),
                )
                .await
                .map_err(|_| Inconclusive("exchange-timeout"))??
            }
            Participant::Pair(role) => {
                let local = PairReady {
                    schema: PAIR_SCHEMA.into(),
                    run_id: run_id.clone(),
                    run_attempt: run_attempt.clone(),
                    role,
                    node_id,
                    ipv4: *mapped.ip(),
                    udp_port: mapped.port(),
                    marker,
                    issued_at_ms: issued,
                    expires_at_ms: expires,
                };
                publish(json!(local))?;
                let diagnostics = diagnostics.as_ref().ok_or(Fail("runtime-setup-failed"))?;
                pair_exchange(&mut app, diagnostics, output, &local, deadline).await?
            }
        };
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

async fn report(config: Result<Participant>) {
    let output = std::env::var_os("KN_OUTPUT").expect("missing-output-directory");
    let output = Path::new(&output);
    let role = match &config {
        Ok(Participant::Pair(role)) => Some(*role),
        _ => None,
    };
    let outcome = match config {
        Ok(p) => run(output, p).await,
        Err(e) => Err(e),
    };
    let mut outcome = match outcome {
        Ok(report) => report,
        Err(Inconclusive(reason)) => json!({"status": "INCONCLUSIVE", "reason": reason}),
        Err(Fail(reason)) => json!({"status": "FAIL", "reason": reason}),
    };
    if let Some(role) = role {
        outcome["role"] = json!(role);
        if let (Ok(id), Ok(attempt)) = (
            run_number("GITHUB_RUN_ID"),
            run_number("GITHUB_RUN_ATTEMPT"),
        ) {
            outcome["run_id"] = json!(id);
            outcome["run_attempt"] = json!(attempt);
        }
    }
    assert!(
        atomic_json(output, "result.json", &outcome).is_ok(),
        "result-write-error"
    );
    assert_ne!(outcome["status"], "FAIL", "cloud-exchange-failed");
}

#[tokio::test]
#[ignore = "live GitHub runner diagnostic requiring a fresh output directory and an expected peer"]
async fn cloud_exchange() {
    let peer = std::env::var("KN_PEER")
        .ok()
        .filter(|p| valid_node_id(p))
        .map(Participant::External);
    report(peer.ok_or(Fail("invalid-client-id"))).await;
}

#[tokio::test]
#[ignore = "live GitHub runner diagnostic requiring the opposite role's same-run artifact"]
async fn cloud_pair() {
    let config = match std::env::var("KN_PAIR_ROLE").as_deref() {
        Ok("a") => Ok(Participant::Pair(Role::A)),
        Ok("b") => Ok(Participant::Pair(Role::B)),
        _ => Err(Fail("invalid-pair-role")),
    };
    report(config).await;
}
