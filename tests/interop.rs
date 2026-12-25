use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mosh_rs::{
    CloseReason, MoshConfig, MoshEvent, MoshSession, PredictionMode, TerminalCursorState,
    parse_mosh_connect,
};
use tokio::net::UdpSocket;

struct SpawnedServer {
    port: u16,
    key: mosh_rs::SessionKey,
    pid: Option<u32>,
}

impl Drop for SpawnedServer {
    fn drop(&mut self) {
        if let Some(pid) = self.pid {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn spawn_local_mosh_server() -> Option<SpawnedServer> {
    spawn_mosh_server_running(&["/bin/sh"])
}

fn spawn_mosh_server_running(command: &[&str]) -> Option<SpawnedServer> {
    let output = Command::new("mosh-server")
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .args(["new", "-i", "127.0.0.1", "-p", "0", "--"])
        .args(command)
        .output()
        .ok()?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "mosh-server failed to start: {combined}"
    );

    let info = parse_mosh_connect(&combined)
        .expect("parse_mosh_connect errored")
        .unwrap_or_else(|| panic!("no MOSH CONNECT line in output:\n{combined}"));

    let pid = combined.lines().find_map(|line| {
        let rest = line.split("pid = ").nth(1)?;
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });

    Some(SpawnedServer {
        port: info.port,
        key: info.key,
        pid,
    })
}

async fn collect_until(session: &mut MoshSession, needle: &str, timeout: Duration) -> String {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut text = String::new();

    loop {
        if text.contains(needle) {
            return text;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for {needle:?}; captured:\n{text}");
        }
        match tokio::time::timeout(remaining, session.next_event()).await {
            Ok(Some(MoshEvent::Output(bytes))) => {
                text.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Some(MoshEvent::Closed(reason))) => {
                panic!(
                    "session closed early ({reason:?}) waiting for {needle:?}; captured:\n{text}"
                );
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("event channel closed waiting for {needle:?}"),
            Err(_) => panic!("timed out waiting for {needle:?}; captured:\n{text}"),
        }
    }
}

#[tokio::test]
async fn interop_connect_echo_resize_roam_and_exit() {
    let Some(server) = spawn_local_mosh_server() else {
        eprintln!("mosh-server not installed; skipping black-box interop test");
        return;
    };

    let mut cfg = MoshConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port),
        server.key.clone(),
        80,
        24,
    );
    cfg.prediction_mode = PredictionMode::Always;
    cfg.handshake_timeout = Duration::from_secs(5);

    let mut session = MoshSession::connect(cfg)
        .await
        .expect("connect to local mosh-server 1.4.0");

    // 1. Send command and verify authoritative output.
    session.write(b"echo MOSH_RS_HELLO_OK\n").unwrap();
    collect_until(&mut session, "MOSH_RS_HELLO_OK", Duration::from_secs(5)).await;

    // 2. Resize terminal and verify remote PTY matches.
    session.resize(104, 33).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    session.write(b"stty size\n").unwrap();
    collect_until(&mut session, "33 104", Duration::from_secs(5)).await;

    // 3. Rebind UDP socket to a new ephemeral local port (simulating Wi-Fi <-> 5G roaming).
    let before_addr = session.local_addr();
    session.rebind().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_ne!(
        session.local_addr(),
        before_addr,
        "local_addr should update after rebind"
    );
    session.write(b"echo ROAMED_OK_123\n").unwrap();
    collect_until(&mut session, "ROAMED_OK_123", Duration::from_secs(5)).await;

    // 4. Trigger large output spanning multiple fragments and verify end marker.
    session
        .write(b"seq 1 200 | tr '\\n' ' '; echo LARGE_END_OK\n")
        .unwrap();
    collect_until(&mut session, "LARGE_END_OK", Duration::from_secs(5)).await;

    // 5. Exit remote shell and verify graceful RemoteExit shutdown.
    session.write(b"exit\n").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut closed = None;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, session.next_event()).await {
            Ok(Some(MoshEvent::Closed(reason))) => {
                closed = Some(reason);
                break;
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    assert_eq!(closed, Some(CloseReason::RemoteExit));
}

#[tokio::test]
async fn interop_prediction_fires_and_clears_and_local_close() {
    let Some(server) = spawn_local_mosh_server() else {
        return;
    };

    let mut cfg = MoshConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port),
        server.key.clone(),
        80,
        24,
    );
    cfg.prediction_mode = PredictionMode::Always;
    let mut session = MoshSession::connect(cfg).await.unwrap();

    session
        .sync_cursor(TerminalCursorState {
            row: 0,
            col: 8,
            cols: 80,
            rows: 24,
            in_alt_screen: false,
        })
        .unwrap();
    session.write(b"a").unwrap();
    session.write(b"b").unwrap();

    let mut saw_non_empty_pred = false;
    let mut saw_cleared_pred = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_non_empty_pred && saw_cleared_pred) {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(MoshEvent::Prediction(overlay))) =
            tokio::time::timeout(rem, session.next_event()).await
        {
            if !overlay.is_empty() {
                saw_non_empty_pred = true;
            } else if saw_non_empty_pred {
                saw_cleared_pred = true;
            }
        }
    }
    assert!(saw_non_empty_pred, "expected tentative prediction overlay");
    assert!(
        saw_cleared_pred,
        "expected prediction to clear after server EchoAck"
    );

    session.close();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut closed = None;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(MoshEvent::Closed(reason))) =
            tokio::time::timeout(rem, session.next_event()).await
        {
            closed = Some(reason);
            break;
        }
    }
    assert_eq!(closed, Some(CloseReason::LocalClose));
}

#[tokio::test]
async fn interop_recovers_from_initial_packet_loss() {
    let Some(server) = spawn_local_mosh_server() else {
        return;
    };

    // Lossy UDP forwarder that drops the first 2 client->server datagrams and first 1 server->client datagram.
    let proxy_client_side = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let proxy_addr = proxy_client_side.local_addr().unwrap();
    let proxy_server_side = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let real_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port);

    let c2s_seen = Arc::new(AtomicUsize::new(0));
    let s2c_seen = Arc::new(AtomicUsize::new(0));
    let client_addr_slot = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));

    let c_sock = proxy_client_side.clone();
    let s_sock = proxy_server_side.clone();
    let c2s = c2s_seen.clone();
    let slot_w = client_addr_slot.clone();
    let t1 = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = c_sock.recv_from(&mut buf).await {
            *slot_w.write().await = Some(from);
            let idx = c2s.fetch_add(1, Ordering::SeqCst);
            if idx < 2 {
                continue;
            }
            let _ = s_sock.send_to(&buf[..n], real_server).await;
        }
    });

    let c_sock = proxy_client_side.clone();
    let s_sock = proxy_server_side.clone();
    let s2c = s2c_seen.clone();
    let slot_r = client_addr_slot.clone();
    let t2 = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, _from)) = s_sock.recv_from(&mut buf).await {
            let idx = s2c.fetch_add(1, Ordering::SeqCst);
            if idx < 1 {
                continue;
            }
            if let Some(target) = *slot_r.read().await {
                let _ = c_sock.send_to(&buf[..n], target).await;
            }
        }
    });

    let mut cfg = MoshConfig::new(proxy_addr, server.key.clone(), 80, 24);
    cfg.handshake_timeout = Duration::from_secs(6);
    let mut session = MoshSession::connect(cfg)
        .await
        .expect("should recover from initial packet loss via SSP retransmission");

    session.write(b"echo LOSS_RECOVERED_OK\n").unwrap();
    collect_until(&mut session, "LOSS_RECOVERED_OK", Duration::from_secs(5)).await;
    session.close();

    t1.abort();
    t2.abort();
}

/// Feeds what `session` puts out to `screen` until nothing came for `quiet`.
async fn draw(session: &mut MoshSession, screen: &mut vt100::Parser, quiet: Duration) -> Vec<u8> {
    let mut all = Vec::new();
    while let Ok(Some(event)) = tokio::time::timeout(quiet, session.next_event()).await {
        if let MoshEvent::Output(bytes) = event {
            screen.process(&bytes);
            all.extend_from_slice(&bytes);
        }
    }
    all
}

fn terminal() -> vt100::Parser {
    vt100::Parser::new(24.try_into().unwrap(), 80.try_into().unwrap(), 1000)
}

/// The server bases a small update on the last state it knows the client has,
/// which after a key is not the one on screen: its acknowledgement is still due.
#[tokio::test]
async fn interop_a_key_repaints_nothing() {
    let Some(server) = spawn_mosh_server_running(&["sh", "-c", "seq 1 60; cat"]) else {
        return;
    };
    let cfg = MoshConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port),
        server.key.clone(),
        80,
        24,
    );
    let mut session = MoshSession::connect(cfg).await.unwrap();
    let mut screen = terminal();
    draw(&mut session, &mut screen, Duration::from_millis(500)).await;
    let before = screen.screen().contents();

    let mut repainted = Vec::new();
    for (typed, key) in "hello".chars().enumerate() {
        session.write(key.to_string()).unwrap();
        let output = draw(&mut session, &mut screen, Duration::from_millis(400)).await;
        if output.len() > 40 {
            repainted.push((typed, output.len()));
        }
    }
    assert_eq!(repainted, []);
    assert_eq!(
        screen.screen().contents().trim_end(),
        format!("{before}\nhello")
    );
    session.close();
}

/// Output in small pieces, close enough together for the server to base some on
/// a state that is no longer on screen, ends as the same screen.
#[tokio::test]
async fn interop_small_updates_end_as_the_program_wrote_them() {
    const SCRIPT: &str = r#"
        i=0
        while [ $i -lt 60 ]; do
            i=$((i + 1))
            printf '\033[3%dmline %d\033[0m \033[1;44mwide 你好\033[0m\n' $((i % 8)) $i
            sleep 0.0$((i % 7 + 1))
            printf 'progress %d%%\r' $i
            sleep 0.0$((i % 5 + 2))
        done
        printf '\033[5;10Hhere\033[K\033[20;1H\033[2Mdone'
    "#;
    let wait = format!("{SCRIPT}\nsleep 5");
    let Some(server) = spawn_mosh_server_running(&["sh", "-c", &wait]) else {
        return;
    };
    let cfg = MoshConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port),
        server.key.clone(),
        80,
        24,
    );
    let mut session = MoshSession::connect(cfg).await.unwrap();
    let mut screen = terminal();
    draw(&mut session, &mut screen, Duration::from_millis(1000)).await;

    let wrote = Command::new("sh")
        .args(["-c", SCRIPT])
        .output()
        .unwrap()
        .stdout;
    let mut expected = terminal();
    // As the line discipline of the server's terminal does.
    expected.process(
        String::from_utf8(wrote)
            .unwrap()
            .replace('\n', "\r\n")
            .as_bytes(),
    );
    assert_eq!(
        screen.screen().contents_formatted(),
        expected.screen().contents_formatted(),
        "{}",
        screen.screen().contents(),
    );
    session.close();
}
