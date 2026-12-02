use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tracing::{debug, warn};

use crate::crypto::SessionKey;
use crate::error::{MoshError, Result};
use crate::predict::{PredictionEngine, PredictionMode, PredictionOverlay, TerminalCursorState};
use crate::ssp::{LinkStatus, MAX_UNACKED_INPUT_BYTES, SspEngine, SspIncoming};

const COMMAND_CHANNEL_CAPACITY: usize = 1024;
const EVENT_CHANNEL_CAPACITY: usize = 1024;
const SHUTDOWN_GRACE_MS: u64 = 1500;

/// Configuration for establishing an asynchronous Mosh UDP session.
#[derive(Debug, Clone)]
pub struct MoshConfig {
    /// Target `mosh-server` UDP socket address (IP from the SSH session + port from `MOSH CONNECT`).
    pub server_addr: SocketAddr,
    /// Session key parsed from `MOSH CONNECT`.
    pub key: SessionKey,
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Local echo prediction mode.
    pub prediction_mode: PredictionMode,
    /// Maximum time to wait for the first authenticated UDP response from `mosh-server`.
    pub handshake_timeout: Duration,
}

impl MoshConfig {
    pub fn new(server_addr: SocketAddr, key: SessionKey, cols: u16, rows: u16) -> Self {
        Self {
            server_addr,
            key,
            cols: cols.max(1),
            rows: rows.max(1),
            prediction_mode: PredictionMode::Adaptive,
            handshake_timeout: Duration::from_secs(5),
        }
    }
}

/// Reason a [`MoshSession`] terminated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// Client requested graceful shutdown.
    LocalClose,
    /// Remote shell / `mosh-server` exited gracefully.
    RemoteExit,
    /// Unrecoverable transport or protocol error.
    Error(String),
}

/// Events emitted from the background Mosh transport loop to the terminal UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoshEvent {
    /// Authoritative VT output bytes from `mosh-server`.
    Output(Vec<u8>),
    /// Terminal dimensions confirmed or updated by the server.
    Resize { cols: u16, rows: u16 },
    /// Updated speculative local echo overlay to render above the terminal.
    Prediction(PredictionOverlay),
    /// Periodic or changed link health snapshot (RTT, last contact duration).
    Status(LinkStatus),
    /// Session terminated.
    Closed(CloseReason),
}

enum Command {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    SyncCursor(TerminalCursorState),
    SetPredictionMode(PredictionMode),
    Rebind,
}

/// Shared atomic byte budget mirroring `SspEngine`'s 1 MiB unacknowledged input cap so
/// synchronous `MoshWriter::write` calls immediately observe backpressure instead of silently
/// dropping input in the background task.
#[derive(Default)]
struct UnackedBudget {
    used: AtomicUsize,
}

impl UnackedBudget {
    fn try_reserve(&self, bytes: usize) -> bool {
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > MAX_UNACKED_INPUT_BYTES {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(bytes);
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Handle to an active Mosh session with async I/O and UDP roaming support.
pub struct MoshSession {
    cmd_tx: mpsc::Sender<Command>,
    close_notify: Arc<Notify>,
    event_rx: mpsc::Receiver<MoshEvent>,
    local_addr: Arc<RwLock<SocketAddr>>,
    unacked_budget: Arc<UnackedBudget>,
}

impl MoshSession {
    /// Connects to `mosh-server` over UDP and waits until the first authenticated packet arrives.
    pub async fn connect(config: MoshConfig) -> Result<Self> {
        let mut socket = bind_socket_for(config.server_addr).await?;
        let local_addr = Arc::new(RwLock::new(socket.local_addr()?));

        let mut engine = SspEngine::new(&config.key);
        let mut predictor = PredictionEngine::new(config.prediction_mode, config.cols, config.rows);
        let origin = Instant::now();

        // Mosh requires an initial resize instruction so `mosh-server` initializes the PTY
        // and begins transmitting screen state.
        engine.queue_resize(config.cols, config.rows)?;

        let mut initial_events = Vec::new();
        let handshake_deadline = tokio::time::Instant::now() + config.handshake_timeout;
        let mut recv_buf = vec![0u8; 65_536];

        loop {
            if tokio::time::Instant::now() >= handshake_deadline {
                return Err(MoshError::HandshakeTimeout);
            }

            let now_ms = elapsed_ms(origin);
            let outgoing = engine.poll_transmit(now_ms)?;
            if !outgoing.is_empty()
                && let Err(err) =
                    send_batch(&mut socket, &local_addr, config.server_addr, &outgoing).await
            {
                if !is_roam_error(&err) {
                    return Err(MoshError::Io(err));
                }
                debug!("transient UDP send error during handshake (will retry): {err}");
            }

            if engine.is_connected() {
                break;
            }

            let next_ms = engine.next_deadline_ms(now_ms);
            let wait = Duration::from_millis(next_ms.saturating_sub(now_ms).max(1));
            let sleep_until = (tokio::time::Instant::now() + wait).min(handshake_deadline);

            tokio::select! {
                recv = socket.recv_from(&mut recv_buf) => {
                    match recv {
                        Ok((n, from)) => {
                            if from != config.server_addr {
                                continue;
                            }
                            let recv_now = elapsed_ms(origin);
                            match engine.handle_datagram(&recv_buf[..n], recv_now) {
                                Ok(items) => {
                                    let mut remote_shutdown = false;
                                    for item in items {
                                        if matches!(item, SspIncoming::RemoteShutdown) {
                                            remote_shutdown = true;
                                        } else {
                                            apply_incoming(item, &mut predictor, &mut initial_events);
                                        }
                                    }
                                    if remote_shutdown {
                                        let _ = send_all(&mut socket, &local_addr, config.server_addr, &mut engine, recv_now).await;
                                        return Err(MoshError::SessionClosed);
                                    }
                                    if engine.is_connected() {
                                        engine.force_sync();
                                        let _ = send_all(&mut socket, &local_addr, config.server_addr, &mut engine, recv_now).await;
                                        break;
                                    }
                                }
                                Err(err) => {
                                    debug!("ignoring invalid datagram during handshake: {err}");
                                }
                            }
                        }
                        Err(err) => {
                            if is_ignorable_udp_recv_error(&err) {
                                continue;
                            }
                            if is_roam_error(&err) {
                                if let Ok(new_sock) = bind_and_record(config.server_addr, &local_addr).await {
                                    socket = new_sock;
                                    engine.force_sync();
                                }
                            } else {
                                return Err(MoshError::Io(err));
                            }
                        }
                    }
                }
                _ = tokio::time::sleep_until(sleep_until) => {
                    if tokio::time::Instant::now() >= handshake_deadline {
                        return Err(MoshError::HandshakeTimeout);
                    }
                }
            }
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let close_notify = Arc::new(Notify::new());
        let unacked_budget = Arc::new(UnackedBudget::default());

        for ev in initial_events {
            let _ = event_tx.try_send(ev);
        }
        let _ = event_tx.try_send(MoshEvent::Status(engine.link_status(elapsed_ms(origin))));

        let server_addr = config.server_addr;
        let local_addr_task = local_addr.clone();
        let close_notify_task = close_notify.clone();
        let unacked_budget_task = unacked_budget.clone();
        tokio::spawn(async move {
            run_loop(
                socket,
                local_addr_task,
                server_addr,
                origin,
                engine,
                predictor,
                cmd_rx,
                close_notify_task,
                unacked_budget_task,
                event_tx,
            )
            .await;
        });

        Ok(Self {
            cmd_tx,
            close_notify,
            event_rx,
            local_addr,
            unacked_budget,
        })
    }

    /// Returns the currently bound local UDP socket address (updates after `rebind`).
    pub fn local_addr(&self) -> SocketAddr {
        *self.local_addr.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Sends raw user input bytes (UTF-8 characters, control keys, escape sequences).
    ///
    /// Returns [`MoshError::SendBufferFull`] if queueing `bytes` would exceed the 1 MiB
    /// unacknowledged input limit or the command channel capacity.
    pub fn write(&self, bytes: impl Into<Vec<u8>>) -> Result<()> {
        write_with_budget(&self.cmd_tx, &self.unacked_budget, bytes.into())
    }

    /// Sends a terminal viewport resize.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::Resize { cols, rows })
    }

    /// Updates the authoritative terminal cursor/alt-screen state for local prediction alignment.
    pub fn sync_cursor(&self, cursor: TerminalCursorState) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::SyncCursor(cursor))
    }

    /// Changes the local echo prediction policy at runtime.
    pub fn set_prediction_mode(&self, mode: PredictionMode) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::SetPredictionMode(mode))
    }

    /// Rebinds the underlying UDP socket and sends an immediate state sync packet.
    ///
    /// Call this when mobile OS network interfaces change (e.g. Wi-Fi to cellular) or on resume.
    pub fn rebind(&self) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::Rebind)
    }

    /// Requests graceful shutdown (never dropped even under command backpressure).
    pub fn close(&self) {
        self.close_notify.notify_one();
    }

    /// Receives the next session event (`None` once the background task has exited).
    pub async fn next_event(&mut self) -> Option<MoshEvent> {
        self.event_rx.recv().await
    }

    /// Splits the handle into a command sender handle and event receiver stream.
    pub fn split(self) -> (MoshWriter, mpsc::Receiver<MoshEvent>) {
        (
            MoshWriter {
                cmd_tx: self.cmd_tx,
                close_notify: self.close_notify,
                local_addr: self.local_addr,
                unacked_budget: self.unacked_budget,
            },
            self.event_rx,
        )
    }
}

/// Cloneable write/control handle produced by [`MoshSession::split`].
#[derive(Clone)]
pub struct MoshWriter {
    cmd_tx: mpsc::Sender<Command>,
    close_notify: Arc<Notify>,
    local_addr: Arc<RwLock<SocketAddr>>,
    unacked_budget: Arc<UnackedBudget>,
}

impl MoshWriter {
    pub fn local_addr(&self) -> SocketAddr {
        *self.local_addr.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn write(&self, bytes: impl Into<Vec<u8>>) -> Result<()> {
        write_with_budget(&self.cmd_tx, &self.unacked_budget, bytes.into())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::Resize { cols, rows })
    }

    pub fn sync_cursor(&self, cursor: TerminalCursorState) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::SyncCursor(cursor))
    }

    pub fn set_prediction_mode(&self, mode: PredictionMode) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::SetPredictionMode(mode))
    }

    pub fn rebind(&self) -> Result<()> {
        send_cmd(&self.cmd_tx, Command::Rebind)
    }

    pub fn close(&self) {
        self.close_notify.notify_one();
    }
}

fn write_with_budget(
    tx: &mpsc::Sender<Command>,
    budget: &UnackedBudget,
    bytes: Vec<u8>,
) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if tx.is_closed() {
        return Err(MoshError::SessionClosed);
    }
    let len = bytes.len();
    if !budget.try_reserve(len) {
        return Err(MoshError::SendBufferFull);
    }
    if let Err(err) = send_cmd(tx, Command::Write(bytes)) {
        budget.release(len);
        return Err(err);
    }
    Ok(())
}

fn send_cmd(tx: &mpsc::Sender<Command>, cmd: Command) -> Result<()> {
    match tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => Err(MoshError::SendBufferFull),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(MoshError::SessionClosed),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_loop(
    mut socket: UdpSocket,
    local_addr: Arc<RwLock<SocketAddr>>,
    server_addr: SocketAddr,
    origin: Instant,
    mut engine: SspEngine,
    mut predictor: PredictionEngine,
    mut cmd_rx: mpsc::Receiver<Command>,
    close_notify: Arc<Notify>,
    unacked_budget: Arc<UnackedBudget>,
    event_tx: mpsc::Sender<MoshEvent>,
) {
    let mut recv_buf = vec![0u8; 65_536];
    let mut last_overlay = PredictionOverlay::default();
    let mut last_status_sent_ms = elapsed_ms(origin);
    let mut shutting_down_since: Option<u64> = None;

    let close_reason = loop {
        // Exit promptly if the UI/consumer dropped the event receiver to avoid orphan tasks.
        if event_tx.is_closed() {
            engine.begin_shutdown();
            let _ = send_all(
                &mut socket,
                &local_addr,
                server_addr,
                &mut engine,
                elapsed_ms(origin),
            )
            .await;
            break CloseReason::LocalClose;
        }

        let now_ms = elapsed_ms(origin);

        // Emit prediction overlay changes (best-effort snapshot; coalesced on backpressure).
        let overlay = predictor.overlay(now_ms, engine.srtt_ms());
        if overlay != last_overlay {
            match event_tx.try_send(MoshEvent::Prediction(overlay.clone())) {
                Ok(()) => last_overlay = overlay,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    engine.begin_shutdown();
                    let _ =
                        send_all(&mut socket, &local_addr, server_addr, &mut engine, now_ms).await;
                    break CloseReason::LocalClose;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }

        // Emit link status periodically so UI can display contact age when disconnected.
        if now_ms.saturating_sub(last_status_sent_ms) >= 1000 {
            last_status_sent_ms = now_ms;
            if let Err(mpsc::error::TrySendError::Closed(_)) =
                event_tx.try_send(MoshEvent::Status(engine.link_status(now_ms)))
            {
                engine.begin_shutdown();
                let _ = send_all(&mut socket, &local_addr, server_addr, &mut engine, now_ms).await;
                break CloseReason::LocalClose;
            }
        }

        match engine.poll_transmit(now_ms) {
            Ok(datagrams) => {
                if !datagrams.is_empty()
                    && let Err(err) =
                        send_batch(&mut socket, &local_addr, server_addr, &datagrams).await
                {
                    warn!("UDP transmit error (will retry on next tick): {err}");
                }
            }
            Err(err) => break CloseReason::Error(err.to_string()),
        }

        if let Some(started) = shutting_down_since
            && now_ms.saturating_sub(started) >= SHUTDOWN_GRACE_MS
        {
            break CloseReason::LocalClose;
        }

        let next_ssp = engine.next_deadline_ms(now_ms);
        let ui_interval = if !last_overlay.is_empty() || predictor.has_pending() {
            50
        } else {
            1000
        };
        let mut next_wake = next_ssp.min(now_ms.saturating_add(ui_interval));
        if let Some(started) = shutting_down_since {
            next_wake = next_wake.min(started.saturating_add(SHUTDOWN_GRACE_MS));
        }
        let wait = Duration::from_millis(next_wake.saturating_sub(now_ms).max(1));

        tokio::select! {
            _ = close_notify.notified(), if shutting_down_since.is_none() => {
                engine.begin_shutdown();
                shutting_down_since = Some(elapsed_ms(origin));
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    engine.begin_shutdown();
                    let _ = send_all(&mut socket, &local_addr, server_addr, &mut engine, elapsed_ms(origin)).await;
                    break CloseReason::LocalClose;
                };
                let cmd_now = elapsed_ms(origin);
                match cmd {
                    Command::Write(bytes) => {
                        let len = bytes.len();
                        match engine.queue_keystroke(bytes.clone()) {
                            Ok(Some(state_num)) => {
                                predictor.on_user_input(state_num, &bytes, cmd_now)
                            }
                            Ok(None) => {
                                unacked_budget.release(len);
                            }
                            Err(err) => {
                                unacked_budget.release(len);
                                break CloseReason::Error(err.to_string());
                            }
                        }
                    }
                    Command::Resize { cols, rows } => {
                        if let Ok(Some(_)) = engine.queue_resize(cols, rows) {
                            predictor.on_resize(cols, rows);
                        }
                    }
                    Command::SyncCursor(cursor) => {
                        predictor.sync_terminal(cursor);
                    }
                    Command::SetPredictionMode(mode) => {
                        predictor.set_mode(mode);
                    }
                    Command::Rebind => {
                        if let Ok(new_sock) = bind_and_record(server_addr, &local_addr).await {
                            socket = new_sock;
                            engine.force_sync();
                        }
                    }
                }
            }
            recv = socket.recv_from(&mut recv_buf) => {
                match recv {
                    Ok((n, from)) => {
                        if from != server_addr {
                            continue;
                        }
                        let recv_now = elapsed_ms(origin);
                        let unacked_before = engine.unacked_bytes();
                        match engine.handle_datagram(&recv_buf[..n], recv_now) {
                            Ok(items) => {
                                let freed = unacked_before.saturating_sub(engine.unacked_bytes());
                                unacked_budget.release(freed);
                                let mut emitted = Vec::new();
                                let mut remote_exit = false;
                                let mut shutdown_acked = false;
                                for item in items {
                                    match item {
                                        SspIncoming::RemoteShutdown => remote_exit = true,
                                        SspIncoming::ShutdownAcked => shutdown_acked = true,
                                        other => apply_incoming(other, &mut predictor, &mut emitted),
                                    }
                                }
                                let mut consumer_gone = false;
                                for ev in emitted {
                                    if event_tx.send(ev).await.is_err() {
                                        consumer_gone = true;
                                        break;
                                    }
                                }
                                if consumer_gone {
                                    engine.begin_shutdown();
                                    let _ = send_all(&mut socket, &local_addr, server_addr, &mut engine, recv_now).await;
                                    break CloseReason::LocalClose;
                                }
                                if shutdown_acked {
                                    break CloseReason::LocalClose;
                                }
                                if remote_exit {
                                    let _ = send_all(&mut socket, &local_addr, server_addr, &mut engine, recv_now).await;
                                    break CloseReason::RemoteExit;
                                }
                            }
                            Err(err) => {
                                debug!("ignoring invalid datagram: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        if is_ignorable_udp_recv_error(&err) {
                            continue;
                        }
                        if is_roam_error(&err) {
                            if let Ok(new_sock) = bind_and_record(server_addr, &local_addr).await {
                                socket = new_sock;
                                engine.force_sync();
                            }
                        } else {
                            warn!("UDP recv error: {err}");
                        }
                    }
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    };

    if !last_overlay.is_empty() {
        let _ = event_tx.try_send(MoshEvent::Prediction(PredictionOverlay::default()));
    }
    let _ = event_tx.send(MoshEvent::Closed(close_reason)).await;
}

fn apply_incoming(item: SspIncoming, predictor: &mut PredictionEngine, out: &mut Vec<MoshEvent>) {
    match item {
        SspIncoming::HostBytes(bytes) => {
            predictor.on_host_bytes(&bytes);
            out.push(MoshEvent::Output(bytes));
        }
        SspIncoming::Resize { cols, rows } => {
            predictor.on_resize(cols, rows);
            out.push(MoshEvent::Resize { cols, rows });
        }
        SspIncoming::EchoAck(num) => {
            predictor.on_echo_ack(num);
        }
        SspIncoming::RemoteShutdown | SspIncoming::ShutdownAcked => {}
    }
}

async fn send_all(
    socket: &mut UdpSocket,
    local_addr: &Arc<RwLock<SocketAddr>>,
    server_addr: SocketAddr,
    engine: &mut SspEngine,
    now_ms: u64,
) -> Result<()> {
    let datagrams = engine.poll_transmit(now_ms)?;
    if datagrams.is_empty() {
        return Ok(());
    }
    send_batch(socket, local_addr, server_addr, &datagrams)
        .await
        .map_err(MoshError::Io)
}

/// Sends a batch of fragments, rebinding at most once if a roam/network-interface error occurs.
async fn send_batch(
    socket: &mut UdpSocket,
    local_addr: &Arc<RwLock<SocketAddr>>,
    server_addr: SocketAddr,
    datagrams: &[Vec<u8>],
) -> std::io::Result<()> {
    let mut rebound = false;
    for datagram in datagrams {
        match socket.send_to(datagram, server_addr).await {
            Ok(_) => {}
            Err(err) if is_roam_error(&err) && !rebound => {
                rebound = true;
                *socket = bind_and_record(server_addr, local_addr).await?;
                socket.send_to(datagram, server_addr).await?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn bind_and_record(
    server_addr: SocketAddr,
    local_addr: &Arc<RwLock<SocketAddr>>,
) -> std::io::Result<UdpSocket> {
    let socket = bind_socket_for(server_addr).await?;
    let bound = socket.local_addr()?;
    if let Ok(mut guard) = local_addr.write() {
        *guard = bound;
    }
    Ok(socket)
}

async fn bind_socket_for(server_addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind_addr = match server_addr.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    UdpSocket::bind(bind_addr).await
}

fn is_ignorable_udp_recv_error(err: &std::io::Error) -> bool {
    // On Windows, an unconnected UDP socket receiving ICMP Port Unreachable reports
    // WSAECONNRESET (ErrorKind::ConnectionReset) on the next recv_from call.
    #[cfg(target_os = "windows")]
    if err.kind() == ErrorKind::ConnectionReset || err.raw_os_error() == Some(10054) {
        return true;
    }
    let _ = err;
    false
}

fn is_roam_error(err: &std::io::Error) -> bool {
    let by_kind = matches!(
        err.kind(),
        ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
    );
    #[cfg(target_os = "windows")]
    {
        by_kind
            || matches!(
                err.raw_os_error(),
                Some(10049 | 10050 | 10051 | 10052 | 10065)
            )
    }
    #[cfg(not(target_os = "windows"))]
    {
        by_kind
    }
}

#[inline]
fn elapsed_ms(origin: Instant) -> u64 {
    origin.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_times_out_when_udp_unreachable() {
        // Bind an unused local port and never reply on it; runs on all OSes including Windows CI.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = blackhole.local_addr().unwrap();
        let key = SessionKey::from_bytes([0x55; 16]);
        let mut cfg = MoshConfig::new(addr, key, 80, 24);
        cfg.handshake_timeout = Duration::from_millis(300);

        let err = MoshSession::connect(cfg)
            .await
            .err()
            .expect("expected timeout error");
        assert!(matches!(err, MoshError::HandshakeTimeout));
    }

    #[tokio::test]
    async fn write_propagates_send_buffer_full_across_chunks_and_recovers_on_ack() {
        use crate::crypto::{Direction, NO_TIMESTAMP, PacketCodec, timestamp16};
        use crate::fragment::{Fragment, FragmentAssembler, Fragmenter};
        use crate::proto::{
            PROTOCOL_VERSION, TransportInstruction, compress_instruction, decompress_instruction,
        };

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let key = SessionKey::from_bytes([0x77; 16]);
        let server_key = key.clone();

        let server_task = tokio::spawn(async move {
            let mut server_codec =
                PacketCodec::new(&server_key, Direction::ToClient, Direction::ToServer);
            let mut frag = Fragmenter::default();
            let mut asm = FragmentAssembler::new();
            let mut buf = vec![0u8; 65_536];

            // Answer initial client handshake with state 1 so `MoshSession::connect` succeeds,
            // then stay silent while the client fills the 1 MiB unacked budget.
            let (n, client_addr) = server_sock.recv_from(&mut buf).await.unwrap();
            let pkt = server_codec.open(&buf[..n]).unwrap();
            let _ = asm.push(Fragment::decode(&pkt.payload).unwrap());
            let reply = TransportInstruction {
                protocol_version: Some(PROTOCOL_VERSION),
                old_num: Some(0),
                new_num: Some(1),
                ack_num: Some(1),
                throwaway_num: Some(0),
                diff: Some(Vec::new()),
                chaff: None,
            };
            let reply_frags = frag.split(&compress_instruction(&reply).unwrap()).unwrap();
            let wire = server_codec
                .seal(
                    timestamp16(10),
                    NO_TIMESTAMP,
                    &reply_frags[0].encode().unwrap(),
                )
                .unwrap();
            server_sock.send_to(&wire, client_addr).await.unwrap();

            // Wait until client sends keystroke state and ACK it so budget frees up.
            let mut highest_seen = 1u64;
            while let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(800), server_sock.recv_from(&mut buf))
                    .await
            {
                let pkt = server_codec.open(&buf[..n]).unwrap();
                if let Ok(Some(comp)) = asm.push(Fragment::decode(&pkt.payload).unwrap())
                    && let Ok(inst) = decompress_instruction(&comp)
                    && let Some(new_num) = inst.new_num
                    && new_num > highest_seen
                    && new_num != u64::MAX
                {
                    highest_seen = new_num;
                    let ack = TransportInstruction {
                        protocol_version: Some(PROTOCOL_VERSION),
                        old_num: Some(1),
                        new_num: Some(1),
                        ack_num: Some(highest_seen),
                        throwaway_num: Some(0),
                        diff: Some(Vec::new()),
                        chaff: None,
                    };
                    let ack_frags = frag.split(&compress_instruction(&ack).unwrap()).unwrap();
                    let wire = server_codec
                        .seal(
                            timestamp16(50),
                            NO_TIMESTAMP,
                            &ack_frags[0].encode().unwrap(),
                        )
                        .unwrap();
                    let _ = server_sock.send_to(&wire, from).await;
                    break;
                }
            }
        });

        let cfg = MoshConfig::new(server_addr, key, 80, 24);
        let session = MoshSession::connect(cfg).await.unwrap();
        let (writer, _rx) = session.split();

        // Fill the entire 1 MiB budget in chunks; the very next byte must fail synchronously.
        let half = MAX_UNACKED_INPUT_BYTES / 2;
        writer.write(vec![b'x'; half]).unwrap();
        writer
            .write(vec![b'y'; MAX_UNACKED_INPUT_BYTES - half])
            .unwrap();
        let err = writer.write(b"z".to_vec()).unwrap_err();
        assert!(matches!(err, MoshError::SendBufferFull));

        // Once the server acknowledges the queued state, writing succeeds again.
        server_task.await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if writer.write(b"ok".to_vec()).is_ok() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected unacked budget to recover after server ACK"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        writer.close();
    }
}
