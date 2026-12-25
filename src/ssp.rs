use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU16;

use prost::Message;

use crate::crypto::{NO_TIMESTAMP, Packet, PacketCodec, SessionKey, timestamp_diff, timestamp16};
use crate::display::Display;
use crate::error::{MoshError, Result};
use crate::fragment::{Fragment, FragmentAssembler, Fragmenter};
use crate::proto::{
    HostMessage, PROTOCOL_VERSION, TransportInstruction, UserInstruction, UserMessage,
    compress_instruction, decompress_instruction,
};

/// Special SSP state number signaling graceful shutdown on both peers.
pub const SHUTDOWN_STATE_NUM: u64 = u64::MAX;

const INITIAL_SRTT_MS: f64 = 1000.0;
const INITIAL_RTTVAR_MS: f64 = 500.0;
const MIN_RTO_MS: u64 = 50;
const MAX_RTO_MS: u64 = 1000;
const DELAYED_ACK_MS: u64 = 100;
const HEARTBEAT_INTERVAL_MS: u64 = 3000;
const MAX_SENT_STATES: usize = 4096;
/// Upper bound on total unacknowledged input bytes retained in `sent_states` + `pending_instructions`.
pub const MAX_UNACKED_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum number of applied remote states retained for diff baseline lookup.
const MAX_REMOTE_STATES: usize = 64;

/// Link health snapshot derived from SSP RTT and contact timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStatus {
    /// True once at least one authenticated packet has been received from `mosh-server`.
    pub connected: bool,
    /// Smoothed round-trip time in milliseconds, if measured.
    pub srtt_ms: Option<u32>,
    /// Elapsed milliseconds since the last authenticated packet from the server.
    pub last_contact_ms: u64,
}

/// Decoded events emitted by [`SspEngine::handle_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SspIncoming {
    /// Server terminal output bytes (VT control sequences / text).
    HostBytes(Vec<u8>),
    /// Server reported a terminal resize.
    Resize { cols: u16, rows: u16 },
    /// Server confirmed user input state up to `state_num` has been echoed.
    EchoAck(u64),
    /// Server initiated graceful shutdown (`new_num == u64::MAX`).
    RemoteShutdown,
    /// Server acknowledged our graceful shutdown.
    ShutdownAcked,
}

#[derive(Debug, Clone)]
struct SentState {
    state_num: u64,
    instructions: Vec<UserInstruction>,
    payload_bytes: usize,
}

#[derive(Clone, Default)]
struct RemoteState {
    display: Display,
    echo_ack_num: u64,
}

/// Pure, I/O-free State Synchronization Protocol (SSP) client engine.
pub struct SspEngine {
    codec: PacketCodec,
    fragmenter: Fragmenter,
    assembler: FragmentAssembler,

    /// Monotonically increasing client state number (`0` is initial empty state).
    local_state_num: u64,
    /// Unacknowledged client states (`state_num > assumed_receiver_state`).
    sent_states: VecDeque<SentState>,
    /// Tracked unacknowledged payload bytes across `sent_states` + `pending_instructions`.
    unacked_bytes: usize,
    /// Buffered user instructions waiting to be committed into the next state.
    pending_instructions: Vec<UserInstruction>,
    pending_bytes: usize,
    /// Highest client state number confirmed by the server's `ack_num`.
    assumed_receiver_state: u64,
    /// Highest server state number applied by the client.
    remote_state_num: u64,
    /// Applied remote states keyed by server state number for strict `old_num` diff application.
    remote_states: BTreeMap<u64, RemoteState>,
    /// Highest server-confirmed echo state number.
    echo_ack_num: u64,

    /// Whether the client has initiated graceful shutdown.
    shutting_down: bool,
    /// Whether the server has initiated graceful shutdown.
    remote_shutdown: bool,
    /// Whether at least one valid server packet has been processed.
    ever_received: bool,

    /// Timing & RTT state (all timestamps in caller-provided monotonic milliseconds).
    last_sent_ms: Option<u64>,
    last_recv_ms: Option<u64>,
    last_remote_ts: Option<u16>,
    last_remote_ts_recv_ms: Option<u64>,
    ack_due_ms: Option<u64>,
    dirty: bool,

    rtt_initialized: bool,
    srtt_ms: f64,
    rttvar_ms: f64,
}

impl SspEngine {
    pub fn new(key: &SessionKey) -> Self {
        let mut remote_states = BTreeMap::new();
        remote_states.insert(0, RemoteState::default());
        Self {
            codec: PacketCodec::new_client(key),
            fragmenter: Fragmenter::default(),
            assembler: FragmentAssembler::new(),
            local_state_num: 0,
            sent_states: VecDeque::new(),
            unacked_bytes: 0,
            pending_instructions: Vec::new(),
            pending_bytes: 0,
            assumed_receiver_state: 0,
            remote_state_num: 0,
            remote_states,
            echo_ack_num: 0,
            shutting_down: false,
            remote_shutdown: false,
            ever_received: false,
            last_sent_ms: None,
            last_recv_ms: None,
            last_remote_ts: None,
            last_remote_ts_recv_ms: None,
            ack_due_ms: None,
            dirty: false,
            rtt_initialized: false,
            srtt_ms: INITIAL_SRTT_MS,
            rttvar_ms: INITIAL_RTTVAR_MS,
        }
    }

    /// Queues user keystroke bytes and returns the target client state number they will occupy.
    ///
    /// Returns `Ok(None)` if `keys` is empty or the session is shutting down, or
    /// `Err(MoshError::SendBufferFull)` if the unacknowledged send buffer limit would be exceeded.
    pub fn queue_keystroke(&mut self, keys: Vec<u8>) -> Result<Option<u64>> {
        if self.shutting_down || keys.is_empty() {
            return Ok(None);
        }
        if self.local_state_num >= SHUTDOWN_STATE_NUM - 1 {
            return Err(MoshError::SequenceExhausted);
        }
        let add_bytes = keys.len();
        if self
            .unacked_bytes
            .checked_add(add_bytes)
            .is_none_or(|total| total > MAX_UNACKED_INPUT_BYTES)
        {
            return Err(MoshError::SendBufferFull);
        }
        self.pending_instructions
            .push(UserInstruction::keystroke(keys));
        self.pending_bytes += add_bytes;
        self.unacked_bytes += add_bytes;
        self.dirty = true;
        Ok(Some(self.local_state_num + 1))
    }

    /// Queues a terminal resize instruction and returns its target client state number.
    pub fn queue_resize(&mut self, cols: u16, rows: u16) -> Result<Option<u64>> {
        if self.shutting_down {
            return Ok(None);
        }
        if self.local_state_num >= SHUTDOWN_STATE_NUM - 1 {
            return Err(MoshError::SequenceExhausted);
        }
        let inst = UserInstruction::resize(cols.max(1), rows.max(1));
        // Coalesce consecutive pending resize instructions.
        if let Some(last) = self.pending_instructions.last_mut()
            && last.resize.is_some()
        {
            *last = inst;
        } else {
            self.pending_instructions.push(inst);
        }
        self.dirty = true;
        Ok(Some(self.local_state_num + 1))
    }

    /// Marks the session for graceful shutdown (`new_num == u64::MAX`).
    pub fn begin_shutdown(&mut self) {
        if !self.shutting_down {
            self.shutting_down = true;
            self.unacked_bytes = self.unacked_bytes.saturating_sub(self.pending_bytes);
            self.pending_bytes = 0;
            self.pending_instructions.clear();
            self.dirty = true;
        }
    }

    /// Forces an immediate transmission on the next [`Self::poll_transmit`] (e.g., after UDP rebind).
    pub fn force_sync(&mut self) {
        self.dirty = true;
    }

    pub fn is_connected(&self) -> bool {
        self.ever_received
    }

    pub fn local_state_num(&self) -> u64 {
        self.local_state_num
    }

    pub fn unacked_bytes(&self) -> usize {
        self.unacked_bytes
    }

    pub fn echo_ack_num(&self) -> u64 {
        self.echo_ack_num
    }

    pub fn srtt_ms(&self) -> Option<u32> {
        self.rtt_initialized.then_some(self.srtt_ms.round() as u32)
    }

    pub fn link_status(&self, now_ms: u64) -> LinkStatus {
        let last_contact_ms = self
            .last_recv_ms
            .map(|t| now_ms.saturating_sub(t))
            .unwrap_or(0);
        LinkStatus {
            connected: self.ever_received,
            srtt_ms: self.srtt_ms(),
            last_contact_ms,
        }
    }

    /// Computes the current retransmission timeout in milliseconds.
    pub fn rto_ms(&self) -> u64 {
        let raw = (self.srtt_ms + 4.0 * self.rttvar_ms).ceil() as u64;
        raw.clamp(MIN_RTO_MS, MAX_RTO_MS)
    }

    /// Returns the next monotonic millisecond deadline when [`Self::poll_transmit`] should run.
    pub fn next_deadline_ms(&self, now_ms: u64) -> u64 {
        if self.dirty {
            return now_ms;
        }
        let mut deadline = self
            .last_sent_ms
            .map(|t| t.saturating_add(HEARTBEAT_INTERVAL_MS))
            .unwrap_or(now_ms);

        if let Some(ack_due) = self.ack_due_ms {
            deadline = deadline.min(ack_due);
        }

        let has_unacked = self.shutting_down || self.assumed_receiver_state < self.local_state_num;
        if has_unacked {
            let rto_due = self
                .last_sent_ms
                .map(|t| t.saturating_add(self.rto_ms()))
                .unwrap_or(now_ms);
            deadline = deadline.min(rto_due);
        }
        deadline
    }

    /// Produces encrypted UDP datagrams ready to be transmitted at `now_ms`.
    pub fn poll_transmit(&mut self, now_ms: u64) -> Result<Vec<Vec<u8>>> {
        if !self.pending_instructions.is_empty() && !self.shutting_down {
            if self.local_state_num >= SHUTDOWN_STATE_NUM - 1 {
                return Err(MoshError::SequenceExhausted);
            }
            let instructions = std::mem::take(&mut self.pending_instructions);
            let payload_bytes = std::mem::take(&mut self.pending_bytes);
            self.local_state_num += 1;
            self.sent_states.push_back(SentState {
                state_num: self.local_state_num,
                instructions,
                payload_bytes,
            });
            self.compact_sent_states();
            self.dirty = true;
        }

        let has_unacked = self.shutting_down || self.assumed_receiver_state < self.local_state_num;
        let rto_elapsed = self
            .last_sent_ms
            .map(|t| now_ms.saturating_sub(t) >= self.rto_ms())
            .unwrap_or(true);
        let heartbeat_elapsed = self
            .last_sent_ms
            .map(|t| now_ms.saturating_sub(t) >= HEARTBEAT_INTERVAL_MS)
            .unwrap_or(true);
        let ack_due = self.ack_due_ms.map(|due| now_ms >= due).unwrap_or(false);

        if !self.dirty && !ack_due && !(has_unacked && rto_elapsed) && !heartbeat_elapsed {
            return Ok(Vec::new());
        }

        let instruction = self.build_instruction();
        let compressed = compress_instruction(&instruction)?;
        let fragments = self.fragmenter.split(&compressed)?;

        let ts = timestamp16(now_ms);
        let ts_reply = self.compute_timestamp_reply(now_ms);

        let mut datagrams = Vec::with_capacity(fragments.len());
        for frag in fragments {
            let wire_frag = frag.encode()?;
            let datagram = self.codec.seal(ts, ts_reply, &wire_frag)?;
            datagrams.push(datagram);
        }

        self.last_sent_ms = Some(now_ms);
        self.ack_due_ms = None;
        self.dirty = false;
        Ok(datagrams)
    }

    /// Processes a single incoming UDP datagram from `mosh-server`.
    pub fn handle_datagram(&mut self, datagram: &[u8], now_ms: u64) -> Result<Vec<SspIncoming>> {
        let packet = self.codec.open(datagram)?;
        self.update_timing(&packet, now_ms);
        self.ever_received = true;

        let fragment = Fragment::decode(&packet.payload)?;
        let Some(compressed) = self.assembler.push(fragment)? else {
            return Ok(Vec::new());
        };

        let inst = decompress_instruction(&compressed)?;
        if let Some(version) = inst.protocol_version
            && version != PROTOCOL_VERSION
        {
            return Err(MoshError::UnsupportedProtocolVersion(version));
        }

        let mut events = Vec::new();

        if let Some(ack) = inst.ack_num {
            if ack == SHUTDOWN_STATE_NUM && self.shutting_down {
                events.push(SspIncoming::ShutdownAcked);
            } else if ack > self.assumed_receiver_state
                && ack <= self.local_state_num
                && self
                    .sent_states
                    .front()
                    .is_none_or(|front| ack >= front.state_num)
            {
                self.assumed_receiver_state = ack;
                while let Some(front) = self.sent_states.front() {
                    if front.state_num <= ack {
                        let popped = self.sent_states.pop_front().unwrap();
                        self.unacked_bytes =
                            self.unacked_bytes.saturating_sub(popped.payload_bytes);
                    } else {
                        break;
                    }
                }
            }
        }

        let old_num = inst.old_num.unwrap_or(0);
        let new_num = inst.new_num.unwrap_or(0);

        if let Some(throwaway) = inst.throwaway_num {
            self.prune_remote_states_below(throwaway);
        }

        if new_num == SHUTDOWN_STATE_NUM {
            self.remote_state_num = SHUTDOWN_STATE_NUM;
            if !self.remote_shutdown {
                self.remote_shutdown = true;
                self.dirty = true;
                events.push(SspIncoming::RemoteShutdown);
            }
            return Ok(events);
        }

        if new_num > self.remote_state_num {
            let Some(baseline) = self.remote_states.get(&old_num).cloned() else {
                // Named baseline is unavailable: refuse to apply the diff and prompt
                // the server to rebase against our current `remote_state_num`.
                self.dirty = true;
                return Ok(events);
            };

            // The server may base a state on one it knows we have rather than on the
            // one it sent last. Its output is then not for what the terminal shows.
            let on_shown = old_num == self.remote_state_num;
            let mut next_state = baseline;

            if let Some(diff) = inst.diff
                && !diff.is_empty()
            {
                let host_msg = HostMessage::decode(diff.as_slice())?;
                for host_inst in host_msg.instruction {
                    if let Some(resize) = host_inst.resize
                        && let (Some(cols), Some(rows)) =
                            (dimension(resize.width), dimension(resize.height))
                    {
                        next_state.display.resize(cols, rows);
                        if on_shown {
                            let (cols, rows) = next_state.display.size();
                            events.push(SspIncoming::Resize { cols, rows });
                        }
                    }
                    if let Some(hb) = host_inst.host_bytes
                        && let Some(bytes) = hb.hoststring
                        && !bytes.is_empty()
                    {
                        next_state.display.draw(&bytes);
                        if on_shown {
                            events.push(SspIncoming::HostBytes(bytes));
                        }
                    }
                    if let Some(echo) = host_inst.echo_ack
                        && let Some(num) = echo.echo_ack_num
                    {
                        next_state.echo_ack_num = next_state.echo_ack_num.max(num);
                    }
                }
            }

            if !on_shown && let Some(shown) = self.remote_states.get(&self.remote_state_num) {
                let (cols, rows) = next_state.display.size();
                if (cols, rows) != shown.display.size() {
                    events.push(SspIncoming::Resize { cols, rows });
                }
                let output = next_state.display.since(&shown.display);
                if !output.is_empty() {
                    events.push(SspIncoming::HostBytes(output));
                }
            }
            if next_state.echo_ack_num > self.echo_ack_num {
                self.echo_ack_num = next_state.echo_ack_num;
                events.push(SspIncoming::EchoAck(self.echo_ack_num));
            }

            self.remote_state_num = new_num;
            self.remote_states.insert(new_num, next_state);
            self.enforce_remote_state_cap();
            self.schedule_ack(now_ms);
        } else if new_num == self.remote_state_num && new_num > 0 && old_num < new_num {
            // Server retransmitted our already-applied state, meaning our previous ACK was lost.
            self.schedule_ack(now_ms);
        }

        Ok(events)
    }

    fn prune_remote_states_below(&mut self, throwaway_num: u64) {
        let current = self.remote_state_num;
        self.remote_states
            .retain(|&state_num, _| state_num >= throwaway_num || state_num == current);
    }

    fn enforce_remote_state_cap(&mut self) {
        let current = self.remote_state_num;
        while self.remote_states.len() > MAX_REMOTE_STATES {
            let oldest_evictable = self
                .remote_states
                .keys()
                .copied()
                .find(|&state_num| state_num != current);
            let Some(key) = oldest_evictable else {
                break;
            };
            self.remote_states.remove(&key);
        }
    }

    /// Compacts oldest unacknowledged states by merging their instructions rather than dropping
    /// them, keeping `old_num == assumed_receiver_state` invariant intact so SSP never deadlocks.
    fn compact_sent_states(&mut self) {
        while self.sent_states.len() > MAX_SENT_STATES {
            let Some(mut first) = self.sent_states.pop_front() else {
                break;
            };
            let Some(second) = self.sent_states.pop_front() else {
                self.sent_states.push_front(first);
                break;
            };
            for inst in second.instructions {
                if inst.resize.is_some()
                    && let Some(last) = first.instructions.last_mut()
                    && last.resize.is_some()
                {
                    *last = inst;
                    continue;
                }
                first.instructions.push(inst);
            }
            first.state_num = second.state_num;
            first.payload_bytes += second.payload_bytes;
            self.sent_states.push_front(first);
        }
    }

    fn build_instruction(&self) -> TransportInstruction {
        let ack_num = if self.remote_shutdown {
            SHUTDOWN_STATE_NUM
        } else {
            self.remote_state_num
        };

        if self.shutting_down {
            return TransportInstruction {
                protocol_version: Some(PROTOCOL_VERSION),
                old_num: Some(self.assumed_receiver_state),
                new_num: Some(SHUTDOWN_STATE_NUM),
                ack_num: Some(ack_num),
                throwaway_num: Some(self.assumed_receiver_state),
                diff: Some(Vec::new()),
                chaff: None,
            };
        }

        // `old_num` always matches the state the server last acknowledged; compacted entries
        // preserve all instructions from `assumed_receiver_state + 1 ..= local_state_num`.
        let old_num = self.assumed_receiver_state;
        let mut instructions = Vec::new();
        for state in &self.sent_states {
            if state.state_num > old_num {
                instructions.extend(state.instructions.iter().cloned());
            }
        }

        let diff = if instructions.is_empty() {
            Vec::new()
        } else {
            UserMessage {
                instruction: instructions,
            }
            .encode_to_vec()
        };

        TransportInstruction {
            protocol_version: Some(PROTOCOL_VERSION),
            old_num: Some(old_num),
            new_num: Some(self.local_state_num),
            ack_num: Some(ack_num),
            throwaway_num: Some(old_num),
            diff: Some(diff),
            chaff: None,
        }
    }

    fn schedule_ack(&mut self, now_ms: u64) {
        let due = now_ms.saturating_add(DELAYED_ACK_MS);
        self.ack_due_ms = Some(match self.ack_due_ms {
            Some(existing) => existing.min(due),
            None => due,
        });
    }

    fn update_timing(&mut self, packet: &Packet, now_ms: u64) {
        self.last_recv_ms = Some(now_ms);
        if packet.timestamp != NO_TIMESTAMP {
            self.last_remote_ts = Some(packet.timestamp);
            self.last_remote_ts_recv_ms = Some(now_ms);
        }
        if packet.timestamp_reply != NO_TIMESTAMP {
            let now_ts = timestamp16(now_ms);
            let sample = f64::from(timestamp_diff(now_ts, packet.timestamp_reply));
            if sample <= 10_000.0 {
                if !self.rtt_initialized {
                    self.rtt_initialized = true;
                    self.srtt_ms = sample;
                    self.rttvar_ms = sample / 2.0;
                } else {
                    const ALPHA: f64 = 0.125;
                    const BETA: f64 = 0.25;
                    self.rttvar_ms =
                        (1.0 - BETA) * self.rttvar_ms + BETA * (self.srtt_ms - sample).abs();
                    self.srtt_ms = (1.0 - ALPHA) * self.srtt_ms + ALPHA * sample;
                }
            }
        }
    }

    fn compute_timestamp_reply(&self, now_ms: u64) -> u16 {
        let (Some(remote_ts), Some(recv_ms)) = (self.last_remote_ts, self.last_remote_ts_recv_ms)
        else {
            return NO_TIMESTAMP;
        };
        let dwell = now_ms.saturating_sub(recv_ms);
        if dwell >= 60_000 {
            return NO_TIMESTAMP;
        }
        timestamp16(u64::from(remote_ts) + dwell)
    }
}

fn dimension(value: Option<i32>) -> Option<NonZeroU16> {
    let value = value.filter(|&v| v > 0)?;
    NonZeroU16::new(u16::try_from(value).unwrap_or(u16::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Direction;
    use crate::proto::{EchoAck, HostBytes, HostInstruction};

    #[test]
    fn ssp_client_send_ack_and_host_bytes() {
        let key = SessionKey::from_bytes([0xAB; 16]);
        let mut engine = SspEngine::new(&key);
        let mut server_codec = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);
        let mut server_frag = Fragmenter::default();

        let state = engine.queue_resize(80, 24).unwrap();
        assert_eq!(state, Some(1));
        let wire = engine.poll_transmit(100).unwrap();
        assert_eq!(wire.len(), 1);

        let pkt = server_codec.open(&wire[0]).unwrap();
        let frag = Fragment::decode(&pkt.payload).unwrap();
        let mut asm = FragmentAssembler::new();
        let raw = asm.push(frag).unwrap().unwrap();
        let inst = decompress_instruction(&raw).unwrap();
        assert_eq!(inst.protocol_version, Some(PROTOCOL_VERSION));
        assert_eq!(inst.old_num, Some(0));
        assert_eq!(inst.new_num, Some(1));
        assert_eq!(inst.throwaway_num, Some(0));

        let host_msg = HostMessage {
            instruction: vec![
                HostInstruction {
                    host_bytes: Some(HostBytes {
                        hoststring: Some(b"$ ".to_vec()),
                    }),
                    resize: None,
                    echo_ack: None,
                },
                HostInstruction {
                    host_bytes: None,
                    resize: None,
                    echo_ack: Some(EchoAck {
                        echo_ack_num: Some(1),
                    }),
                },
            ],
        };
        let reply_inst = TransportInstruction {
            protocol_version: Some(PROTOCOL_VERSION),
            old_num: Some(0),
            new_num: Some(1),
            ack_num: Some(1),
            throwaway_num: Some(0),
            diff: Some(host_msg.encode_to_vec()),
            chaff: None,
        };
        let reply_frags = server_frag
            .split(&compress_instruction(&reply_inst).unwrap())
            .unwrap();
        let reply_wire = server_codec
            .seal(
                timestamp16(140),
                pkt.timestamp,
                &reply_frags[0].encode().unwrap(),
            )
            .unwrap();

        let events = engine.handle_datagram(&reply_wire, 160).unwrap();
        assert_eq!(
            events,
            vec![
                SspIncoming::HostBytes(b"$ ".to_vec()),
                SspIncoming::EchoAck(1),
            ]
        );
        assert_eq!(engine.srtt_ms(), Some(60));
        assert_eq!(engine.echo_ack_num(), 1);

        // Consume client's scheduled ACK (simulating that ACK being lost in transit).
        let _lost_ack = engine.poll_transmit(260).unwrap();

        // Server retransmits state 1 (`old_num=0, new_num=1`); client must schedule another ACK.
        let retransmit_frags = server_frag
            .split(&compress_instruction(&reply_inst).unwrap())
            .unwrap();
        let retransmit_wire = server_codec
            .seal(
                timestamp16(300),
                NO_TIMESTAMP,
                &retransmit_frags[0].encode().unwrap(),
            )
            .unwrap();
        let dup_events = engine.handle_datagram(&retransmit_wire, 310).unwrap();
        assert!(dup_events.is_empty());
        assert_eq!(engine.next_deadline_ms(310), 310 + DELAYED_ACK_MS);
    }

    #[test]
    fn compaction_preserves_old_num_and_instructions_without_deadlock() {
        let key = SessionKey::from_bytes([0xCD; 16]);
        let mut engine = SspEngine::new(&key);
        let mut server_codec = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);

        // Push more than MAX_SENT_STATES distinct states while disconnected.
        let total = MAX_SENT_STATES + 20;
        for i in 0..total {
            engine.queue_keystroke(vec![b'a' + (i % 26) as u8]).unwrap();
            let _ = engine.poll_transmit(i as u64).unwrap();
        }

        // Latest transmitted instruction must still base its diff on `old_num = 0` and keep all keys.
        engine.force_sync();
        let datagrams = engine.poll_transmit(10_000).unwrap();
        let mut asm = FragmentAssembler::new();
        let mut assembled = None;
        for wire in datagrams {
            let pkt = server_codec.open(&wire).unwrap();
            let frag = Fragment::decode(&pkt.payload).unwrap();
            if let Some(done) = asm.push(frag).unwrap() {
                assembled = Some(done);
            }
        }
        let inst = decompress_instruction(&assembled.unwrap()).unwrap();
        assert_eq!(inst.old_num, Some(0));
        assert_eq!(inst.throwaway_num, Some(0));
        assert_eq!(inst.new_num, Some(total as u64));
        let user = UserMessage::decode(inst.diff.unwrap().as_slice()).unwrap();
        assert_eq!(user.instruction.len(), total);

        // A delayed mid-compaction ack (e.g. ack_num = 1 while front merged state covers up to 21)
        // must NOT advance `assumed_receiver_state` into the middle of the merged entry, preventing
        // duplicate replay of already-applied instructions.
        let mut server_frag = Fragmenter::default();
        let mid_ack = TransportInstruction {
            protocol_version: Some(PROTOCOL_VERSION),
            old_num: Some(0),
            new_num: Some(1),
            ack_num: Some(1),
            throwaway_num: Some(0),
            diff: Some(Vec::new()),
            chaff: None,
        };
        let ack_frags = server_frag
            .split(&compress_instruction(&mid_ack).unwrap())
            .unwrap();
        let ack_wire = server_codec
            .seal(
                timestamp16(10_010),
                NO_TIMESTAMP,
                &ack_frags[0].encode().unwrap(),
            )
            .unwrap();
        engine.handle_datagram(&ack_wire, 10_020).unwrap();

        engine.force_sync();
        let after_mid = engine.poll_transmit(10_030).unwrap();
        let mut asm2 = FragmentAssembler::new();
        let mut assembled2 = None;
        for wire in after_mid {
            let pkt = server_codec.open(&wire).unwrap();
            let frag = Fragment::decode(&pkt.payload).unwrap();
            if let Some(done) = asm2.push(frag).unwrap() {
                assembled2 = Some(done);
            }
        }
        let inst2 = decompress_instruction(&assembled2.unwrap()).unwrap();
        assert_eq!(inst2.old_num, Some(0));
    }

    fn seal_server_diff(
        server_codec: &mut PacketCodec,
        server_frag: &mut Fragmenter,
        old_num: u64,
        new_num: u64,
        throwaway_num: u64,
        host_bytes: &[u8],
        ts_ms: u64,
    ) -> Vec<u8> {
        let host_msg = HostMessage {
            instruction: vec![HostInstruction {
                host_bytes: Some(HostBytes {
                    hoststring: Some(host_bytes.to_vec()),
                }),
                resize: None,
                echo_ack: None,
            }],
        };
        let inst = TransportInstruction {
            protocol_version: Some(PROTOCOL_VERSION),
            old_num: Some(old_num),
            new_num: Some(new_num),
            ack_num: Some(0),
            throwaway_num: Some(throwaway_num),
            diff: Some(host_msg.encode_to_vec()),
            chaff: None,
        };
        let frags = server_frag
            .split(&compress_instruction(&inst).unwrap())
            .unwrap();
        assert_eq!(frags.len(), 1);
        server_codec
            .seal(
                timestamp16(ts_ms),
                NO_TIMESTAMP,
                &frags[0].encode().unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn historical_baseline_redraws_what_differs_and_missing_baseline_is_rejected() {
        let key = SessionKey::from_bytes([0x42; 16]);
        let mut engine = SspEngine::new(&key);
        let mut server_codec = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);
        let mut server_frag = Fragmenter::default();

        // State 0 -> 1 ("A")
        let p1 = seal_server_diff(&mut server_codec, &mut server_frag, 0, 1, 0, b"A", 10);
        let ev1 = engine.handle_datagram(&p1, 10).unwrap();
        assert_eq!(ev1, vec![SspIncoming::HostBytes(b"A".to_vec())]);

        // State 1 -> 2 ("B")
        let p2 = seal_server_diff(&mut server_codec, &mut server_frag, 1, 2, 0, b"B", 20);
        let ev2 = engine.handle_datagram(&p2, 20).unwrap();
        assert_eq!(ev2, vec![SspIncoming::HostBytes(b"B".to_vec())]);

        // Diff based on historical state 1 -> 3 ("C"): what is on screen ("AB") becomes "AC".
        let p3 = seal_server_diff(&mut server_codec, &mut server_frag, 1, 3, 1, b"C", 30);
        let ev3 = engine.handle_datagram(&p3, 30).unwrap();
        let [SspIncoming::HostBytes(output)] = ev3.as_slice() else {
            panic!("{ev3:?}");
        };
        assert!(!output.windows(2).any(|w| w == b"2J"), "{output:?}");
        let mut terminal = vt100::Parser::default();
        terminal.process(b"AB");
        terminal.process(output);
        assert_eq!(terminal.screen().contents().trim_end(), "AC");

        // One that adds nothing to what is on screen draws nothing.
        let p4 = seal_server_diff(&mut server_codec, &mut server_frag, 1, 4, 1, b"C", 35);
        assert_eq!(engine.handle_datagram(&p4, 35).unwrap(), vec![]);

        // State 0 was pruned by `throwaway_num = 1`; a subsequent diff naming `old_num = 0`
        // must NOT be applied blindly.
        let p_stale0 = seal_server_diff(&mut server_codec, &mut server_frag, 0, 5, 1, b"BAD", 40);
        let ev4 = engine.handle_datagram(&p_stale0, 40).unwrap();
        assert!(ev4.is_empty());
        assert_eq!(engine.remote_state_num, 4);
        assert_eq!(engine.next_deadline_ms(40), 40);

        // An unknown future baseline (e.g. `old_num = 99`) must also be rejected.
        let p_missing =
            seal_server_diff(&mut server_codec, &mut server_frag, 99, 100, 1, b"NO", 50);
        let ev5 = engine.handle_datagram(&p_missing, 50).unwrap();
        assert!(ev5.is_empty());
        assert_eq!(engine.remote_state_num, 4);
    }

    #[test]
    fn resize_is_clamped_consistently_and_applied_before_host_bytes_in_same_instruction() {
        use crate::proto::ResizeMessage;

        let key = SessionKey::from_bytes([0x55; 16]);
        let mut engine = SspEngine::new(&key);
        let mut server_codec = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);
        let mut server_frag = Fragmenter::default();

        let seal_host_msg = |codec: &mut PacketCodec,
                             frag: &mut Fragmenter,
                             old_num: u64,
                             new_num: u64,
                             msg: HostMessage,
                             ts_ms: u64| {
            let inst = TransportInstruction {
                protocol_version: Some(PROTOCOL_VERSION),
                old_num: Some(old_num),
                new_num: Some(new_num),
                ack_num: Some(0),
                throwaway_num: Some(0),
                diff: Some(msg.encode_to_vec()),
                chaff: None,
            };
            let frags = frag.split(&compress_instruction(&inst).unwrap()).unwrap();
            assert_eq!(frags.len(), 1);
            codec
                .seal(
                    timestamp16(ts_ms),
                    NO_TIMESTAMP,
                    &frags[0].encode().unwrap(),
                )
                .unwrap()
        };

        // Combined resize + host_bytes in one HostInstruction on `on_shown == true`:
        // resize must be applied before host_bytes and emitted with clamped dimensions.
        let combined = HostMessage {
            instruction: vec![HostInstruction {
                host_bytes: Some(HostBytes {
                    hoststring: Some(b"\x1b[30;100HZ".to_vec()),
                }),
                resize: Some(ResizeMessage {
                    width: Some(100),
                    height: Some(30),
                }),
                echo_ack: None,
            }],
        };
        let p1 = seal_host_msg(&mut server_codec, &mut server_frag, 0, 1, combined, 10);
        let ev1 = engine.handle_datagram(&p1, 10).unwrap();
        assert_eq!(
            ev1,
            vec![
                SspIncoming::Resize {
                    cols: 100,
                    rows: 30,
                },
                SspIncoming::HostBytes(b"\x1b[30;100HZ".to_vec()),
            ]
        );
        // Verify `Z` actually landed at (row=29, col=99) inside the resized display (not clipped to 80x24).
        let state1_display = &engine.remote_states[&1].display;
        assert_eq!(state1_display.size(), (100, 30));
        let mut blank_100x30 = Display::default();
        blank_100x30.resize(100.try_into().unwrap(), 30.try_into().unwrap());
        let mut replay = vt100::Parser::new(30.try_into().unwrap(), 100.try_into().unwrap(), 0);
        replay.process(&state1_display.since(&blank_100x30));
        assert_eq!(replay.screen().cell(29, 99).unwrap().contents(), "Z");

        // Oversized resize on `!on_shown` (based on state 0 while state 1 is 100x30)
        // must emit the clamped `display.size()` rather than the raw wire dimensions.
        let huge_historical = HostMessage {
            instruction: vec![HostInstruction {
                host_bytes: None,
                resize: Some(ResizeMessage {
                    width: Some(5000),
                    height: Some(5000),
                }),
                echo_ack: None,
            }],
        };
        let p2 = seal_host_msg(
            &mut server_codec,
            &mut server_frag,
            0,
            2,
            huge_historical,
            20,
        );
        let ev2 = engine.handle_datagram(&p2, 20).unwrap();
        let (clamped_cols, clamped_rows) = engine.remote_states[&2].display.size();
        assert!(u32::from(clamped_cols) * u32::from(clamped_rows) <= 100_000);
        assert_eq!(
            ev2.first(),
            Some(&SspIncoming::Resize {
                cols: clamped_cols,
                rows: clamped_rows,
            })
        );

        // Oversized resize on `on_shown == true` must emit the exact same clamped size.
        let huge_direct = HostMessage {
            instruction: vec![HostInstruction {
                host_bytes: None,
                resize: Some(ResizeMessage {
                    width: Some(5000),
                    height: Some(5000),
                }),
                echo_ack: None,
            }],
        };
        let p3 = seal_host_msg(&mut server_codec, &mut server_frag, 2, 3, huge_direct, 30);
        let ev3 = engine.handle_datagram(&p3, 30).unwrap();
        assert_eq!(
            engine.remote_states[&3].display.size(),
            (clamped_cols, clamped_rows)
        );
        assert_eq!(
            ev3,
            vec![SspIncoming::Resize {
                cols: clamped_cols,
                rows: clamped_rows,
            }]
        );
    }

    #[test]
    fn historical_echo_ack_only_update_does_not_falsely_suppress_predictions() {
        use crate::predict::{PredictionEngine, PredictionMode};

        let key = SessionKey::from_bytes([0x66; 16]);
        let mut ssp = SspEngine::new(&key);
        let mut pred = PredictionEngine::new(PredictionMode::Always, 80, 24);
        let mut server_codec = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);
        let mut server_frag = Fragmenter::default();

        let s1 = ssp.queue_keystroke(b"a".to_vec()).unwrap().unwrap();
        pred.on_user_input(s1, b"a", 10);
        let _ = ssp.poll_transmit(10).unwrap();

        let s2 = ssp.queue_keystroke(b"b".to_vec()).unwrap().unwrap();
        pred.on_user_input(s2, b"b", 20);
        let _ = ssp.poll_transmit(20).unwrap();

        let seal = |codec: &mut PacketCodec,
                    frag: &mut Fragmenter,
                    old_num: u64,
                    new_num: u64,
                    bytes: &[u8],
                    echo_ack: u64,
                    ts_ms: u64| {
            let host_msg = HostMessage {
                instruction: vec![
                    HostInstruction {
                        host_bytes: Some(HostBytes {
                            hoststring: Some(bytes.to_vec()),
                        }),
                        resize: None,
                        echo_ack: None,
                    },
                    HostInstruction {
                        host_bytes: None,
                        resize: None,
                        echo_ack: Some(EchoAck {
                            echo_ack_num: Some(echo_ack),
                        }),
                    },
                ],
            };
            let inst = TransportInstruction {
                protocol_version: Some(PROTOCOL_VERSION),
                old_num: Some(old_num),
                new_num: Some(new_num),
                ack_num: Some(s2),
                throwaway_num: Some(0),
                diff: Some(host_msg.encode_to_vec()),
                chaff: None,
            };
            let frags = frag.split(&compress_instruction(&inst).unwrap()).unwrap();
            codec
                .seal(
                    timestamp16(ts_ms),
                    NO_TIMESTAMP,
                    &frags[0].encode().unwrap(),
                )
                .unwrap()
        };

        // Server state 0 -> 1 echoes "ab" and confirms s1.
        let p1 = seal(&mut server_codec, &mut server_frag, 0, 1, b"ab", s1, 30);
        for ev in ssp.handle_datagram(&p1, 30).unwrap() {
            match ev {
                SspIncoming::HostBytes(b) => pred.on_host_bytes(&b),
                SspIncoming::EchoAck(n) => pred.on_echo_ack(n),
                _ => {}
            }
        }

        // Server state 0 -> 2 (historical baseline 0) still shows "ab" and now confirms s2:
        // `since()` produces 0 bytes so only EchoAck(s2) is emitted.
        let p2 = seal(&mut server_codec, &mut server_frag, 0, 2, b"ab", s2, 40);
        let ev2 = ssp.handle_datagram(&p2, 40).unwrap();
        assert_eq!(ev2, vec![SspIncoming::EchoAck(s2)]);
        for ev in ev2 {
            if let SspIncoming::EchoAck(n) = ev {
                pred.on_echo_ack(n);
            }
        }

        // Subsequent printable input must still be predicted (not falsely suppressed).
        let s3 = ssp.queue_keystroke(b"c".to_vec()).unwrap().unwrap();
        pred.on_user_input(s3, b"c", 50);
        let overlay = pred.overlay(50, None);
        assert_eq!(overlay.cells.len(), 1);
        assert_eq!(overlay.cells[0].ch, 'c');
    }
}
