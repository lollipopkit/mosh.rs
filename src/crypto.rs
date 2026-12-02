use aes::Aes128;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ocb3::aead::{Aead, KeyInit, Payload};
use ocb3::{Nonce, Ocb3};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{MoshError, Result};

/// AES-128-OCB3 with 12-byte (96-bit) nonce and 16-byte (128-bit) tag.
type Aes128Ocb3 = Ocb3<Aes128, ocb3::aead::consts::U12, ocb3::aead::consts::U16>;

pub const KEY_LEN: usize = 16;
pub const WIRE_NONCE_LEN: usize = 8;
pub const OCB_NONCE_LEN: usize = 12;
pub const AUTH_TAG_LEN: usize = 16;
pub const TIMESTAMP_HEADER_LEN: usize = 4;

/// Sentinel timestamp value defined by the Mosh wire format meaning "absent".
pub const NO_TIMESTAMP: u16 = 0xFFFF;

/// Packet direction encoded in bit 63 of the 64-bit wire nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToServer = 0,
    ToClient = 1,
}

impl Direction {
    #[inline]
    pub fn from_wire(direction_seq: u64) -> Self {
        if (direction_seq >> 63) == 0 {
            Self::ToServer
        } else {
            Self::ToClient
        }
    }

    #[inline]
    pub fn pack(self, seq: u64) -> Result<u64> {
        if (seq >> 63) != 0 {
            return Err(MoshError::SequenceExhausted);
        }
        Ok(((self as u64) << 63) | seq)
    }
}

/// 128-bit symmetric session key negotiated via `MOSH CONNECT <port> <key>`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; KEY_LEN]);

impl SessionKey {
    /// Parses the 22-character (unpadded or padded) base64 key printed by `mosh-server`.
    pub fn from_base64(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(trimmed)
                .or_else(|_| STANDARD.decode(trimmed))
                .map_err(|_| MoshError::InvalidKey("not valid base64"))?,
        );
        if decoded.len() != KEY_LEN {
            return Err(MoshError::InvalidKey("expected 16-byte AES-128 key"));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn to_base64(&self) -> String {
        STANDARD_NO_PAD.encode(self.0)
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

/// Decrypted Mosh datagram body (timestamp pair + fragment payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub direction: Direction,
    pub seq: u64,
    pub timestamp: u16,
    pub timestamp_reply: u16,
    pub payload: Vec<u8>,
}

/// Sliding-window anti-replay tracker for 63-bit sequence numbers.
#[derive(Debug, Default)]
struct ReplayWindow {
    initialized: bool,
    max_seq: u64,
    seen_mask: u128,
}

impl ReplayWindow {
    fn check_and_mark(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.seen_mask = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= 128 {
                self.seen_mask = 1;
            } else {
                self.seen_mask = (self.seen_mask << shift) | 1;
            }
            self.max_seq = seq;
            true
        } else {
            let delta = self.max_seq - seq;
            if delta >= 128 {
                return false;
            }
            let bit = 1u128 << delta;
            if (self.seen_mask & bit) != 0 {
                return false;
            }
            self.seen_mask |= bit;
            true
        }
    }
}

/// Encrypts and authenticates Mosh UDP datagrams using AES-128-OCB3.
pub struct PacketCodec {
    // TODO(security): `aes` enables `zeroize` for its round keys, while `ocb3 0.2`
    // does not yet expose a `zeroize` feature for its precomputed L-tables. Enable
    // once upstream adds `zeroize` support.
    cipher: Aes128Ocb3,
    send_direction: Direction,
    recv_direction: Direction,
    next_seq: u64,
    replay: ReplayWindow,
}

impl PacketCodec {
    pub fn new_client(key: &SessionKey) -> Self {
        Self::new(key, Direction::ToServer, Direction::ToClient)
    }

    pub fn new(key: &SessionKey, send_direction: Direction, recv_direction: Direction) -> Self {
        assert_ne!(
            send_direction, recv_direction,
            "send and receive directions must differ to prevent packet reflection"
        );
        Self {
            cipher: Aes128Ocb3::new(key.as_bytes().into()),
            send_direction,
            recv_direction,
            next_seq: 0,
            replay: ReplayWindow::default(),
        }
    }

    /// Encodes and encrypts a single datagram.
    pub fn seal(
        &mut self,
        timestamp: u16,
        timestamp_reply: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let seq = self.next_seq;
        let dir_seq = self.send_direction.pack(seq)?;
        self.next_seq = seq.checked_add(1).ok_or(MoshError::SequenceExhausted)?;

        let wire_nonce = dir_seq.to_be_bytes();
        let nonce = expand_nonce(&wire_nonce);

        let mut plaintext =
            Zeroizing::new(Vec::with_capacity(TIMESTAMP_HEADER_LEN + payload.len()));
        plaintext.extend_from_slice(&timestamp.to_be_bytes());
        plaintext.extend_from_slice(&timestamp_reply.to_be_bytes());
        plaintext.extend_from_slice(payload);

        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: &[],
                },
            )
            .map_err(|_| MoshError::EncryptionFailed)?;

        let mut datagram = Vec::with_capacity(WIRE_NONCE_LEN + ciphertext.len());
        datagram.extend_from_slice(&wire_nonce);
        datagram.extend_from_slice(&ciphertext);
        Ok(datagram)
    }

    /// Authenticates and decrypts an incoming UDP datagram.
    pub fn open(&mut self, datagram: &[u8]) -> Result<Packet> {
        let min_len = WIRE_NONCE_LEN + TIMESTAMP_HEADER_LEN + AUTH_TAG_LEN;
        if datagram.len() < min_len {
            return Err(MoshError::PacketTooShort {
                len: datagram.len(),
            });
        }

        let mut wire_nonce = [0u8; WIRE_NONCE_LEN];
        wire_nonce.copy_from_slice(&datagram[..WIRE_NONCE_LEN]);
        let dir_seq = u64::from_be_bytes(wire_nonce);
        let direction = Direction::from_wire(dir_seq);
        if direction != self.recv_direction {
            return Err(MoshError::UnexpectedDirection);
        }
        let seq = dir_seq & ((1u64 << 63) - 1);

        let nonce = expand_nonce(&wire_nonce);
        let plaintext = Zeroizing::new(
            self.cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &datagram[WIRE_NONCE_LEN..],
                        aad: &[],
                    },
                )
                .map_err(|_| MoshError::AuthenticationFailed)?,
        );

        if plaintext.len() < TIMESTAMP_HEADER_LEN {
            return Err(MoshError::PacketTooShort {
                len: plaintext.len(),
            });
        }

        // Only update the anti-replay window after cryptographic authentication succeeds.
        if !self.replay.check_and_mark(seq) {
            return Err(MoshError::ReplaySequence { seq });
        }

        let timestamp = u16::from_be_bytes([plaintext[0], plaintext[1]]);
        let timestamp_reply = u16::from_be_bytes([plaintext[2], plaintext[3]]);
        let payload = plaintext[TIMESTAMP_HEADER_LEN..].to_vec();

        Ok(Packet {
            direction,
            seq,
            timestamp,
            timestamp_reply,
            payload,
        })
    }
}

/// Converts milliseconds into Mosh's 16-bit wrapping timestamp (`millis mod 65536`, skipping `0xFFFF`).
#[inline]
pub fn timestamp16(millis: u64) -> u16 {
    let ts = (millis & 0xFFFF) as u16;
    if ts == NO_TIMESTAMP { 0 } else { ts }
}

/// Computes forward modular difference between two 16-bit timestamps in milliseconds.
#[inline]
pub fn timestamp_diff(now: u16, earlier: u16) -> u16 {
    now.wrapping_sub(earlier)
}

#[inline]
fn expand_nonce(wire_nonce: &[u8; WIRE_NONCE_LEN]) -> [u8; OCB_NONCE_LEN] {
    let mut nonce = [0u8; OCB_NONCE_LEN];
    nonce[4..].copy_from_slice(wire_nonce);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_base64_roundtrip() {
        let key = SessionKey::from_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        let b64 = key.to_base64();
        assert_eq!(b64.len(), 22);
        let parsed = SessionKey::from_base64(&b64).unwrap();
        assert_eq!(parsed.as_bytes(), key.as_bytes());
    }

    #[test]
    fn seal_open_and_replay_rejection() {
        let key = SessionKey::from_bytes([0x42; 16]);
        let mut client = PacketCodec::new_client(&key);
        let mut server = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);

        let wire = client.seal(1234, NO_TIMESTAMP, b"hello ssp").unwrap();
        let pkt = server.open(&wire).unwrap();
        assert_eq!(pkt.direction, Direction::ToServer);
        assert_eq!(pkt.seq, 0);
        assert_eq!(pkt.timestamp, 1234);
        assert_eq!(pkt.timestamp_reply, NO_TIMESTAMP);
        assert_eq!(pkt.payload, b"hello ssp");

        // Replay must be rejected.
        assert!(matches!(
            server.open(&wire),
            Err(MoshError::ReplaySequence { seq: 0 })
        ));

        // Wrong direction must be rejected.
        assert!(matches!(
            client.open(&wire),
            Err(MoshError::UnexpectedDirection)
        ));

        // Tampered ciphertext must fail authentication.
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            server.open(&tampered),
            Err(MoshError::AuthenticationFailed)
        ));
    }

    #[test]
    fn replay_window_exact_boundaries() {
        let key = SessionKey::from_bytes([0x11; 16]);
        let mut sender = PacketCodec::new_client(&key);
        let mut receiver = PacketCodec::new(&key, Direction::ToClient, Direction::ToServer);

        let packets: Vec<Vec<u8>> = (0..260)
            .map(|i| {
                sender
                    .seal(timestamp16(i * 10), NO_TIMESTAMP, b"x")
                    .unwrap()
            })
            .collect();

        // First packet at seq 0 succeeds.
        assert_eq!(receiver.open(&packets[0]).unwrap().seq, 0);
        // Jump to seq 127: delta from 127 to 1 is 126 (valid), delta to 0 is 127 (already seen).
        assert_eq!(receiver.open(&packets[127]).unwrap().seq, 127);
        assert_eq!(receiver.open(&packets[1]).unwrap().seq, 1);
        assert!(matches!(
            receiver.open(&packets[0]),
            Err(MoshError::ReplaySequence { seq: 0 })
        ));
        // Jump by exact shift == 128 to seq 255: delta 127 -> seq 128 is still inside window, seq 127 is outside.
        assert_eq!(receiver.open(&packets[255]).unwrap().seq, 255);
        assert_eq!(receiver.open(&packets[128]).unwrap().seq, 128);
        assert!(matches!(
            receiver.open(&packets[127]),
            Err(MoshError::ReplaySequence { seq: 127 })
        ));
    }

    #[test]
    fn timestamp_wrapping_diff() {
        assert_eq!(timestamp_diff(100, 40), 60);
        assert_eq!(timestamp_diff(10, 65_530), 16);
        assert_eq!(timestamp16(65_535), 0);
        assert_eq!(timestamp16(65_536), 0);
        assert_eq!(timestamp16(65_537), 1);
    }

    #[test]
    #[should_panic(expected = "directions must differ")]
    fn codec_rejects_same_direction() {
        let key = SessionKey::from_bytes([0x22; 16]);
        let _ = PacketCodec::new(&key, Direction::ToServer, Direction::ToServer);
    }
}
