use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use prost::Message;

use crate::error::{MoshError, Result};

/// Mosh wire protocol version supported by Mosh 1.2–1.4.
pub const PROTOCOL_VERSION: u32 = 2;

/// Upper bound on decompressed `TransportInstruction` size (8 MiB) to guard against zip bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

/// Outer SSP transport instruction (zlib-compressed on the wire).
#[derive(Clone, PartialEq, Message)]
pub struct TransportInstruction {
    #[prost(uint32, optional, tag = "1")]
    pub protocol_version: Option<u32>,

    #[prost(uint64, optional, tag = "2")]
    pub old_num: Option<u64>,

    #[prost(uint64, optional, tag = "3")]
    pub new_num: Option<u64>,

    #[prost(uint64, optional, tag = "4")]
    pub ack_num: Option<u64>,

    #[prost(uint64, optional, tag = "5")]
    pub throwaway_num: Option<u64>,

    #[prost(bytes = "vec", optional, tag = "6")]
    pub diff: Option<Vec<u8>>,

    #[prost(bytes = "vec", optional, tag = "7")]
    pub chaff: Option<Vec<u8>>,
}

/// Client-to-server input message serialized inside `TransportInstruction.diff`.
#[derive(Clone, PartialEq, Message)]
pub struct UserMessage {
    #[prost(message, repeated, tag = "1")]
    pub instruction: Vec<UserInstruction>,
}

#[derive(Clone, PartialEq, Message)]
pub struct UserInstruction {
    #[prost(message, optional, tag = "2")]
    pub keystroke: Option<Keystroke>,

    #[prost(message, optional, tag = "3")]
    pub resize: Option<ResizeMessage>,
}

impl UserInstruction {
    pub fn keystroke(keys: Vec<u8>) -> Self {
        Self {
            keystroke: Some(Keystroke { keys: Some(keys) }),
            resize: None,
        }
    }

    pub fn resize(width: u16, height: u16) -> Self {
        Self {
            keystroke: None,
            resize: Some(ResizeMessage {
                width: Some(i32::from(width)),
                height: Some(i32::from(height)),
            }),
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Keystroke {
    #[prost(bytes = "vec", optional, tag = "4")]
    pub keys: Option<Vec<u8>>,
}

/// Server-to-client output message serialized inside `TransportInstruction.diff`.
#[derive(Clone, PartialEq, Message)]
pub struct HostMessage {
    #[prost(message, repeated, tag = "1")]
    pub instruction: Vec<HostInstruction>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HostInstruction {
    #[prost(message, optional, tag = "2")]
    pub host_bytes: Option<HostBytes>,

    #[prost(message, optional, tag = "3")]
    pub resize: Option<ResizeMessage>,

    #[prost(message, optional, tag = "7")]
    pub echo_ack: Option<EchoAck>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HostBytes {
    #[prost(bytes = "vec", optional, tag = "4")]
    pub hoststring: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct EchoAck {
    #[prost(uint64, optional, tag = "8")]
    pub echo_ack_num: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResizeMessage {
    #[prost(int32, optional, tag = "5")]
    pub width: Option<i32>,

    #[prost(int32, optional, tag = "6")]
    pub height: Option<i32>,
}

pub fn compress_instruction(inst: &TransportInstruction) -> Result<Vec<u8>> {
    let encoded = inst.encode_to_vec();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&encoded)
        .map_err(|e| MoshError::Compression(e.to_string()))?;
    encoder
        .finish()
        .map_err(|e| MoshError::Compression(e.to_string()))
}

pub fn decompress_instruction(compressed: &[u8]) -> Result<TransportInstruction> {
    let decoder = ZlibDecoder::new(compressed);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| MoshError::Compression(e.to_string()))?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(MoshError::PayloadTooLarge {
            limit: MAX_DECOMPRESSED_BYTES,
        });
    }
    Ok(TransportInstruction::decode(out.as_slice())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_instruction_compress_roundtrip() {
        let user = UserMessage {
            instruction: vec![
                UserInstruction::keystroke(b"ls\n".to_vec()),
                UserInstruction::resize(120, 40),
            ],
        };
        let inst = TransportInstruction {
            protocol_version: Some(PROTOCOL_VERSION),
            old_num: Some(0),
            new_num: Some(1),
            ack_num: Some(0),
            throwaway_num: Some(0),
            diff: Some(user.encode_to_vec()),
            chaff: None,
        };
        let compressed = compress_instruction(&inst).unwrap();
        let decoded = decompress_instruction(&compressed).unwrap();
        assert_eq!(decoded, inst);

        let decoded_user = UserMessage::decode(decoded.diff.unwrap().as_slice()).unwrap();
        assert_eq!(decoded_user, user);
    }

    #[test]
    fn host_message_roundtrip() {
        let msg = HostMessage {
            instruction: vec![
                HostInstruction {
                    host_bytes: Some(HostBytes {
                        hoststring: Some(b"\x1b[Hhello".to_vec()),
                    }),
                    resize: None,
                    echo_ack: None,
                },
                HostInstruction {
                    host_bytes: None,
                    resize: Some(ResizeMessage {
                        width: Some(80),
                        height: Some(24),
                    }),
                    echo_ack: None,
                },
                HostInstruction {
                    host_bytes: None,
                    resize: None,
                    echo_ack: Some(EchoAck {
                        echo_ack_num: Some(7),
                    }),
                },
            ],
        };
        let bytes = msg.encode_to_vec();
        let parsed = HostMessage::decode(bytes.as_slice()).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    fn decompress_rejects_zip_bomb() {
        let huge = vec![0u8; MAX_DECOMPRESSED_BYTES + 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&huge).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < 64 * 1024);
        assert!(matches!(
            decompress_instruction(&compressed),
            Err(MoshError::PayloadTooLarge { .. })
        ));
    }
}
