//! Clean-room Rust Mosh client library.
//!
//! Implements the Mosh wire protocol (AES-128-OCB3, fragmentation, zlib-compressed
//! Protocol Buffers, State Synchronization Protocol) together with UDP roaming
//! and a renderer-agnostic local echo prediction engine.

pub mod bootstrap;
pub mod client;
pub mod crypto;
mod display;
pub mod error;
pub mod fragment;
pub mod predict;
pub mod proto;
pub mod ssp;

pub use bootstrap::{BootstrapOptions, MoshConnectInfo, build_server_command, parse_mosh_connect};
pub use client::{CloseReason, MoshConfig, MoshEvent, MoshSession, MoshWriter};
pub use crypto::{Direction, Packet, PacketCodec, SessionKey};
pub use error::{MoshError, Result};
pub use predict::{
    PredictedCell, PredictionEngine, PredictionMode, PredictionOverlay, TerminalCursorState,
};
pub use ssp::{LinkStatus, SHUTDOWN_STATE_NUM, SspEngine, SspIncoming};
