# mosh.rs

A clean-room Rust implementation of the Mosh (Mobile Shell) client protocol, licensed under Apache-2.0.

## Features

- **Wire-compatible with `mosh-server` 1.4.x**: AES-128-OCB3 authenticated encryption, 10-byte fragmentation/reassembly, zlib-compressed Protobuf SSP frames, and RTT/RTO estimation.
- **Zero C / `protoc` build dependencies**: Pure Rust crates (`aes`, `ocb3`, `flate2` rust backend, `prost` derive structs) suitable for iOS, Android, macOS, Windows, and Linux.
- **UDP roaming**: Supports explicit `rebind()` and automatic socket rebind on mobile network transitions.
- **Local echo prediction**: Renderer-agnostic `PredictionEngine` producing `PredictionOverlay` snapshots with automatic backoff for alternate-screen apps, control sequences, resizes, and password prompts.

## Testing

Unit tests run without external dependencies:

```sh
cargo test --lib
```

End-to-end black-box interoperability tests against a local `mosh-server` binary:

```sh
cargo test --test interop
```

## License

Apache-2.0. See [LICENSE](LICENSE).
