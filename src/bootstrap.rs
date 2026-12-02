use crate::crypto::SessionKey;
use crate::error::{MoshError, Result};

/// Parsed connection credentials printed by `mosh-server`.
#[derive(Debug, Clone)]
pub struct MoshConnectInfo {
    pub port: u16,
    pub key: SessionKey,
}

/// Options for launching `mosh-server` over the SSH bootstrap channel.
#[derive(Debug, Clone)]
pub struct BootstrapOptions {
    /// Remote binary path or name (defaults to `mosh-server`).
    pub server_binary: String,
    /// Optional UDP port or range, e.g. `"60001"` or `"60000:61000"`.
    pub udp_port: Option<String>,
    /// Bind `mosh-server` to the IP address of the SSH connection (`-s`).
    pub bind_ssh_ip: bool,
    /// Terminal color count (`-c`, defaults to 256).
    pub colors: u16,
    /// Locale passed to `-l` (defaults to `LANG=en_US.UTF-8`).
    pub locale: String,
}

impl Default for BootstrapOptions {
    fn default() -> Self {
        Self {
            server_binary: "mosh-server".to_string(),
            udp_port: None,
            bind_ssh_ip: true,
            colors: 256,
            locale: "LANG=en_US.UTF-8".to_string(),
        }
    }
}

/// Builds a shell-agnostic command executed over SSH to start `mosh-server`.
///
/// All arguments are strictly validated against safe character sets so the emitted
/// `sh -c '...'` command is safe under POSIX `sh`, `bash`, `zsh`, `fish`, `csh`, and `tcsh`.
pub fn build_server_command(opts: &BootstrapOptions) -> Result<String> {
    let bin = opts.server_binary.trim();
    let bin = if bin.is_empty() { "mosh-server" } else { bin };
    validate_binary_path(bin)?;

    let mut args = vec!["new".to_string()];
    if opts.bind_ssh_ip {
        args.push("-s".to_string());
    }
    args.push("-c".to_string());
    args.push(opts.colors.to_string());

    if let Some(port) = opts
        .udp_port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_udp_port_spec(port)?;
        args.push("-p".to_string());
        args.push(port.to_string());
    }

    let locale = opts.locale.trim();
    if !locale.is_empty() {
        validate_locale_assignment(locale)?;
        args.push("-l".to_string());
        args.push(locale.to_string());
    }

    // Because every interpolated token is restricted to `[A-Za-z0-9._/@:+=-]`, the single-quoted
    // payload contains no quotes, backslashes, bangs, or control characters and therefore passes
    // verbatim to `/bin/sh -c` from any login shell (POSIX sh, bash, zsh, fish, csh, tcsh).
    if bin.contains('/') {
        Ok(format!("sh -c 'exec {} {}'", bin, args.join(" ")))
    } else {
        Ok(format!(
            "sh -c 'PATH=\"$PATH:/usr/local/bin:/opt/homebrew/bin:$HOME/.local/bin\" exec {} {}'",
            bin,
            args.join(" ")
        ))
    }
}

/// Parses `MOSH CONNECT <port> <key>` from `mosh-server` stdout/stderr output.
///
/// Malformed or decoy lines (for instance in a server MOTD) are skipped safely.
pub fn parse_mosh_connect(output: &str) -> Result<Option<MoshConnectInfo>> {
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("MOSH CONNECT ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(port_str) = parts.next() else {
            continue;
        };
        let Some(key_str) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let Ok(key) = SessionKey::from_base64(key_str) else {
            continue;
        };
        return Ok(Some(MoshConnectInfo { port, key }));
    }
    Ok(None)
}

fn validate_binary_path(bin: &str) -> Result<()> {
    if bin.is_empty() || bin.starts_with('-') {
        return Err(MoshError::InvalidBootstrapOption("invalid server binary"));
    }
    if !bin
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b'@'))
    {
        return Err(MoshError::InvalidBootstrapOption(
            "server binary contains disallowed characters",
        ));
    }
    Ok(())
}

fn parse_strict_port(s: &str, err_msg: &'static str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MoshError::InvalidBootstrapOption(err_msg));
    }
    let port = s
        .parse::<u16>()
        .map_err(|_| MoshError::InvalidBootstrapOption(err_msg))?;
    if port == 0 {
        return Err(MoshError::InvalidBootstrapOption("UDP port must be > 0"));
    }
    Ok(port)
}

fn validate_udp_port_spec(spec: &str) -> Result<()> {
    if let Some((start_s, end_s)) = spec.split_once(':') {
        let start = parse_strict_port(start_s, "invalid start UDP port")?;
        let end = parse_strict_port(end_s, "invalid end UDP port")?;
        if start > end {
            return Err(MoshError::InvalidBootstrapOption("invalid UDP port range"));
        }
        Ok(())
    } else {
        let _ = parse_strict_port(spec, "invalid UDP port")?;
        Ok(())
    }
}

fn validate_locale_assignment(locale: &str) -> Result<()> {
    let Some((var, val)) = locale.split_once('=') else {
        return Err(MoshError::InvalidBootstrapOption(
            "locale must be VAR=VALUE",
        ));
    };
    let valid_var = var == "LANG"
        || (var.starts_with("LC_")
            && var.len() > 3
            && var.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
    if !valid_var || val.is_empty() {
        return Err(MoshError::InvalidBootstrapOption(
            "invalid locale variable name",
        ));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(MoshError::InvalidBootstrapOption(
            "locale value contains disallowed characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connect_ignores_motd_and_malformed_lines() {
        let sample = concat!(
            "\r\nWelcome to Ubuntu\r\n",
            "MOSH CONNECT 60001 not-a-valid-key\r\n",
            "MOSH CONNECT 60001 4NeCCgvZFe2RnPgrcU1PQw extra_token\r\n",
            "MOSH CONNECT 60002 4NeCCgvZFe2RnPgrcU1PQw\r\n",
        );
        let info = parse_mosh_connect(sample).unwrap().unwrap();
        assert_eq!(info.port, 60002);
        assert_eq!(info.key.to_base64(), "4NeCCgvZFe2RnPgrcU1PQw");
    }

    #[test]
    fn build_command_validates_and_wraps_for_all_shells() {
        let cmd = build_server_command(&BootstrapOptions {
            udp_port: Some("60000:60010".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert!(cmd.starts_with("sh -c '"));
        assert!(cmd.contains("-p 60000:60010"));
        assert!(cmd.contains("-l LANG=en_US.UTF-8"));
    }

    #[test]
    fn build_command_rejects_shell_injection_payloads() {
        // fish backslash-quote escape attack
        assert!(
            build_server_command(&BootstrapOptions {
                server_binary: "mosh-server\\'; id; echo '".to_string(),
                ..Default::default()
            })
            .is_err()
        );
        // csh newline injection
        assert!(
            build_server_command(&BootstrapOptions {
                locale: "LANG=en_US.UTF-8\nid".to_string(),
                ..Default::default()
            })
            .is_err()
        );
        // reversed port range & leading plus sign
        assert!(
            build_server_command(&BootstrapOptions {
                udp_port: Some("61000:60000".to_string()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            build_server_command(&BootstrapOptions {
                udp_port: Some("+60001".to_string()),
                ..Default::default()
            })
            .is_err()
        );
    }
}
