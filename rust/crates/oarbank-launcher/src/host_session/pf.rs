//! A host session's network, per account uid, in macOS pf (docs/design/host-sessions.md, D66). The rules live in the
//! anchor `com.apple/oarbank.hostsession`, which the stock /etc/pf.conf already evaluates (`anchor "com.apple/*"`), so
//! nothing of the owner's is edited; pf is enabled with a reference (`pfctl -E` gives a token, `pfctl -X <token>`
//! releases it) only while some slot has rules. Every rule matches `user <uid>` (pf attributes only TCP and UDP
//! sockets to users) and blocks with a reset, so a refused connection fails at once.

use std::collections::BTreeMap;

pub const ANCHOR: &str = "com.apple/oarbank.hostsession";
/// TEST-NET-1 (RFC 5737): nobody answers it, so a reset from it can only be a local rule's.
pub const PROBE_ADDR: &str = "192.0.2.1:9";
const LOCAL: &str = "{ 127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10 }";

/// What one leased slot may reach.
#[derive(Debug, Clone, PartialEq)]
pub enum Net {
    /// No TCP or UDP at all.
    None,
    /// Only TCP to the attempt's egress proxy on 127.0.0.1.
    Allowlist { proxy_port: u16 },
    /// Anything but loopback and link-local.
    Open,
}

impl Net {
    pub fn parse(mode: &str, proxy_port: Option<u16>) -> Result<Net, String> {
        match (mode, proxy_port) {
            ("none", _) => Ok(Net::None),
            ("open", _) => Ok(Net::Open),
            ("allowlist", Some(p)) if p > 0 => Ok(Net::Allowlist { proxy_port: p }),
            ("allowlist", _) => Err("network allowlist needs the attempt's proxy port".into()),
            (m, _) => Err(format!("unknown network mode {m:?}")),
        }
    }
}

/// The anchor's whole ruleset for these slots (uid -> network), in a stable order.
pub fn rules(slots: &BTreeMap<u32, Net>) -> String {
    let mut out = String::from("# oarbank host sessions (docs/design/host-sessions.md): one block per leased slot\n");
    for (uid, net) in slots {
        match net {
            Net::None => out.push_str(&format!("block return out quick proto {{ tcp, udp }} all user {uid}\n")),
            Net::Allowlist { proxy_port } => {
                out.push_str(&format!("pass out quick on lo0 proto tcp from any to 127.0.0.1 port {proxy_port} user {uid}\n"));
                out.push_str(&format!("block return out quick proto {{ tcp, udp }} all user {uid}\n"));
            }
            Net::Open => out.push_str(&format!("block return out quick proto {{ tcp, udp }} from any to {LOCAL} user {uid}\n")),
        }
    }
    out
}

/// The modes a proof makes available: all three rest on the same `user` match, so one proof shows them all; none
/// without it.
pub fn modes_from_proof(proved: bool) -> Vec<String> {
    if proved { ["none", "allowlist", "open"].map(String::from).to_vec() } else { vec![] }
}

/// pf through pfctl (root only).
#[cfg(target_os = "macos")]
pub mod pfctl {
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// Load the anchor's ruleset (an empty text flushes it).
    pub fn load(text: &str) -> Result<(), String> {
        let mut c = Command::new("/sbin/pfctl").args(["-q", "-a", super::ANCHOR, "-f", "-"]).stdin(Stdio::piped())
            .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| format!("pfctl: {e}"))?;
        c.stdin.take().unwrap().write_all(text.as_bytes()).map_err(|e| format!("pfctl: {e}"))?;
        let o = c.wait_with_output().map_err(|e| format!("pfctl: {e}"))?;
        if !o.status.success() {
            return Err(format!("pfctl -a {} -f -: {}", super::ANCHOR, String::from_utf8_lossy(&o.stderr).trim()));
        }
        Ok(())
    }

    /// Enable pf with a reference: its token.
    pub fn enable() -> Result<String, String> {
        let o = Command::new("/sbin/pfctl").arg("-E").output().map_err(|e| format!("pfctl -E: {e}"))?;
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        text.lines().find_map(|l| l.trim().strip_prefix("Token : ").map(|t| t.trim().to_string()))
            .ok_or_else(|| format!("pfctl -E gave no token: {}", text.trim()))
    }

    /// Release a reference.
    pub fn release(token: &str) {
        let _ = Command::new("/sbin/pfctl").args(["-X", token]).output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mode_is_one_users_rules_blocking_with_a_reset() {
        let mut m = BTreeMap::new();
        m.insert(601, Net::None);
        m.insert(602, Net::Allowlist { proxy_port: 50123 });
        m.insert(603, Net::Open);
        let t = rules(&m);
        assert!(t.contains("block return out quick proto { tcp, udp } all user 601\n"));
        let allow = t.find("pass out quick on lo0 proto tcp from any to 127.0.0.1 port 50123 user 602").unwrap();
        let block = t.find("block return out quick proto { tcp, udp } all user 602").unwrap();
        assert!(allow < block, "the proxy is passed before everything else is blocked");
        assert!(t.contains("block return out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10 } user 603"));
        assert!(!t.contains("pass out quick proto"), "open passes nothing itself: the rest of the ruleset decides");
        assert_eq!(rules(&BTreeMap::new()).lines().filter(|l| !l.starts_with('#')).count(), 0);
        assert_eq!(Net::parse("allowlist", None).unwrap_err(), "network allowlist needs the attempt's proxy port");
        assert!(Net::parse("any", None).is_err());
        assert_eq!(modes_from_proof(false), Vec::<String>::new());
        assert_eq!(modes_from_proof(true), ["none", "allowlist", "open"]);
    }
}
