//! A host session's network, per account uid, in macOS pf (docs/design/host-sessions.md, D66). The rules live in the
//! anchor `com.apple/oarbank.hostsession`, which the stock /etc/pf.conf already evaluates (`anchor "com.apple/*"`), so
//! nothing of the owner's is edited; pf is enabled with a reference (`pfctl -E` gives a token, `pfctl -X <token>`
//! releases it) only while some slot has rules. Every rule matches `user <uid>` (pf attributes only TCP and UDP
//! sockets to users) and blocks with a reset where the system delivers one (macOS 27 does not: a blocked connection
//! there times out), so nothing may depend on the reset.

use std::collections::BTreeMap;

pub const ANCHOR: &str = "com.apple/oarbank.hostsession";
const LOCAL: &str = "{ 127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10 }";
/// macOS's ephemeral port range (`net.inet.ip.portrange.first`..`last`): where a listener bound to port 0 lands.
pub const EPHEMERAL: &str = "49152:65535";

/// What one leased slot may reach.
#[derive(Debug, Clone, PartialEq)]
pub enum Net {
    /// No TCP or UDP at all.
    None,
    /// Only TCP to the attempt's egress proxy on 127.0.0.1.
    Allowlist { proxy_port: u16 },
    /// Anything but link-local, and loopback only to the ephemeral ports (2.13.10): a session reaches the listeners it
    /// binds to port 0, as tests do, while the host's services on fixed ports stay out of reach. pf sees loopback only
    /// on the way out and by the sender's uid, so it cannot tell the session's own listeners from the host's: any
    /// listener of the host's on an ephemeral port is reachable too (the owner's choice, 22 Dec 2026).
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
            Net::Open => {
                // `flags any`: a TCP listener of the session's answers with its own uid, so its SYN-ACK and every later
                // segment must match too, not only the first SYN (pf's default `flags S/SA`)
                out.push_str(&format!("pass out quick proto {{ tcp, udp }} from any to {{ 127.0.0.0/8, ::1 }} port {EPHEMERAL} user {uid} flags any keep state\n"));
                out.push_str(&format!("block return out quick proto {{ tcp, udp }} from any to {LOCAL} user {uid}\n"));
            }
        }
    }
    out
}

/// The proof of the `user` match, by difference (D66), from what the slot's account did against a listener of the
/// helper's on loopback: without a rule it must connect and the listener must see it (the control: the account can
/// run the probe and loopback works), and under its own `none` rule it must not connect and the listener must see
/// nothing. A reset is not asked for: a blocked connection may be refused or time out.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn proved(control_connected: bool, control_seen: usize, blocked_connected: bool, blocked_seen: usize) -> Result<(), String> {
    if !control_connected || control_seen != 1 {
        return Err(format!("the control failed: without a rule the account {} the helper's listener ({control_seen} seen)",
                           if control_connected { "reported reaching" } else { "could not reach" }));
    }
    if blocked_connected || blocked_seen != 0 {
        return Err(format!("the account's rule did not block it: under the rule the probe {} and the listener saw {blocked_seen}",
                           if blocked_connected { "connected" } else { "did not connect" }));
    }
    Ok(())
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
        let own = t.find("pass out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1 } port 49152:65535 user 603 flags any keep state").unwrap();
        let local = t.find("block return out quick proto { tcp, udp } from any to { 127.0.0.0/8, ::1, 169.254.0.0/16, fe80::/10 } user 603").unwrap();
        assert!(own < local, "open passes loopback's ephemeral ports before the rest of loopback and link-local is blocked");
        assert!(!t.contains("user 601 flags any") && !t.contains("49152:65535 user 602"), "none and allowlist pass no loopback of their own");
        assert_eq!(rules(&BTreeMap::new()).lines().filter(|l| !l.starts_with('#')).count(), 0);
        assert_eq!(Net::parse("allowlist", None).unwrap_err(), "network allowlist needs the attempt's proxy port");
        assert!(Net::parse("any", None).is_err());
        assert_eq!(modes_from_proof(false), Vec::<String>::new());
        assert_eq!(modes_from_proof(true), ["none", "allowlist", "open"]);
    }

    #[test]
    fn the_proof_needs_the_control_to_connect_and_the_rule_to_block() {
        assert!(proved(true, 1, false, 0).is_ok());
        // no control, no proof: a probe that cannot run, or loopback filtered by something else, would look blocked
        assert!(proved(false, 0, false, 0).unwrap_err().contains("control failed"));
        assert!(proved(true, 0, false, 0).unwrap_err().contains("control failed"));
        // the rule did not match the account's sockets
        assert!(proved(true, 1, true, 1).unwrap_err().contains("did not block"));
        assert!(proved(true, 1, false, 1).unwrap_err().contains("did not block"));
    }
}
