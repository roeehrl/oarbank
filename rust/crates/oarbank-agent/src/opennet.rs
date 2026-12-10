//! Open network (PLAN D64, docs/design/open-network.md): whether this node lets containers of modules approved for
//! `[sandbox.net] open = ["containers"]` run with open network now. Off while the owner's kill switch is engaged for the
//! node or the fleet (`open_network_disabled` in the heartbeat reply) or the node's `open_network` setting is off (a
//! machine's managed policy can force it off), and until the first heartbeat reply says otherwise (fail closed).

use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

static ALLOWED: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// The node's switch, shared with every broker (`BrokerGrant::open_network`).
pub fn flag() -> Arc<AtomicBool> {
    ALLOWED.get_or_init(|| Arc::new(AtomicBool::new(false))).clone()
}

/// What the owner allows here, from a heartbeat reply.
pub fn allowed_by(d: &Value) -> bool {
    d["open_network_disabled"].as_bool() != Some(true) && d["policy"]["open_network"].as_bool() != Some(false)
}

/// Apply a heartbeat reply.
pub fn configure(d: &Value) {
    let on = allowed_by(d);
    if flag().swap(on, Ordering::SeqCst) != on {
        tracing::info!(allowed = on, "open container network {}", if on { "allowed" } else { "turned off by the owner" });
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_kill_switch_and_the_setting_each_turn_it_off() {
        assert!(allowed_by(&json!({"policy": {}})));
        assert!(allowed_by(&json!({"open_network_disabled": false, "policy": {"open_network": true}})));
        assert!(!allowed_by(&json!({"open_network_disabled": true, "policy": {}})));
        assert!(!allowed_by(&json!({"policy": {"open_network": false}})));
    }
}
