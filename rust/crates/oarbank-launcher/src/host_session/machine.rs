//! The slot state machine (docs/design/host-sessions.md, D67; invariant S32). Pure: the helper drives it under one
//! lock and journals every transition, so the journal alone shows that no slot was leased twice at once and none was
//! leased again before its cleaning finished.
//!
//! `free` --acquire--> `leased` --release (the agent's end, its connection closing, the kill switch)--> `cleaning`
//! --cleaned ok--> `free`; cleaned with an error --> `quarantined` --retry--> `cleaning`. A helper that starts puts
//! every slot in `cleaning` first: nothing from before it is trusted.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum State {
    Free,
    Leased { lease: u64, attempt: i64, module: String },
    Cleaning,
    Quarantined { why: String },
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            State::Free => "free",
            State::Leased { .. } => "leased",
            State::Cleaning => "cleaning",
            State::Quarantined { .. } => "quarantined",
        }
    }
}

/// One journaled transition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transition {
    pub seq: u64,
    pub slot: String,
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Default)]
pub struct Slots {
    states: BTreeMap<String, State>,
    next_lease: u64,
    seq: u64,
    /// Transitions not yet written to the journal file (the helper drains them).
    pub pending: Vec<Transition>,
}

impl Slots {
    /// A helper's start: every slot is cleaned before it is leased.
    pub fn new<'a>(slots: impl IntoIterator<Item = &'a str>) -> Slots {
        let mut s = Slots { next_lease: 1, ..Default::default() };
        for n in slots {
            s.states.insert(n.to_string(), State::Cleaning);
            s.note(n, "start", "cleaning", None, Some("helper start".into()));
        }
        s
    }

    fn note(&mut self, slot: &str, from: &str, to: &str, lease: Option<u64>, why: Option<String>) {
        self.seq += 1;
        self.pending.push(Transition { seq: self.seq, slot: slot.into(), from: from.into(), to: to.into(), lease, why });
    }

    pub fn state(&self, slot: &str) -> Option<&State> {
        self.states.get(slot)
    }

    pub fn states(&self) -> &BTreeMap<String, State> {
        &self.states
    }

    /// Lease the first free slot of `candidates` (a pool's, in order) to `attempt`: (slot, lease id).
    pub fn acquire(&mut self, candidates: &[String], attempt: i64, module: &str) -> Option<(String, u64)> {
        let slot = candidates.iter().find(|c| self.states.get(c.as_str()) == Some(&State::Free))?.clone();
        let lease = self.next_lease;
        self.next_lease += 1;
        self.states.insert(slot.clone(), State::Leased { lease, attempt, module: module.into() });
        self.note(&slot, "free", "leased", Some(lease), None);
        Some((slot, lease))
    }

    /// The slot a lease holds, while it holds it.
    pub fn leased(&self, lease: u64) -> Option<&str> {
        self.states.iter().find(|(_, s)| matches!(s, State::Leased { lease: l, .. } if *l == lease)).map(|(n, _)| n.as_str())
    }

    /// End a lease: its slot goes to cleaning. A lease that already ended changes nothing (None).
    pub fn release(&mut self, lease: u64, why: &str) -> Option<String> {
        let slot = self.leased(lease)?.to_string();
        self.states.insert(slot.clone(), State::Cleaning);
        self.note(&slot, "leased", "cleaning", Some(lease), Some(why.into()));
        Some(slot)
    }

    /// The end of a cleaning: free, or quarantined with why. Ignored for a slot not cleaning.
    pub fn cleaned(&mut self, slot: &str, outcome: Result<(), String>) {
        if self.states.get(slot) != Some(&State::Cleaning) {
            return;
        }
        match outcome {
            Ok(()) => {
                self.states.insert(slot.into(), State::Free);
                self.note(slot, "cleaning", "free", None, None);
            }
            Err(why) => {
                self.states.insert(slot.into(), State::Quarantined { why: why.clone() });
                self.note(slot, "cleaning", "quarantined", None, Some(why));
            }
        }
    }

    /// Clean a quarantined slot again (the helper's retry): true when it moved to cleaning.
    pub fn retry(&mut self, slot: &str) -> bool {
        if matches!(self.states.get(slot), Some(State::Quarantined { .. })) {
            self.states.insert(slot.into(), State::Cleaning);
            self.note(slot, "quarantined", "cleaning", None, Some("retry".into()));
            return true;
        }
        false
    }

    /// The slots in a state (by name).
    pub fn count(&self, names: &[String], state: &str) -> usize {
        names.iter().filter(|n| self.states.get(n.as_str()).map(State::name) == Some(state)).count()
    }
}

/// S32 over a journal: no slot is leased while it is leased, and a slot is leased only from `free`, reached only by a
/// cleaning that finished (after the helper's start, every slot is cleaned first). Err names the first violation.
pub fn check_s32(journal: &[Transition]) -> Result<(), String> {
    let mut state: BTreeMap<&str, &str> = BTreeMap::new();
    for t in journal {
        let cur = state.get(t.slot.as_str()).copied();
        if t.from == "start" {
            if t.to != "cleaning" {
                return Err(format!("#{}: slot {} started {} instead of cleaning", t.seq, t.slot, t.to));
            }
        } else if cur != Some(t.from.as_str()) {
            return Err(format!("#{}: slot {} went {} -> {} while it was {}", t.seq, t.slot, t.from, t.to, cur.unwrap_or("unknown")));
        }
        let ok = matches!((t.from.as_str(), t.to.as_str()),
                          ("start", "cleaning") | ("free", "leased") | ("leased", "cleaning") | ("cleaning", "free")
                          | ("cleaning", "quarantined") | ("quarantined", "cleaning"));
        if !ok {
            return Err(format!("#{}: slot {} may not go {} -> {}", t.seq, t.slot, t.from, t.to));
        }
        state.insert(&t.slot, &t.to);
    }
    Ok(())
}

#[cfg(test)]
mod model {
    //! The model test: random interleavings of acquire, release (an end, a lost agent connection), cleaning that
    //! succeeds or fails, quarantine retries and helper restarts, against an abstract pool. After every step: no slot
    //! is leased to two attempts, every live lease names a leased slot, no slot was leased dirty, no slot is lost, and
    //! the journal passes S32. A helper restart replays from scratch (new Slots), so its journal starts again.
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    #[test]
    fn no_slot_is_ever_leased_twice_or_dirty_or_lost() {
        let names: Vec<String> = (1..=3).map(|i| format!("obhs-ci-{i}")).collect();
        for seed in 1..=300u64 {
            let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut s = Slots::new(names.iter().map(String::as_str));
            let mut journal: Vec<Transition> = std::mem::take(&mut s.pending);
            let mut live: Vec<(u64, String, i64)> = vec![];   // (lease, slot, attempt) the agents hold
            let mut dirty: BTreeMap<String, bool> = names.iter().map(|n| (n.clone(), true)).collect();
            let mut attempt = 0i64;
            for _ in 0..400 {
                match r.below(7) {
                    0 | 1 => {
                        attempt += 1;
                        if let Some((slot, lease)) = s.acquire(&names, attempt, "ci") {
                            assert!(!dirty[&slot], "seed {seed}: {slot} leased before its cleaning finished");
                            assert!(!live.iter().any(|(_, sl, _)| *sl == slot), "seed {seed}: {slot} leased twice");
                            dirty.insert(slot.clone(), true);   // a session runs in it from now on
                            live.push((lease, slot, attempt));
                        } else {
                            assert_eq!(s.count(&names, "free"), 0, "seed {seed}: a free slot was refused");
                        }
                    }
                    2 if !live.is_empty() => {
                        let i = r.below(live.len() as u64) as usize;
                        let (lease, slot, _) = live.remove(i);
                        assert_eq!(s.release(lease, "end").as_deref(), Some(slot.as_str()));
                        assert!(s.release(lease, "again").is_none(), "a lease ends once");
                    }
                    3 | 4 => {
                        let cleaning: Vec<String> = names.iter().filter(|n| s.state(n) == Some(&State::Cleaning)).cloned().collect();
                        if let Some(slot) = cleaning.get(r.below(cleaning.len() as u64 + 1) as usize) {
                            if r.below(5) == 0 {
                                s.cleaned(slot, Err("kill sweep left a process".into()));
                            } else {
                                s.cleaned(slot, Ok(()));
                                dirty.insert(slot.clone(), false);
                            }
                        }
                    }
                    5 => {
                        for n in &names {
                            s.retry(n);
                        }
                    }
                    _ if r.below(10) == 0 => {
                        // the helper restarts: every agent connection drops, every slot is cleaned again
                        live.clear();
                        journal.append(&mut s.pending);
                        check_s32(&journal).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
                        s = Slots::new(names.iter().map(String::as_str));
                        journal = std::mem::take(&mut s.pending);
                        dirty = names.iter().map(|n| (n.clone(), true)).collect();
                    }
                    _ => {}
                }
                journal.append(&mut s.pending);
                // invariants after every step
                for (lease, slot, attempt) in &live {
                    assert_eq!(s.leased(*lease), Some(slot.as_str()));
                    assert!(matches!(s.state(slot), Some(State::Leased { attempt: a, .. }) if a == attempt));
                }
                assert_eq!(s.count(&names, "leased"), live.len(), "seed {seed}: a lease without an agent");
                assert_eq!(s.states().len(), names.len(), "seed {seed}: a slot was lost");
                check_s32(&journal).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            }
        }
    }

    #[test]
    fn s32_catches_a_lease_of_a_dirty_slot_and_a_double_lease() {
        let t = |seq, from: &str, to: &str| Transition { seq, slot: "a".into(), from: from.into(), to: to.into(), lease: None, why: None };
        assert!(check_s32(&[t(1, "start", "cleaning"), t(2, "cleaning", "free"), t(3, "free", "leased")]).is_ok());
        assert!(check_s32(&[t(1, "start", "cleaning"), t(2, "free", "leased")]).unwrap_err().contains("while it was cleaning"));
        assert!(check_s32(&[t(1, "start", "cleaning"), t(2, "cleaning", "free"), t(3, "free", "leased"), t(4, "free", "leased")])
            .unwrap_err().contains("while it was leased"));
        assert!(check_s32(&[t(1, "start", "free")]).is_err());
        assert!(check_s32(&[t(1, "start", "cleaning"), t(2, "cleaning", "leased")]).unwrap_err().contains("may not go"));
    }
}
