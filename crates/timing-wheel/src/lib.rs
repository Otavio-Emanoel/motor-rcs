//! Thread-local Hierarchical Timing Wheel with O(1) insert, O(1) cancel,
//! and pre-allocated intrusive doubly-linked list nodes (zero per-timer heap allocations).
//!
//! - Level 0: 10 buckets of 100 ms (0..1 s)
//! - Level 1: 60 buckets of 1 s (1..60 s)

use std::time::Duration;

const NONE: usize = usize::MAX;
const L0_BUCKETS: usize = 10;
const L1_BUCKETS: usize = 60;
const TICK_MS: u64 = 100;

/// Opaque handle returned on timer scheduling, used for O(1) cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimerHandle {
    index: u32,
    generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BucketLoc {
    Free,
    Level0(u8),
    Level1(u8),
}

struct Node<T> {
    value: Option<T>,
    prev: usize,
    next: usize,
    loc: BucketLoc,
    generation: u32,
    deadline_tick: u64,
}

#[derive(Clone, Copy)]
struct BucketList {
    head: usize,
    tail: usize,
}

impl BucketList {
    const fn empty() -> Self {
        Self {
            head: NONE,
            tail: NONE,
        }
    }
}

/// Thread-local lock-free Hierarchical Timing Wheel.
pub struct TimingWheel<T> {
    nodes: Vec<Node<T>>,
    free_head: usize,
    level0: [BucketList; L0_BUCKETS],
    level1: [BucketList; L1_BUCKETS],
    l0_cursor: usize,
    l1_cursor: usize,
    current_tick: u64,
    accumulated_ms: u64,
    active_count: usize,
}

impl<T> TimingWheel<T> {
    /// Creates a new timing wheel pre-allocating `initial_capacity` timer slots.
    pub fn with_capacity(initial_capacity: usize) -> Self {
        let cap = initial_capacity.max(16);
        let mut nodes = Vec::with_capacity(cap);
        for i in 0..cap {
            let next = if i + 1 < cap { i + 1 } else { NONE };
            nodes.push(Node {
                value: None,
                prev: NONE,
                next,
                loc: BucketLoc::Free,
                generation: 0,
                deadline_tick: 0,
            });
        }
        Self {
            nodes,
            free_head: 0,
            level0: [BucketList::empty(); L0_BUCKETS],
            level1: [BucketList::empty(); L1_BUCKETS],
            l0_cursor: 0,
            l1_cursor: 0,
            current_tick: 0,
            accumulated_ms: 0,
            active_count: 0,
        }
    }

    /// Number of currently active (pending) timers.
    pub fn len(&self) -> usize {
        self.active_count
    }

    /// Returns `true` if there are no active timers.
    pub fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Schedules `value` to expire after `delay` in O(1) time.
    /// Delays are clamped to `[100ms, 59.9s]`.
    pub fn schedule(&mut self, delay: Duration, value: T) -> TimerHandle {
        let raw_ticks = (delay.as_millis() as u64).div_ceil(TICK_MS);
        let ticks = raw_ticks.clamp(1, (L1_BUCKETS as u64 * L0_BUCKETS as u64) - 1);
        let deadline_tick = self.current_tick + ticks;

        let idx = self.alloc_node();
        self.nodes[idx].value = Some(value);
        self.nodes[idx].deadline_tick = deadline_tick;
        let gen = self.nodes[idx].generation;

        if ticks < L0_BUCKETS as u64 {
            let bucket = (self.l0_cursor + ticks as usize) % L0_BUCKETS;
            self.link_into_l0(idx, bucket);
        } else {
            let l1_offset = (ticks as usize) / L0_BUCKETS;
            let bucket = (self.l1_cursor + l1_offset) % L1_BUCKETS;
            self.link_into_l1(idx, bucket);
        }

        self.active_count += 1;
        TimerHandle {
            index: idx as u32,
            generation: gen,
        }
    }

    /// Cancels a previously scheduled timer in O(1) time.
    /// Returns `Some(value)` if the timer was still active, or `None` if already expired/cancelled.
    pub fn cancel(&mut self, handle: TimerHandle) -> Option<T> {
        let idx = handle.index as usize;
        if idx >= self.nodes.len() {
            return None;
        }
        let loc = self.nodes[idx].loc;
        if loc == BucketLoc::Free || self.nodes[idx].generation != handle.generation {
            return None;
        }

        self.unlink_node(idx, loc);
        let val = self.nodes[idx].value.take();
        self.free_node(idx);
        self.active_count -= 1;
        val
    }

    /// Advances the wheel by `elapsed` time, pushing all expired payloads into `expired_out`.
    pub fn advance(&mut self, elapsed: Duration, expired_out: &mut Vec<T>) {
        self.accumulated_ms += elapsed.as_millis() as u64;
        while self.accumulated_ms >= TICK_MS {
            self.accumulated_ms -= TICK_MS;
            self.advance_one_tick(expired_out);
        }
    }

    /// Advances the wheel by exactly 1 tick (100 ms).
    pub fn advance_one_tick(&mut self, expired_out: &mut Vec<T>) {
        self.current_tick += 1;
        self.l0_cursor = (self.l0_cursor + 1) % L0_BUCKETS;

        // Drain Level 0 bucket
        let mut cur = self.level0[self.l0_cursor].head;
        self.level0[self.l0_cursor] = BucketList::empty();
        while cur != NONE {
            let next = self.nodes[cur].next;
            if let Some(val) = self.nodes[cur].value.take() {
                expired_out.push(val);
            }
            self.free_node(cur);
            self.active_count -= 1;
            cur = next;
        }

        // Cascade from Level 1 every 10 ticks (1 second)
        if self.l0_cursor == 0 {
            self.l1_cursor = (self.l1_cursor + 1) % L1_BUCKETS;
            let mut cur = self.level1[self.l1_cursor].head;
            self.level1[self.l1_cursor] = BucketList::empty();
            while cur != NONE {
                let next = self.nodes[cur].next;
                self.nodes[cur].prev = NONE;
                self.nodes[cur].next = NONE;

                if self.nodes[cur].deadline_tick <= self.current_tick {
                    if let Some(val) = self.nodes[cur].value.take() {
                        expired_out.push(val);
                    }
                    self.free_node(cur);
                    self.active_count -= 1;
                } else {
                    let rem = (self.nodes[cur].deadline_tick - self.current_tick) as usize;
                    let bucket = (self.l0_cursor + rem.min(L0_BUCKETS - 1)) % L0_BUCKETS;
                    self.link_into_l0(cur, bucket);
                }
                cur = next;
            }
        }
    }

    fn alloc_node(&mut self) -> usize {
        if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = self.nodes[idx].next;
            self.nodes[idx].prev = NONE;
            self.nodes[idx].next = NONE;
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(Node {
                value: None,
                prev: NONE,
                next: NONE,
                loc: BucketLoc::Free,
                generation: 0,
                deadline_tick: 0,
            });
            idx
        }
    }

    fn free_node(&mut self, idx: usize) {
        self.nodes[idx].loc = BucketLoc::Free;
        self.nodes[idx].generation = self.nodes[idx].generation.wrapping_add(1);
        self.nodes[idx].prev = NONE;
        self.nodes[idx].next = self.free_head;
        self.free_head = idx;
    }

    fn link_into_l0(&mut self, idx: usize, bucket: usize) {
        self.nodes[idx].loc = BucketLoc::Level0(bucket as u8);
        let list = &mut self.level0[bucket];
        Self::push_tail(&mut self.nodes, list, idx);
    }

    fn link_into_l1(&mut self, idx: usize, bucket: usize) {
        self.nodes[idx].loc = BucketLoc::Level1(bucket as u8);
        let list = &mut self.level1[bucket];
        Self::push_tail(&mut self.nodes, list, idx);
    }

    fn push_tail(nodes: &mut [Node<T>], list: &mut BucketList, idx: usize) {
        nodes[idx].prev = list.tail;
        nodes[idx].next = NONE;
        if list.tail != NONE {
            nodes[list.tail].next = idx;
        } else {
            list.head = idx;
        }
        list.tail = idx;
    }

    fn unlink_node(&mut self, idx: usize, loc: BucketLoc) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;

        let list = match loc {
            BucketLoc::Level0(b) => &mut self.level0[b as usize],
            BucketLoc::Level1(b) => &mut self.level1[b as usize],
            BucketLoc::Free => return,
        };

        if prev != NONE {
            self.nodes[prev].next = next;
        } else {
            list.head = next;
        }

        if next != NONE {
            self.nodes[next].prev = prev;
        } else {
            list.tail = prev;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level0_schedule_and_expire() {
        let mut wheel = TimingWheel::with_capacity(64);
        wheel.schedule(Duration::from_millis(300), "msg-300ms");
        wheel.schedule(Duration::from_millis(500), "msg-500ms");

        let mut expired = Vec::new();
        wheel.advance(Duration::from_millis(200), &mut expired);
        assert!(expired.is_empty());

        wheel.advance(Duration::from_millis(100), &mut expired);
        assert_eq!(expired, vec!["msg-300ms"]);

        expired.clear();
        wheel.advance(Duration::from_millis(200), &mut expired);
        assert_eq!(expired, vec!["msg-500ms"]);
        assert!(wheel.is_empty());
    }

    #[test]
    fn level1_cascade_to_level0_and_expire() {
        let mut wheel = TimingWheel::with_capacity(64);
        wheel.schedule(Duration::from_millis(2300), 42u64);

        let mut expired = Vec::new();
        wheel.advance(Duration::from_millis(2200), &mut expired);
        assert!(expired.is_empty());
        assert_eq!(wheel.len(), 1);

        wheel.advance(Duration::from_millis(100), &mut expired);
        assert_eq!(expired, vec![42u64]);
        assert!(wheel.is_empty());
    }

    #[test]
    fn cancel_in_o1_prevents_expiration_and_handles_aba() {
        let mut wheel = TimingWheel::with_capacity(16);
        let h1 = wheel.schedule(Duration::from_secs(5), "first");
        let h2 = wheel.schedule(Duration::from_secs(5), "second");

        assert_eq!(wheel.cancel(h1), Some("first"));
        // Cancelling twice returns None
        assert_eq!(wheel.cancel(h1), None);

        // Reuse slot; stale handle must not cancel new timer
        let h3 = wheel.schedule(Duration::from_secs(5), "third");
        assert_eq!(wheel.cancel(h1), None);

        let mut expired = Vec::new();
        wheel.advance(Duration::from_secs(6), &mut expired);
        assert_eq!(expired, vec!["second", "third"]);
        assert_eq!(wheel.cancel(h2), None);
        assert_eq!(wheel.cancel(h3), None);
    }
}
