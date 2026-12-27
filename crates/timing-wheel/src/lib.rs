//! Thread-local 3-level Hierarchical Timing Wheel with O(1) insert, O(1) cancel,
//! power-of-two bitmask bucketing, and compact `u32`-indexed pre-allocated intrusive nodes.
//!
//! - Level 0: 16 buckets of 100 ms (0..1.6 s)
//! - Level 1: 64 buckets of 1.6 s (1.6 s..102.4 s)
//! - Level 2: 64 buckets of 102.4 s (102.4 s..~107.5 min)

use std::time::Duration;

const NONE: u32 = u32::MAX;
const TICK_MS: u64 = 100;

const L0_BITS: u32 = 4;
const L0_BUCKETS: usize = 1 << L0_BITS; // 16
const L0_MASK: usize = L0_BUCKETS - 1;

const L1_BITS: u32 = 6;
const L1_BUCKETS: usize = 1 << L1_BITS; // 64
const L1_MASK: usize = L1_BUCKETS - 1;

const L2_BITS: u32 = 6;
const L2_BUCKETS: usize = 1 << L2_BITS; // 64
const L2_MASK: usize = L2_BUCKETS - 1;

const L1_SHIFT: u32 = L0_BITS; // 4
const L2_SHIFT: u32 = L0_BITS + L1_BITS; // 10

/// Maximum delay representable without wrap collision: 63 * 1024 ticks (~107.5 min).
pub const MAX_DELAY_TICKS: u64 = ((L2_BUCKETS as u64) - 1) << L2_SHIFT;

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
    Level2(u8),
}

struct Node<T> {
    value: Option<T>,
    prev: u32,
    next: u32,
    generation: u32,
    deadline_tick: u64,
    loc: BucketLoc,
}

#[derive(Clone, Copy)]
struct BucketList {
    head: u32,
    tail: u32,
}

impl BucketList {
    const fn empty() -> Self {
        Self {
            head: NONE,
            tail: NONE,
        }
    }
}

/// Thread-local lock-free 3-level Hierarchical Timing Wheel.
pub struct TimingWheel<T> {
    nodes: Vec<Node<T>>,
    free_head: u32,
    level0: [BucketList; L0_BUCKETS],
    level1: [BucketList; L1_BUCKETS],
    level2: [BucketList; L2_BUCKETS],
    current_tick: u64,
    accumulated_ms: u64,
    active_count: usize,
}

impl<T> TimingWheel<T> {
    /// Creates a new timing wheel pre-allocating `initial_capacity` timer slots.
    pub fn with_capacity(initial_capacity: usize) -> Self {
        let cap = initial_capacity.clamp(16, (u32::MAX - 1) as usize);
        let mut nodes = Vec::with_capacity(cap);
        for i in 0..cap {
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE };
            nodes.push(Node {
                value: None,
                prev: NONE,
                next,
                generation: 0,
                deadline_tick: 0,
                loc: BucketLoc::Free,
            });
        }
        Self {
            nodes,
            free_head: 0,
            level0: [BucketList::empty(); L0_BUCKETS],
            level1: [BucketList::empty(); L1_BUCKETS],
            level2: [BucketList::empty(); L2_BUCKETS],
            current_tick: 0,
            accumulated_ms: 0,
            active_count: 0,
        }
    }

    /// Number of currently active (pending) timers.
    #[inline]
    pub fn len(&self) -> usize {
        self.active_count
    }

    /// Returns `true` if there are no active timers.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.active_count == 0
    }

    /// Schedules `value` to expire after `delay` in O(1) time.
    /// Delays are clamped to `[100 ms, ~107.5 min]`.
    pub fn schedule(&mut self, delay: Duration, value: T) -> TimerHandle {
        let raw_ticks = (delay.as_millis() as u64).div_ceil(TICK_MS);
        let ticks = raw_ticks.clamp(1, MAX_DELAY_TICKS);
        let deadline_tick = self.current_tick.saturating_add(ticks);

        let idx = self.alloc_node();
        self.nodes[idx as usize].value = Some(value);
        self.nodes[idx as usize].deadline_tick = deadline_tick;
        let gen = self.nodes[idx as usize].generation;

        self.insert_by_deadline(idx, deadline_tick);
        self.active_count += 1;

        TimerHandle {
            index: idx,
            generation: gen,
        }
    }

    #[inline]
    fn insert_by_deadline(&mut self, idx: u32, deadline_tick: u64) {
        if (deadline_tick >> L1_SHIFT) == (self.current_tick >> L1_SHIFT) {
            let bucket = (deadline_tick as usize) & L0_MASK;
            self.link_into_l0(idx, bucket);
        } else if (deadline_tick >> L2_SHIFT) == (self.current_tick >> L2_SHIFT) {
            let bucket = ((deadline_tick >> L1_SHIFT) as usize) & L1_MASK;
            self.link_into_l1(idx, bucket);
        } else {
            let bucket = ((deadline_tick >> L2_SHIFT) as usize) & L2_MASK;
            self.link_into_l2(idx, bucket);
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

        self.unlink_node(handle.index, loc);
        let val = self.nodes[idx].value.take();
        self.free_node(handle.index);
        self.active_count -= 1;
        val
    }

    /// Advances the wheel by `elapsed` time, pushing all expired payloads into `expired_out`.
    pub fn advance(&mut self, elapsed: Duration, expired_out: &mut Vec<T>) {
        self.accumulated_ms = self.accumulated_ms.saturating_add(elapsed.as_millis() as u64);
        while self.accumulated_ms >= TICK_MS {
            self.accumulated_ms -= TICK_MS;
            self.advance_one_tick(expired_out);
        }
    }

    /// Advances the wheel by exactly 1 tick (100 ms).
    pub fn advance_one_tick(&mut self, expired_out: &mut Vec<T>) {
        self.current_tick = self.current_tick.wrapping_add(1);
        let l0_bucket = (self.current_tick as usize) & L0_MASK;

        // Cascade before draining Level 0 so items scheduled on exact epoch boundaries expire on time.
        if l0_bucket == 0 {
            let l1_bucket = ((self.current_tick >> L1_SHIFT) as usize) & L1_MASK;
            if l1_bucket == 0 {
                let l2_bucket = ((self.current_tick >> L2_SHIFT) as usize) & L2_MASK;
                self.cascade_l2(l2_bucket, expired_out);
            }
            self.cascade_l1(l1_bucket, expired_out);
        }

        // Drain Level 0 bucket
        let mut cur = self.level0[l0_bucket].head;
        self.level0[l0_bucket] = BucketList::empty();
        while cur != NONE {
            let next = self.nodes[cur as usize].next;
            if let Some(val) = self.nodes[cur as usize].value.take() {
                expired_out.push(val);
            }
            self.free_node(cur);
            self.active_count -= 1;
            cur = next;
        }
    }

    fn cascade_l1(&mut self, l1_bucket: usize, expired_out: &mut Vec<T>) {
        let mut cur = self.level1[l1_bucket].head;
        self.level1[l1_bucket] = BucketList::empty();
        while cur != NONE {
            let next = self.nodes[cur as usize].next;
            self.nodes[cur as usize].prev = NONE;
            self.nodes[cur as usize].next = NONE;
            let deadline = self.nodes[cur as usize].deadline_tick;

            if deadline <= self.current_tick {
                if let Some(val) = self.nodes[cur as usize].value.take() {
                    expired_out.push(val);
                }
                self.free_node(cur);
                self.active_count -= 1;
            } else {
                let bucket = (deadline as usize) & L0_MASK;
                self.link_into_l0(cur, bucket);
            }
            cur = next;
        }
    }

    fn cascade_l2(&mut self, l2_bucket: usize, expired_out: &mut Vec<T>) {
        let mut cur = self.level2[l2_bucket].head;
        self.level2[l2_bucket] = BucketList::empty();
        while cur != NONE {
            let next = self.nodes[cur as usize].next;
            self.nodes[cur as usize].prev = NONE;
            self.nodes[cur as usize].next = NONE;
            let deadline = self.nodes[cur as usize].deadline_tick;

            if deadline <= self.current_tick {
                if let Some(val) = self.nodes[cur as usize].value.take() {
                    expired_out.push(val);
                }
                self.free_node(cur);
                self.active_count -= 1;
            } else if (deadline >> L1_SHIFT) == (self.current_tick >> L1_SHIFT) {
                let bucket = (deadline as usize) & L0_MASK;
                self.link_into_l0(cur, bucket);
            } else {
                let bucket = ((deadline >> L1_SHIFT) as usize) & L1_MASK;
                self.link_into_l1(cur, bucket);
            }
            cur = next;
        }
    }

    fn alloc_node(&mut self) -> u32 {
        if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = self.nodes[idx as usize].next;
            self.nodes[idx as usize].prev = NONE;
            self.nodes[idx as usize].next = NONE;
            idx
        } else {
            let idx = u32::try_from(self.nodes.len()).expect("TimingWheel node limit exceeded");
            self.nodes.push(Node {
                value: None,
                prev: NONE,
                next: NONE,
                generation: 0,
                deadline_tick: 0,
                loc: BucketLoc::Free,
            });
            idx
        }
    }

    fn free_node(&mut self, idx: u32) {
        let n = &mut self.nodes[idx as usize];
        n.loc = BucketLoc::Free;
        n.generation = n.generation.wrapping_add(1);
        n.prev = NONE;
        n.next = self.free_head;
        self.free_head = idx;
    }

    fn link_into_l0(&mut self, idx: u32, bucket: usize) {
        self.nodes[idx as usize].loc = BucketLoc::Level0(bucket as u8);
        let list = &mut self.level0[bucket];
        Self::push_tail(&mut self.nodes, list, idx);
    }

    fn link_into_l1(&mut self, idx: u32, bucket: usize) {
        self.nodes[idx as usize].loc = BucketLoc::Level1(bucket as u8);
        let list = &mut self.level1[bucket];
        Self::push_tail(&mut self.nodes, list, idx);
    }

    fn link_into_l2(&mut self, idx: u32, bucket: usize) {
        self.nodes[idx as usize].loc = BucketLoc::Level2(bucket as u8);
        let list = &mut self.level2[bucket];
        Self::push_tail(&mut self.nodes, list, idx);
    }

    fn push_tail(nodes: &mut [Node<T>], list: &mut BucketList, idx: u32) {
        nodes[idx as usize].prev = list.tail;
        nodes[idx as usize].next = NONE;
        if list.tail != NONE {
            nodes[list.tail as usize].next = idx;
        } else {
            list.head = idx;
        }
        list.tail = idx;
    }

    fn unlink_node(&mut self, idx: u32, loc: BucketLoc) {
        let prev = self.nodes[idx as usize].prev;
        let next = self.nodes[idx as usize].next;

        let list = match loc {
            BucketLoc::Level0(b) => &mut self.level0[b as usize],
            BucketLoc::Level1(b) => &mut self.level1[b as usize],
            BucketLoc::Level2(b) => &mut self.level2[b as usize],
            BucketLoc::Free => return,
        };

        if prev != NONE {
            self.nodes[prev as usize].next = next;
        } else {
            list.head = next;
        }

        if next != NONE {
            self.nodes[next as usize].prev = prev;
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
    fn level1_cascade_to_level0_and_exact_boundary_timing() {
        let mut wheel = TimingWheel::with_capacity(64);
        let mut expired = Vec::new();

        // Advance to tick 9 (non-zero L0 cursor), then schedule 19 ticks (1900 ms -> tick 28)
        wheel.advance(Duration::from_millis(900), &mut expired);
        assert!(expired.is_empty());
        wheel.schedule(Duration::from_millis(1900), 42u64);

        // Must NOT fire early across L0/L1 wrap boundaries
        wheel.advance(Duration::from_millis(1800), &mut expired);
        assert!(expired.is_empty(), "fired early!");
        assert_eq!(wheel.len(), 1);

        // Fires on exact tick 28
        wheel.advance(Duration::from_millis(100), &mut expired);
        assert_eq!(expired, vec![42u64]);
        assert!(wheel.is_empty());
    }

    #[test]
    fn level2_supports_multi_minute_and_one_hour_delays() {
        let mut wheel = TimingWheel::with_capacity(64);
        let mut expired = Vec::new();

        // Start from non-zero cursor to test cross-epoch L2 -> L1 -> L0 cascade
        wheel.advance(Duration::from_millis(1500), &mut expired);
        wheel.schedule(Duration::from_secs(180), "3min");
        wheel.schedule(Duration::from_secs(3600), "60min");

        wheel.advance(Duration::from_millis(179_900), &mut expired);
        assert!(expired.is_empty());

        wheel.advance(Duration::from_millis(100), &mut expired);
        assert_eq!(expired, vec!["3min"]);
        expired.clear();

        wheel.advance(Duration::from_millis(3_419_900), &mut expired);
        assert!(expired.is_empty());

        wheel.advance(Duration::from_millis(100), &mut expired);
        assert_eq!(expired, vec!["60min"]);
        assert!(wheel.is_empty());
    }

    #[test]
    fn cancel_in_o1_prevents_expiration_and_handles_aba() {
        let mut wheel = TimingWheel::with_capacity(16);
        let h1 = wheel.schedule(Duration::from_secs(5), "first");
        let h2 = wheel.schedule(Duration::from_secs(5), "second");
        let h_l2 = wheel.schedule(Duration::from_secs(300), "five-min");

        assert_eq!(wheel.cancel(h1), Some("first"));
        assert_eq!(wheel.cancel(h1), None);
        assert_eq!(wheel.cancel(h_l2), Some("five-min"));

        // Reuse slot; stale handle must not cancel new timer
        let h3 = wheel.schedule(Duration::from_secs(5), "third");
        assert_eq!(wheel.cancel(h1), None);

        let mut expired = Vec::new();
        wheel.advance(Duration::from_secs(6), &mut expired);
        assert_eq!(expired, vec!["second", "third"]);
        assert_eq!(wheel.cancel(h2), None);
        assert_eq!(wheel.cancel(h3), None);
        assert!(wheel.is_empty());
    }
}
