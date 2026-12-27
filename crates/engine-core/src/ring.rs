//! Lock-free bounded MPSC Ring Buffer with single-cache-line 64-byte aligned slots
//! and 64-byte cache-line aligned cursors to eliminate MESI false sharing between
//! producer and consumer cores while keeping boot RSS minimal.

use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 64-byte cache-line aligned atomic cursor to prevent false sharing.
#[repr(align(64))]
pub struct CacheAlignedCursor {
    pub value: AtomicUsize,
}

impl CacheAlignedCursor {
    pub const fn new(v: usize) -> Self {
        Self {
            value: AtomicUsize::new(v),
        }
    }
}

/// Single ring slot aligned to a 64-byte CPU cache line.
/// When `size_of::<T>() <= 56` bytes, `size_of::<Slot<T>>() == 64` bytes (exact 1 cache line).
#[repr(align(64))]
struct Slot<T> {
    sequence: AtomicUsize,
    data: UnsafeCell<MaybeUninit<T>>,
}

/// Returns the byte size of an internal ring buffer slot for `T` (used for compile-time layout assertions).
pub const fn slot_size<T>() -> usize {
    std::mem::size_of::<Slot<T>>()
}

/// Bounded lock-free MPSC ring buffer with power-of-two capacity (`index & mask`).
pub struct LockFreeRingBuffer<T> {
    mask: usize,
    capacity: usize,
    buffer: Box<[Slot<T>]>,
    head: CacheAlignedCursor,
    tail: CacheAlignedCursor,
}

unsafe impl<T: Send> Send for LockFreeRingBuffer<T> {}
unsafe impl<T: Send> Sync for LockFreeRingBuffer<T> {}

impl<T> LockFreeRingBuffer<T> {
    /// Creates a new ring buffer. `capacity` must be a power of two and >= 2.
    pub fn with_capacity(capacity: usize) -> Self {
        assert!(
            capacity >= 2 && capacity.is_power_of_two(),
            "ring buffer capacity must be a power of two >= 2"
        );
        let mut slots = Vec::with_capacity(capacity);
        for i in 0..capacity {
            slots.push(Slot {
                sequence: AtomicUsize::new(i),
                data: UnsafeCell::new(MaybeUninit::uninit()),
            });
        }
        Self {
            mask: capacity - 1,
            capacity,
            buffer: slots.into_boxed_slice(),
            head: CacheAlignedCursor::new(0),
            tail: CacheAlignedCursor::new(0),
        }
    }

    /// Returns `true` if no item is currently ready for the consumer to pop.
    /// Safe for Dekker-fenced wakeup checks on the single consumer side.
    #[inline]
    pub fn is_empty(&self) -> bool {
        let pos = self.tail.value.load(Ordering::Relaxed);
        let slot = &self.buffer[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        (seq as isize - pos.wrapping_add(1) as isize) != 0
    }

    /// Attempts to push an item without blocking. Returns `Err(item)` if full.
    #[inline]
    pub fn try_push(&self, item: T) -> Result<(), T> {
        let mut pos = self.head.value.load(Ordering::Relaxed);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq as isize - pos as isize;
            if diff == 0 {
                match self.head.value.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        unsafe {
                            (*slot.data.get()).write(item);
                        }
                        slot.sequence.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => {
                        pos = actual;
                        std::hint::spin_loop();
                    }
                }
            } else if diff < 0 {
                return Err(item);
            } else {
                pos = self.head.value.load(Ordering::Relaxed);
                std::hint::spin_loop();
            }
        }
    }

    /// Attempts to pop a single item from the consumer side. Returns `None` if empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let pos = self.tail.value.load(Ordering::Relaxed);
        let slot = &self.buffer[pos & self.mask];
        let seq = slot.sequence.load(Ordering::Acquire);
        let diff = seq as isize - pos.wrapping_add(1) as isize;
        if diff == 0 {
            self.tail
                .value
                .store(pos.wrapping_add(1), Ordering::Relaxed);
            let item = unsafe { (*slot.data.get()).assume_init_read() };
            slot.sequence
                .store(pos.wrapping_add(self.capacity), Ordering::Release);
            Some(item)
        } else {
            None
        }
    }

    /// Pops up to `max` ready items in a single consumer tail update, reducing atomic stores.
    #[inline]
    pub fn try_pop_batch(&self, out: &mut Vec<T>, max: usize) -> usize {
        let mut pos = self.tail.value.load(Ordering::Relaxed);
        let mut popped = 0usize;
        while popped < max {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.load(Ordering::Acquire);
            if (seq as isize - pos.wrapping_add(1) as isize) != 0 {
                break;
            }
            let item = unsafe { (*slot.data.get()).assume_init_read() };
            slot.sequence
                .store(pos.wrapping_add(self.capacity), Ordering::Release);
            out.push(item);
            pos = pos.wrapping_add(1);
            popped += 1;
        }
        if popped > 0 {
            self.tail.value.store(pos, Ordering::Relaxed);
        }
        popped
    }
}

impl<T> Drop for LockFreeRingBuffer<T> {
    fn drop(&mut self) {
        while self.try_pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_and_slot_are_64_byte_aligned() {
        assert_eq!(std::mem::align_of::<CacheAlignedCursor>(), 64);
        assert_eq!(slot_size::<u64>(), 64);
        assert_eq!(slot_size::<[u8; 56]>(), 64);
    }

    #[test]
    fn push_pop_order_batch_and_capacity() {
        let rb = LockFreeRingBuffer::with_capacity(4);
        assert!(rb.is_empty());
        assert!(rb.try_pop().is_none());

        for i in 0..4 {
            assert!(rb.try_push(i).is_ok());
        }
        assert!(!rb.is_empty());
        assert_eq!(rb.try_push(99), Err(99));

        let mut batch = Vec::new();
        assert_eq!(rb.try_pop_batch(&mut batch, 2), 2);
        assert_eq!(batch, vec![0, 1]);

        assert_eq!(rb.try_pop(), Some(2));
        assert_eq!(rb.try_pop(), Some(3));
        assert!(rb.is_empty());
        assert!(rb.try_pop().is_none());
    }
}
