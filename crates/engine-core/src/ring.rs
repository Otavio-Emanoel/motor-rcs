//! Lock-free bounded MPSC Ring Buffer with 64-byte cache-line aligned cursors
//! to prevent false sharing between producer and consumer cores.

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

struct Slot<T> {
    sequence: CacheAlignedCursor,
    data: UnsafeCell<MaybeUninit<T>>,
}

/// Bounded lock-free ring buffer with power-of-two capacity (`index & mask`).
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
                sequence: CacheAlignedCursor::new(i),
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

    /// Attempts to push an item without blocking. Returns `Err(item)` if full.
    pub fn try_push(&self, item: T) -> Result<(), T> {
        let mut pos = self.head.value.load(Ordering::Relaxed);
        loop {
            let slot = &self.buffer[pos & self.mask];
            let seq = slot.sequence.value.load(Ordering::Acquire);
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
                        slot.sequence
                            .value
                            .store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(actual) => pos = actual,
                }
            } else if diff < 0 {
                return Err(item);
            } else {
                pos = self.head.value.load(Ordering::Relaxed);
            }
        }
    }

    /// Attempts to pop an item from the consumer side. Returns `None` if empty.
    pub fn try_pop(&self) -> Option<T> {
        let pos = self.tail.value.load(Ordering::Relaxed);
        let slot = &self.buffer[pos & self.mask];
        let seq = slot.sequence.value.load(Ordering::Acquire);
        let diff = seq as isize - pos.wrapping_add(1) as isize;
        if diff == 0 {
            self.tail
                .value
                .store(pos.wrapping_add(1), Ordering::Relaxed);
            let item = unsafe { (*slot.data.get()).assume_init_read() };
            slot.sequence
                .value
                .store(pos.wrapping_add(self.capacity), Ordering::Release);
            Some(item)
        } else {
            None
        }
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
    fn cursor_is_64_byte_aligned() {
        assert_eq!(std::mem::align_of::<CacheAlignedCursor>(), 64);
    }

    #[test]
    fn push_pop_order_and_capacity() {
        let rb = LockFreeRingBuffer::with_capacity(4);
        assert!(rb.try_pop().is_none());

        for i in 0..4 {
            assert!(rb.try_push(i).is_ok());
        }
        assert_eq!(rb.try_push(99), Err(99));

        for i in 0..4 {
            assert_eq!(rb.try_pop(), Some(i));
        }
        assert!(rb.try_pop().is_none());
    }
}
