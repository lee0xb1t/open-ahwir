//! Pure arithmetic used by the page-pool bump allocator.
//!
//! Keeping this separate from `memory.rs` lets host tests verify overflow,
//! limit, and failure behavior without touching the bare-metal page pool.

use core::mem::size_of;

pub const fn pages_for<T>() -> usize {
    let size = size_of::<T>();

    if size == 0 {
        1
    } else {
        (size - 1) / crate::arch::x86_64::memory::PAGE_SIZE + 1
    }
}

/// Return the end page index only when the range is valid and within `limit`.
pub const fn allocation_end(next: usize, count: usize, limit: usize) -> Option<usize> {
    match next.checked_add(count) {
        Some(end) if end <= limit => Some(end),
        _ => None,
    }
}
