//! Word-parallel bitset primitives over `[u64]`.
//!
//! Bit `i` lives in word `i / 64` at position `i % 64`. Bits at or beyond the
//! logical length are kept at zero by every writer, so readers may extract
//! across the end freely.

#[inline]
pub(crate) fn words_for(bits: usize) -> usize {
    bits.div_ceil(64)
}

#[inline]
pub(crate) fn get(b: &[u64], i: usize) -> bool {
    (b[i >> 6] >> (i & 63)) & 1 == 1
}

#[inline]
pub(crate) fn set(b: &mut [u64], i: usize) {
    b[i >> 6] |= 1u64 << (i & 63);
}

#[inline]
pub(crate) fn clear(b: &mut [u64], i: usize) {
    b[i >> 6] &= !(1u64 << (i & 63));
}

/// The 64 bits starting at bit `pos` (bits past the end read as zero).
#[inline]
pub(crate) fn extract(b: &[u64], pos: usize) -> u64 {
    let q = pos >> 6;
    let r = pos & 63;
    let lo = b.get(q).copied().unwrap_or(0);
    if r == 0 {
        lo
    } else {
        let hi = b.get(q + 1).copied().unwrap_or(0);
        (lo >> r) | (hi << (64 - r))
    }
}

/// First index in `[from, to)` whose bit is set in `b` and clear in `skip`
/// (when given). `to` must not exceed the logical length.
#[inline]
pub(crate) fn next_set_masked(b: &[u64], skip: Option<&[u64]>, from: usize, to: usize) -> Option<usize> {
    if from >= to {
        return None;
    }
    let mut q = from >> 6;
    let last = (to - 1) >> 6;
    let mut w = b[q] & (!0u64 << (from & 63));
    if let Some(s) = skip {
        w &= !s[q];
    }
    loop {
        if w != 0 {
            let i = (q << 6) | w.trailing_zeros() as usize;
            return (i < to).then_some(i);
        }
        q += 1;
        if q > last {
            return None;
        }
        w = b[q];
        if let Some(s) = skip {
            w &= !s[q];
        }
    }
}

/// First index in `[from, to)` whose bit is clear in both `a` and `b`.
#[inline]
pub(crate) fn next_clear2(a: &[u64], b: &[u64], from: usize, to: usize) -> Option<usize> {
    if from >= to {
        return None;
    }
    let mut q = from >> 6;
    let last = (to - 1) >> 6;
    let mut w = !(a[q] | b[q]) & (!0u64 << (from & 63));
    loop {
        if w != 0 {
            let i = (q << 6) | w.trailing_zeros() as usize;
            return (i < to).then_some(i);
        }
        q += 1;
        if q > last {
            return None;
        }
        w = !(a[q] | b[q]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives() {
        let mut b = vec![0u64; 3];
        for i in [0, 5, 63, 64, 100, 191] {
            set(&mut b, i);
        }
        assert!(get(&b, 63) && get(&b, 64) && !get(&b, 62));
        assert_eq!(next_set_masked(&b, None, 6, 192), Some(63));
        assert_eq!(next_set_masked(&b, None, 101, 191), None);
        assert_eq!(next_set_masked(&b, None, 101, 192), Some(191));
        let mut skip = vec![0u64; 3];
        set(&mut skip, 63);
        assert_eq!(next_set_masked(&b, Some(&skip), 6, 192), Some(64));
        assert_eq!(extract(&b, 60) & 0b11110, 0b11000);
        assert_eq!(extract(&b, 191), 1);
        assert_eq!(extract(&b, 300), 0);
        clear(&mut b, 64);
        assert_eq!(next_clear2(&b, &skip, 63, 192), Some(64));
        assert_eq!(next_clear2(&b, &skip, 0, 1), None);
        assert_eq!(next_clear2(&b, &skip, 0, 2), Some(1));
    }
}
