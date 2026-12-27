use core::fmt;

use zeroize::Zeroize;

#[cfg(test)]
pub(crate) type DropObserver = Box<dyn FnMut(&[u8])>;

#[cfg(test)]
pub(crate) type FullDropObserver = Box<dyn FnMut(&[u8], usize)>;

#[cfg(test)]
pub(crate) type GrowthObserver = Box<dyn FnMut(&[u8], usize)>;

#[cfg(test)]
pub(crate) type ResetObserver = Box<dyn FnMut(&[u8])>;

/// Owned UTF-8 text whose backing bytes are cleared when dropped.
///
/// The mutable byte buffer is intentionally private so callers cannot take an
/// unwiped copy or mutate validated UTF-8. `Debug` reports only the length.
pub struct SensitiveText {
    buffer: SensitiveBuffer,
}

impl SensitiveText {
    /// Returns the validated UTF-8 text.
    pub fn as_str(&self) -> &str {
        // The buffer is only constructed through `String::from_utf8` or its
        // recovered bytes on the error path, which never becomes text.
        core::str::from_utf8(self.buffer.as_bytes()).unwrap_or_default()
    }

    /// Returns the exact source bytes, preserving BOM, line endings and offsets.
    pub fn as_bytes(&self) -> &[u8] {
        self.buffer.as_bytes()
    }

    /// Returns the number of bytes in the extracted text.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Returns `true` when the extracted text is empty.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

impl PartialEq for SensitiveText {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for SensitiveText {}

impl fmt::Debug for SensitiveText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SensitiveText")
            .field("len", &self.len())
            .finish()
    }
}

pub(crate) struct SensitiveBuffer {
    // While building sensitive data, `storage.len()` is kept equal to its
    // capacity and every allocated byte is initialized (content followed by
    // zeros). This makes the entire on-heap allocation, including unused
    // capacity, wipeable and observable before deallocation on growth.
    storage: Vec<u8>,
    len: usize,
    #[cfg(test)]
    observer: Option<DropObserver>,
    #[cfg(test)]
    full_drop_observer: Option<FullDropObserver>,
    #[cfg(test)]
    growth_observer: Option<GrowthObserver>,
    #[cfg(test)]
    reset_observer: Option<ResetObserver>,
}

impl SensitiveBuffer {
    pub(crate) fn new() -> Self {
        Self {
            storage: Vec::new(),
            len: 0,
            #[cfg(test)]
            observer: None,
            #[cfg(test)]
            full_drop_observer: None,
            #[cfg(test)]
            growth_observer: None,
            #[cfg(test)]
            reset_observer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_observed(observer: Option<DropObserver>) -> Self {
        Self {
            storage: Vec::new(),
            len: 0,
            observer,
            full_drop_observer: None,
            growth_observer: None,
            reset_observer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_observed_full(
        observer: Option<DropObserver>,
        growth_observer: Option<GrowthObserver>,
        reset_observer: Option<ResetObserver>,
    ) -> Self {
        Self {
            storage: Vec::new(),
            len: 0,
            observer,
            full_drop_observer: None,
            growth_observer,
            reset_observer,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_observers(
        &mut self,
        observer: Option<DropObserver>,
        growth_observer: Option<GrowthObserver>,
        reset_observer: Option<ResetObserver>,
    ) {
        self.observer = observer;
        self.growth_observer = growth_observer;
        self.reset_observer = reset_observer;
    }

    #[cfg(test)]
    pub(crate) fn set_full_drop_observer(&mut self, observer: Option<FullDropObserver>) {
        self.full_drop_observer = observer;
    }

    /// Fallibly reserves at least `exact_capacity` bytes in a single
    /// zero-initialized allocation, wiping any previous buffer before release.
    pub(crate) fn try_reserve_exact(&mut self, exact_capacity: usize) -> Result<(), ()> {
        if exact_capacity <= self.storage.len() {
            return Ok(());
        }
        let mut replacement = Vec::new();
        replacement
            .try_reserve_exact(exact_capacity)
            .map_err(|_| ())?;
        let allocated = replacement.capacity();
        replacement.resize(allocated, 0);
        replacement[..self.len].copy_from_slice(&self.storage[..self.len]);

        #[cfg(test)]
        let old_len = self.len;
        let mut old = core::mem::replace(&mut self.storage, replacement);
        old.as_mut_slice().zeroize();
        old.spare_capacity_mut().zeroize();
        #[cfg(test)]
        if let Some(observer) = self.growth_observer.as_mut() {
            observer(&old, old_len);
        }
        drop(old);
        Ok(())
    }

    /// Fallibly grows the protected allocation by first allocating and filling
    /// the replacement, copying directly into it, wiping the entire old
    /// allocation (initialized bytes and spare capacity), and only then
    /// releasing it.
    pub(crate) fn try_push_from_slice(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let new_len = self.len.checked_add(bytes.len()).ok_or(())?;
        if new_len <= self.storage.len() {
            self.storage[self.len..new_len].copy_from_slice(bytes);
            self.len = new_len;
            return Ok(());
        }

        let current_capacity = self.storage.len();
        let capacity = match current_capacity.checked_mul(2) {
            Some(doubled) if doubled >= new_len => doubled,
            _ => new_len,
        };
        let mut replacement = Vec::new();
        replacement.try_reserve_exact(capacity).map_err(|_| ())?;
        let allocated = replacement.capacity();
        // Initialize every byte of the new allocation to zero, then copy the
        // existing logical bytes and the new bytes straight into it.
        replacement.resize(allocated, 0);
        replacement[..self.len].copy_from_slice(&self.storage[..self.len]);
        replacement[self.len..new_len].copy_from_slice(bytes);

        #[cfg(test)]
        let old_len = self.len;
        let mut old = core::mem::replace(&mut self.storage, replacement);
        old.as_mut_slice().zeroize();
        old.spare_capacity_mut().zeroize();
        #[cfg(test)]
        if let Some(observer) = self.growth_observer.as_mut() {
            observer(&old, old_len);
        }
        drop(old);

        self.len = new_len;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn push_from_slice(&mut self, bytes: &[u8]) {
        let result = self.try_push_from_slice(bytes);
        assert!(result.is_ok());
    }

    pub(crate) fn try_push_char(&mut self, scalar: char) -> Result<(), ()> {
        let mut encoded = [0u8; 4];
        let bytes = scalar.encode_utf8(&mut encoded).as_bytes();
        let result = self.try_push_from_slice(bytes);
        encoded.zeroize();
        result
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.storage[..self.len]
    }

    /// Wipes decoded bytes and clears the logical length while retaining the
    /// protected allocation for reuse by the next field.
    pub(crate) fn wipe_and_clear(&mut self) {
        let len = self.len;
        self.storage[..len].zeroize();
        #[cfg(test)]
        if let Some(observer) = self.reset_observer.as_mut() {
            observer(&self.storage[..len]);
        }
        self.len = 0;
    }

    #[cfg(test)]
    pub(crate) fn allocation_ptr(&self) -> usize {
        self.storage.as_ptr() as usize
    }

    #[cfg(test)]
    pub(crate) fn allocation_len(&self) -> usize {
        self.storage.len()
    }

    #[cfg(test)]
    pub(crate) fn allocation_capacity(&self) -> usize {
        self.storage.capacity()
    }

    /// Converts a bounded prefix to text, removing only an incomplete final
    /// UTF-8 code point. Any other invalid sequence remains an error.
    pub(crate) fn into_prefix_text(mut self) -> Result<SensitiveText, Self> {
        let valid_up_to = match core::str::from_utf8(self.as_bytes()) {
            Ok(_) => None,
            Err(error) if error.error_len().is_none() => Some(error.valid_up_to()),
            Err(_) => return Err(self),
        };
        if let Some(valid_up_to) = valid_up_to {
            self.storage[valid_up_to..self.len].zeroize();
            self.len = valid_up_to;
        }
        self.into_text()
    }

    /// Converts accumulated bytes to text without lossy conversion.
    ///
    /// Keeps `storage.len() == storage.capacity()` so both initialized content
    /// and trailing spare bytes remain zeroized and observable on drop.
    pub(crate) fn into_text(self) -> Result<SensitiveText, Self> {
        match core::str::from_utf8(self.as_bytes()) {
            Ok(_) => Ok(SensitiveText { buffer: self }),
            Err(_) => Err(self),
        }
    }
}

impl Drop for SensitiveBuffer {
    fn drop(&mut self) {
        #[cfg(test)]
        let observed_len = self.len;

        self.storage.as_mut_slice().zeroize();
        self.storage.spare_capacity_mut().zeroize();
        #[cfg(test)]
        if let Some(mut observer) = self.observer.take() {
            observer(&self.storage[..observed_len]);
        }
        #[cfg(test)]
        if let Some(mut observer) = self.full_drop_observer.take() {
            observer(&self.storage, observed_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::{GrowthObserver, ResetObserver, SensitiveBuffer};

    #[test]
    fn growth_wipes_old_initialized_and_spare_bytes_before_release() -> Result<(), ()> {
        let released = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let log = Rc::clone(&released);
        let growth: GrowthObserver = Box::new(move |old: &[u8], old_len: usize| {
            log.borrow_mut()
                .push((old.len(), old.iter().all(|byte| *byte == 0)));
            assert!(old_len <= old.len());
        });
        let mut buffer = SensitiveBuffer::new_observed_full(None, Some(growth), None);
        buffer.try_push_from_slice(b"abcd")?;
        let first_ptr = buffer.allocation_ptr();
        buffer.try_push_from_slice(b"efghij")?;
        assert_ne!(buffer.allocation_ptr(), first_ptr);
        assert_eq!(buffer.as_bytes(), b"abcdefghij");
        let entries = released.borrow();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], (0, true));
        assert_eq!(entries[1], (4, true));
        Ok(())
    }

    #[test]
    fn growth_wipes_full_previous_capacity_including_unused_spare() -> Result<(), ()> {
        let released = Rc::new(RefCell::new(Vec::<(usize, usize, bool)>::new()));
        let log = Rc::clone(&released);
        let growth: GrowthObserver = Box::new(move |old: &[u8], old_len: usize| {
            log.borrow_mut()
                .push((old.len(), old_len, old.iter().all(|byte| *byte == 0)));
        });
        let mut buffer = SensitiveBuffer::new_observed_full(None, Some(growth), None);
        buffer.try_push_from_slice(b"abc")?;
        buffer.try_push_from_slice(b"de")?;
        buffer.try_push_from_slice(b"fgh")?;
        let entries = released.borrow();
        assert!(!entries.is_empty());
        for &(allocation_len, old_len, zeroed) in entries.iter() {
            assert!(zeroed);
            assert!(allocation_len >= old_len);
        }
        assert!(
            entries
                .iter()
                .any(|&(allocation_len, old_len, zeroed)| { allocation_len > old_len && zeroed })
        );
        assert!(entries.contains(&(6, 5, true)));
        Ok(())
    }

    #[test]
    fn reset_wipes_decoded_bytes_and_reuses_protected_allocation() -> Result<(), ()> {
        let resets = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let log = Rc::clone(&resets);
        let reset: ResetObserver = Box::new(move |bytes: &[u8]| {
            log.borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let mut buffer = SensitiveBuffer::new_observed_full(None, None, Some(reset));
        buffer.try_push_from_slice(b"synthetic-secret")?;
        let ptr = buffer.allocation_ptr();
        let allocation_len = buffer.allocation_len();
        buffer.wipe_and_clear();
        assert!(buffer.is_empty());
        let entries = resets.borrow();
        assert_eq!(entries[0], (16, true));
        drop(entries);

        buffer.try_push_from_slice(b"next")?;
        assert_eq!(buffer.allocation_ptr(), ptr);
        assert_eq!(buffer.allocation_len(), allocation_len);
        assert_eq!(buffer.as_bytes(), b"next");
        Ok(())
    }
}
