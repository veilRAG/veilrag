use core::fmt;

use zeroize::Zeroize;

#[cfg(test)]
pub(crate) type DropObserver = Box<dyn FnMut(&[u8])>;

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
    bytes: Vec<u8>,
    #[cfg(test)]
    observer: Option<DropObserver>,
}

impl SensitiveBuffer {
    #[cfg(not(test))]
    pub(crate) fn new() -> Self {
        Self {
            bytes: Vec::new(),
            #[cfg(test)]
            observer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_observed(observer: Option<DropObserver>) -> Self {
        Self {
            bytes: Vec::new(),
            observer,
        }
    }

    pub(crate) fn push_from_slice(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Converts accumulated bytes to text without lossy conversion.
    ///
    /// On invalid UTF-8, the recovered `FromUtf8Error::into_bytes()` buffer is
    /// returned in a sensitive wrapper so the caller drops and wipes it.
    pub(crate) fn into_text(mut self) -> Result<SensitiveText, Self> {
        let bytes = core::mem::take(&mut self.bytes);
        #[cfg(test)]
        let observer = self.observer.take();

        match String::from_utf8(bytes) {
            Ok(text) => {
                let validated = text.into_bytes();
                #[cfg(test)]
                let buffer = Self {
                    bytes: validated,
                    observer,
                };
                #[cfg(not(test))]
                let buffer = Self { bytes: validated };
                Ok(SensitiveText { buffer })
            }
            Err(error) => {
                let recovered = error.into_bytes();
                #[cfg(test)]
                let buffer = Self {
                    bytes: recovered,
                    observer,
                };
                #[cfg(not(test))]
                let buffer = Self { bytes: recovered };
                Err(buffer)
            }
        }
    }
}

impl Drop for SensitiveBuffer {
    fn drop(&mut self) {
        #[cfg(test)]
        let observed_len = self.bytes.len();

        self.bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        if let Some(mut observer) = self.observer.take() {
            observer(&self.bytes[..observed_len]);
        }
        self.bytes.spare_capacity_mut().zeroize();
        self.bytes.clear();
    }
}
