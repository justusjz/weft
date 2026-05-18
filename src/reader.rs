pub struct Reader<'a> {
    buffer: &'a [u8],
    index: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buffer: &'a [u8]) -> Reader<'a> {
        Reader { buffer, index: 0 }
    }

    /// Read exactly `len` bytes from this reader. If there are too few
    /// bytes left, it returns `None`.
    pub fn read(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.index + len > self.buffer.len() {
            None
        } else {
            let begin = self.index;
            self.index += len;
            Some(&self.buffer[begin..self.index])
        }
    }

    /// Read a u8 from this reader. If there are too few bytes left,
    /// it returns `None`.
    pub fn read_u8(&mut self) -> Option<u8> {
        Some(self.read(1)?[0])
    }

    /// Read a u32 from this reader. If there are too few bytes left,
    /// it returns `None`.
    pub fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.read(4)?.try_into().unwrap()))
    }

    /// Read a u64 from this reader. If there are too few bytes left,
    /// it returns `None`.
    pub fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.read(8)?.try_into().unwrap()))
    }

    /// Read a u128 from this reader. If there are too few bytes left,
    /// it returns `None`.
    pub fn read_u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.read(16)?.try_into().unwrap()))
    }

    /// Read all remaining bytes from this reader. This cannot fail.
    pub fn read_all(&mut self) -> &'a [u8] {
        let begin = self.index;
        self.index = self.buffer.len();
        &self.buffer[begin..self.index]
    }

    /// Read all bytes from the reader again that have already been read.
    pub fn read_up_to_here(&self) -> &'a [u8] {
        &self.buffer[0..self.index]
    }
}
