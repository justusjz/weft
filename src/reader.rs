pub struct Reader<'a> {
    buffer: &'a [u8],
    index: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buffer: &'a [u8]) -> Reader<'a> {
        Reader { buffer, index: 0 }
    }

    pub fn read(&mut self, len: usize) -> &'a [u8] {
        let begin = self.index;
        self.index += len;
        &self.buffer[begin..self.index]
    }

    pub fn read_u8(&mut self) -> u8 {
        self.read(1)[0]
    }

    pub fn read_u32(&mut self) -> u32 {
        u32::from_le_bytes(self.read(4).try_into().unwrap())
    }

    pub fn read_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.read(8).try_into().unwrap())
    }

    pub fn read_u128(&mut self) -> u128 {
        u128::from_le_bytes(self.read(16).try_into().unwrap())
    }

    pub fn read_all(&mut self) -> &'a [u8] {
        let begin = self.index;
        self.index = self.buffer.len();
        &self.buffer[begin..self.index]
    }

    pub fn read_up_to_here(&self) -> &'a [u8] {
        &self.buffer[0..self.index]
    }
}
