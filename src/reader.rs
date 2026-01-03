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

    pub fn read_all(&mut self) -> &'a [u8] {
        let begin = self.index;
        self.index = self.buffer.len();
        &self.buffer[begin..self.index]
    }

    pub fn read_up_to_here(&self) -> &'a [u8] {
        &self.buffer[0..self.index]
    }
}
