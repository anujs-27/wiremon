//! packet_view.rs - Bounds-checked, zero-copy byte cursor for safe network frame traversal.
pub struct PacketView<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> PacketView<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.offset)
    }

    pub fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        let slice = self.buf.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    pub fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.buf.get(self.offset)?;
        self.offset += 1;
        Some(byte)
    }

    pub fn read_u16_be(&mut self) -> Option<u16> {
        let bytes: [u8; 2] = self.read_bytes(2)?.try_into().ok()?;
        Some(u16::from_be_bytes(bytes))
    }

    pub fn read_u32_be(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.read_bytes(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    pub fn peek_u16_be(&self) -> Option<u16> {
        let end = self.offset.checked_add(2)?;
        let slice = self.buf.get(self.offset..end)?;
        let bytes: [u8; 2] = slice.try_into().ok()?;
        Some(u16::from_be_bytes(bytes))
    }

    pub fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.offset.checked_add(len)?;
        self.buf.get(self.offset..end)?;
        self.offset = end;
        Some(())
    }
}
