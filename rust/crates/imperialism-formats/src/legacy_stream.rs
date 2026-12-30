pub(crate) struct LegacyStream<'a> {
    // Some(&[]) is a complete read to the end. None records a short read
    // permanently, including one inside a fixed-size array initializer.
    remaining: Option<&'a [u8]>,
    pub(crate) save_version: u32,
}

impl<'a> LegacyStream<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self {
            remaining: Some(bytes),
            save_version: crate::legacy_save::SAVE_FORMAT_VERSION,
        }
    }

    pub(crate) fn is_truncated(&self) -> bool {
        self.remaining.is_none()
    }

    /// Collection lengths come from the file. Bound allocation and iteration
    /// before materializing any records, including after an earlier short read.
    pub(crate) fn read_list_count(&mut self, minimum_bytes: usize) -> u32 {
        let count = self.read_le_u32();
        self.checked_count(count, minimum_bytes)
    }

    pub(crate) fn read_short_count(&mut self, minimum_bytes: usize) -> u32 {
        let count = self.read_le_u16();
        self.checked_count(u32::from(count), minimum_bytes)
    }

    /// Lists with a 16-bit count still need the same allocation bound as longer lists.
    pub(crate) fn read_short_list<T>(
        &mut self,
        minimum_bytes: usize,
        mut read: impl FnMut(&mut Self) -> T,
    ) -> Vec<T> {
        (0..self.read_short_count(minimum_bytes))
            .map(|_| read(self))
            .collect()
    }

    fn checked_count(&mut self, count: u32, minimum_bytes: usize) -> u32 {
        let available = self.remaining.unwrap_or_default().len();
        if count != 0 && (minimum_bytes == 0 || count as usize > available / minimum_bytes) {
            self.remaining = None;
            return 0;
        }
        count
    }

    pub(crate) fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (bytes, rest) = self.remaining.take()?.split_at_checked(length)?;
        self.remaining = Some(rest);
        Some(bytes)
    }

    // Fixed-width fields can finish building their record after EOF. The
    // enclosing decoder must discard it if is_truncated() is true.
    pub(crate) fn read_array<const N: usize>(&mut self) -> [u8; N] {
        match self.read_bytes(N) {
            Some(bytes) => bytes.try_into().expect("read_bytes returned N bytes"),
            None => [0; N],
        }
    }

    pub(crate) fn skip(&mut self, length: usize) {
        let _ = self.read_bytes(length);
    }

    pub(crate) fn read_u8(&mut self) -> u8 {
        self.read_array::<1>()[0]
    }

    pub(crate) fn read_i8(&mut self) -> i8 {
        self.read_u8() as i8
    }

    pub(crate) fn read_le_u16(&mut self) -> u16 {
        u16::from_le_bytes(self.read_array())
    }

    pub(crate) fn read_le_i16(&mut self) -> i16 {
        i16::from_le_bytes(self.read_array())
    }

    pub(crate) fn read_le_u32(&mut self) -> u32 {
        u32::from_le_bytes(self.read_array())
    }

    pub(crate) fn read_le_i32(&mut self) -> i32 {
        i32::from_le_bytes(self.read_array())
    }

    /// Zero-initialized fields that were absent before the given save version.
    pub(crate) fn read_le_i32_since(&mut self, version: u32) -> i32 {
        if self.save_version >= version {
            self.read_le_i32()
        } else {
            0
        }
    }

    pub(crate) fn read_be_i16(&mut self) -> i16 {
        i16::from_be_bytes(self.read_array())
    }

    pub(crate) fn read_be_i32(&mut self) -> i32 {
        i32::from_be_bytes(self.read_array())
    }

    /// Reads the compact length used by MFC `CArchive` for serialized ANSI `CString`s.
    pub(crate) fn read_mfc_string(&mut self) -> String {
        let byte_length = self.read_u8();
        let length = if byte_length != u8::MAX {
            usize::from(byte_length)
        } else {
            let word_length = self.read_le_u16();
            if word_length != u16::MAX {
                usize::from(word_length)
            } else {
                self.read_le_u32() as usize
            }
        };
        crate::windows_1252::decode(self.read_bytes(length).unwrap_or_default())
    }
}

pub(crate) struct LegacyWriter {
    bytes: Vec<u8>,
}

impl LegacyWriter {
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    pub(crate) fn write_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn write_i8(&mut self, value: i8) {
        self.write_u8(value as u8);
    }

    pub(crate) fn write_le_u16(&mut self, value: u16) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub(crate) fn write_le_i16(&mut self, value: i16) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub(crate) fn write_le_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub(crate) fn write_le_i32(&mut self, value: i32) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub(crate) fn write_be_i16(&mut self, value: i16) {
        self.write_bytes(&value.to_be_bytes());
    }

    pub(crate) fn write_be_i32(&mut self, value: i32) {
        self.write_bytes(&value.to_be_bytes());
    }

    pub(crate) fn write_be_u32(&mut self, value: u32) {
        self.write_bytes(&value.to_be_bytes());
    }

    pub(crate) fn write_f64_le(&mut self, value: f64) {
        self.write_bytes(&value.to_le_bytes());
    }

    pub(crate) fn write_fixed_text(&mut self, text: &str, length: usize) {
        let end = self.bytes.len() + length;
        self.bytes
            .extend(crate::windows_1252::encode(text).take(length));
        self.bytes.resize(end, 0);
    }

    pub(crate) fn write_mfc_string(&mut self, text: &str) {
        let length = text.chars().count();
        if length < usize::from(u8::MAX) {
            self.write_u8(length as u8);
        } else if length < usize::from(u16::MAX) {
            self.write_u8(u8::MAX);
            self.write_le_u16(length as u16);
        } else {
            self.write_u8(u8::MAX);
            self.write_le_u16(u16::MAX);
            self.write_le_u32(length as u32);
        }
        self.bytes.extend(crate::windows_1252::encode(text));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_strings_use_retail_byte_counts_for_localized_names() {
        let mut writer = LegacyWriter::new();
        writer.write_fixed_text("Köln", 4);
        writer.write_mfc_string("L’Haÿ");
        let bytes = writer.into_bytes();
        assert_eq!(&bytes, b"K\xf6ln\x05L\x92Ha\xff");
        assert_eq!(LegacyStream::new(&bytes[4..]).read_mfc_string(), "L’Haÿ");
    }

    #[test]
    fn list_counts_are_bounded_by_the_remaining_record_bytes() {
        let mut valid = LegacyStream::new(&[2, 0, 0, 0, 1, 2, 3, 4]);
        assert_eq!(valid.read_list_count(2), 2);
        assert_eq!(valid.read_le_u32(), 0x04030201);
        assert!(!valid.is_truncated());

        let mut too_many = LegacyStream::new(&[0xff; 8]);
        assert_eq!(too_many.read_list_count(4), 0);
        assert!(too_many.is_truncated());
        let mut too_short = LegacyStream::new(&[2, 0, 1, 2, 3]);
        assert_eq!(too_short.read_short_count(2), 0);
        assert!(too_short.is_truncated());
        let mut zero_width = LegacyStream::new(&[1, 0, 0, 0]);
        assert_eq!(zero_width.read_list_count(0), 0);
        assert!(zero_width.is_truncated());
    }

    #[test]
    fn reads_all_mfc_string_length_forms() {
        let bytes = [
            3, b'o', b'n', b'e', 0xff, 4, 0, b't', b'e', b's', b't', 0xff, 0xff, 0xff, 2, 0, 0, 0,
            b'o', b'k',
        ];
        let mut stream = LegacyStream::new(&bytes);
        assert_eq!(stream.read_mfc_string(), "one");
        assert_eq!(stream.read_mfc_string(), "test");
        assert_eq!(stream.read_mfc_string(), "ok");
    }

    #[test]
    fn writes_all_mfc_string_length_forms() {
        let short = "a".repeat(254);
        let u8_max = "b".repeat(255);
        let u16_max_minus_one = "c".repeat(65_534);
        let u16_max = "d".repeat(65_535);

        let mut writer = LegacyWriter::new();
        writer.write_mfc_string(&short);
        writer.write_mfc_string(&u8_max);
        writer.write_mfc_string(&u16_max_minus_one);
        writer.write_mfc_string(&u16_max);
        let bytes = writer.into_bytes();

        let mut offset = 0;
        assert_eq!(bytes[offset], 254);
        offset += 1;
        assert_eq!(&bytes[offset..offset + 254], short.as_bytes());
        offset += 254;

        assert_eq!(bytes[offset], u8::MAX);
        offset += 1;
        assert_eq!(&bytes[offset..offset + 2], 255_u16.to_le_bytes());
        offset += 2;
        assert_eq!(&bytes[offset..offset + 255], u8_max.as_bytes());
        offset += 255;

        assert_eq!(bytes[offset], u8::MAX);
        offset += 1;
        assert_eq!(&bytes[offset..offset + 2], 65_534_u16.to_le_bytes());
        offset += 2;
        assert_eq!(
            &bytes[offset..offset + 65_534],
            u16_max_minus_one.as_bytes()
        );
        offset += 65_534;

        assert_eq!(bytes[offset], u8::MAX);
        offset += 1;
        assert_eq!(&bytes[offset..offset + 2], u16::MAX.to_le_bytes());
        offset += 2;
        assert_eq!(&bytes[offset..offset + 4], 65_535_u32.to_le_bytes());
        offset += 4;
        assert_eq!(&bytes[offset..offset + 65_535], u16_max.as_bytes());
        offset += 65_535;
        assert_eq!(offset, bytes.len());
    }
}
