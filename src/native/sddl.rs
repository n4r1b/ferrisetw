use std::fmt::Write;
use std::str::Utf8Error;
use windows::Win32::Foundation::ERROR_INVALID_SID;

/// SDDL native error
#[derive(Debug)]
pub enum SddlNativeError {
    /// Represents an error decoding a SID string as UTF-8.
    ///
    /// The SID parser no longer emits this variant: SIDs are now formatted directly rather than
    /// decoded from `ConvertSidToStringSidA`'s output. It is kept for compatibility, and can still
    /// be constructed through `From<Utf8Error>`.
    SidParseError(Utf8Error),
    /// Represents an standard IO Error
    IoError(std::io::Error),
}

impl std::error::Error for SddlNativeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SidParseError(error) => Some(error),
            Self::IoError(error) => Some(error),
        }
    }
}

impl From<Utf8Error> for SddlNativeError {
    fn from(err: Utf8Error) -> Self {
        SddlNativeError::SidParseError(err)
    }
}

impl std::fmt::Display for SddlNativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SidParseError(e) => write!(f, "sid parse error {}", e),
            Self::IoError(e) => write!(f, "i/o error {}", e),
        }
    }
}

pub(crate) type SddlResult<T> = Result<T, SddlNativeError>;

/// `SID_REVISION` from winnt.h
const SID_REVISION: u8 = 1;
/// `SID_MAX_SUB_AUTHORITIES` from winnt.h
const SID_MAX_SUB_AUTHORITIES: usize = 15;
/// Revision (1 byte), SubAuthorityCount (1 byte), IdentifierAuthority (6 bytes, big-endian)
pub(crate) const SID_HEADER_SIZE: usize = 8;

/// Formats a binary SID as its `S-1-<authority>-<sub>...` string, the same string
/// `ConvertSidToStringSidA` returns.
///
/// This avoids the `LocalAlloc`/`LocalFree` and copy that `ConvertSidToStringSidA` costs per
/// call, and reads the SID byte by byte, so `sid` does not need to be aligned.
///
/// `sid` must hold exactly the SID: its 8-byte header followed by `SubAuthorityCount` 4-byte
/// little-endian sub-authorities. Like `ConvertSidToStringSidA`, an unknown revision or a count
/// above `SID_MAX_SUB_AUTHORITIES` fails with `ERROR_INVALID_SID`; so does a slice whose length
/// does not match the count.
pub(crate) fn sid_to_string(sid: &[u8]) -> SddlResult<String> {
    let invalid_sid = || {
        SddlNativeError::IoError(std::io::Error::from_raw_os_error(
            ERROR_INVALID_SID.0 as i32,
        ))
    };

    if sid.len() < SID_HEADER_SIZE {
        return Err(invalid_sid());
    }
    let (header, sub_authorities) = sid.split_at(SID_HEADER_SIZE);
    let count = usize::from(header[1]);
    if header[0] != SID_REVISION
        || count > SID_MAX_SUB_AUTHORITIES
        || sub_authorities.len() != count * 4
    {
        return Err(invalid_sid());
    }

    let authority = header[2..]
        .iter()
        .fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte));

    // "S-1-" + "0x" + 12 hex digits + count * ("-" + 10 digits)
    let mut out = String::with_capacity(18 + count * 11);
    out.push_str("S-1-");
    // Authorities that fit in 32 bits are written in decimal, larger ones as 0x followed by
    // uppercase hex without leading zeros (not the 12 digits the 6-byte field suggests). This
    // matches ConvertSidToStringSid, which the tests below check.
    if authority <= u64::from(u32::MAX) {
        push_decimal(&mut out, authority as u32);
    } else {
        // Writing to a String cannot fail.
        let _ = write!(out, "0x{:X}", authority);
    }
    for sub_authority in sub_authorities.chunks_exact(4) {
        out.push('-');
        push_decimal(
            &mut out,
            u32::from_le_bytes([
                sub_authority[0],
                sub_authority[1],
                sub_authority[2],
                sub_authority[3],
            ]),
        );
    }
    Ok(out)
}

/// Appends `value` in decimal. Cheaper than `write!(out, "{}", value)`, which goes through the
/// `core::fmt` machinery for every sub-authority.
fn push_decimal(out: &mut String, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    // Only ASCII digits were written, so this cannot fail.
    out.push_str(std::str::from_utf8(&digits[start..]).unwrap_or_default());
}

#[cfg(test)]
mod test {
    use super::*;
    use windows::core::{PCSTR, PSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidA, ConvertStringSidToSidA};
    use windows::Win32::Security::{GetLengthSid, PSID};

    /// Builds a SID: revision, sub-authority count, a 6-byte big-endian identifier authority,
    /// then the sub-authorities. The count byte is the real count truncated to a byte, so
    /// over-long SIDs can be built for the invalid cases.
    fn make_sid(revision: u8, authority: u64, sub_authorities: &[u32]) -> Vec<u8> {
        let mut sid = vec![revision, sub_authorities.len() as u8];
        sid.extend_from_slice(&authority.to_be_bytes()[2..]);
        for sub_authority in sub_authorities {
            sid.extend_from_slice(&sub_authority.to_le_bytes());
        }
        sid
    }

    /// Formats a SID with ConvertSidToStringSidA, the reference `sid_to_string` must match.
    /// On failure, returns the Win32 error code.
    fn api_sid_string(sid: &[u8]) -> Result<String, i32> {
        // ConvertSidToStringSidA expects an aligned SID.
        let mut aligned = vec![0u32; sid.len().div_ceil(4)];
        for (index, chunk) in sid.chunks(4).enumerate() {
            let mut bytes = [0u8; 4];
            bytes[..chunk.len()].copy_from_slice(chunk);
            aligned[index] = u32::from_ne_bytes(bytes);
        }
        let mut text = PSTR::null();
        unsafe {
            if let Err(e) = ConvertSidToStringSidA(PSID(aligned.as_mut_ptr().cast()), &mut text) {
                // The error is HRESULT_FROM_WIN32(code); the Win32 code is the low 16 bits.
                return Err(e.code().0 & 0xFFFF);
            }
            let result = std::ffi::CStr::from_ptr(text.0.cast())
                .to_str()
                .unwrap()
                .to_owned();
            LocalFree(Some(HLOCAL(text.0.cast())));
            Ok(result)
        }
    }

    fn sid_from_string(text: &str) -> Vec<u8> {
        let text = std::ffi::CString::new(text).unwrap();
        let mut psid = PSID::default();
        unsafe {
            ConvertStringSidToSidA(PCSTR(text.as_ptr().cast()), &mut psid).unwrap();
            let length = GetLengthSid(psid) as usize;
            let bytes = std::slice::from_raw_parts(psid.0 as *const u8, length).to_vec();
            LocalFree(Some(HLOCAL(psid.0)));
            bytes
        }
    }

    fn assert_matches_api(sid: &[u8]) {
        assert_eq!(
            sid_to_string(sid).unwrap(),
            api_sid_string(sid).unwrap(),
            "SID bytes {:02X?}",
            sid
        );
    }

    #[test]
    fn matches_convert_sid_to_string_sid() {
        for text in [
            "S-1-0-0",
            "S-1-1-0",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-16-12288",
            "S-1-5-21-3623811015-3361044348-30300820-1013",
            "S-1-15-2-1430448594-2639229838-973813799-439329657-1197984847-4069167804-1277922394",
        ] {
            let sid = sid_from_string(text);
            assert_eq!(sid_to_string(&sid).unwrap(), text);
            assert_matches_api(&sid);
        }

        // No sub-authorities, and the maximum of 15.
        assert_matches_api(&make_sid(1, 5, &[]));
        assert_matches_api(&make_sid(1, 5, &[u32::MAX; SID_MAX_SUB_AUTHORITIES]));

        // Every boundary where the number of decimal digits changes.
        let mut boundaries = vec![0u32];
        let mut power = 1u32;
        while let Some(next) = power.checked_mul(10) {
            boundaries.extend_from_slice(&[next - 1, next]);
            power = next;
        }
        boundaries.push(u32::MAX);
        for chunk in boundaries.chunks(SID_MAX_SUB_AUTHORITIES) {
            assert_matches_api(&make_sid(1, 9, chunk));
        }
        for &authority in &boundaries {
            assert_matches_api(&make_sid(1, u64::from(authority), &[7]));
        }
    }

    #[test]
    fn writes_authorities_above_32_bits_as_unpadded_uppercase_hex() {
        for (authority, expected) in [
            (0x0000_0000_FFFF_FFFFu64, "S-1-4294967295-7"),
            (0x0000_0001_0000_0000, "S-1-0x100000000-7"),
            (0x0000_000A_0000_0000, "S-1-0xA00000000-7"),
            (0x0000_00AB_CDEF_0123, "S-1-0xABCDEF0123-7"),
            (0x0000_FFFF_0000_0000, "S-1-0xFFFF00000000-7"),
            (0x0000_FFFF_FFFF_FFFF, "S-1-0xFFFFFFFFFFFF-7"),
        ] {
            let sid = make_sid(1, authority, &[7]);
            // Pin the format, and check Windows still agrees with it.
            assert_eq!(api_sid_string(&sid).unwrap(), expected);
            assert_eq!(sid_to_string(&sid).unwrap(), expected);
        }
    }

    #[test]
    fn formats_the_longest_possible_sid() {
        let sid = make_sid(1, 0xFFFF_FFFF_FFFF, &[u32::MAX; SID_MAX_SUB_AUTHORITIES]);
        let result = sid_to_string(&sid).unwrap();
        assert_eq!(result, api_sid_string(&sid).unwrap());
        // "S-1-0xFFFFFFFFFFFF" + 15 * "-4294967295"
        assert_eq!(result.len(), 18 + 15 * 11);
    }

    #[test]
    fn reads_a_sid_at_an_unaligned_address() {
        let sid = make_sid(1, 5, &[21, 3623811015, 3361044348, 30300820, 1013]);
        let mut buffer = vec![0u8];
        buffer.extend_from_slice(&sid);
        assert_eq!(
            sid_to_string(&buffer[1..]).unwrap(),
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        );
    }

    fn assert_invalid(sid: &[u8]) {
        match sid_to_string(sid) {
            Err(SddlNativeError::IoError(e)) => {
                assert_eq!(e.raw_os_error(), Some(ERROR_INVALID_SID.0 as i32))
            }
            other => panic!(
                "expected ERROR_INVALID_SID for {:02X?}, got {:?}",
                sid, other
            ),
        }
    }

    #[test]
    fn rejects_sids_that_convert_sid_to_string_sid_rejects() {
        // Unknown revisions, and more sub-authorities than a SID can hold, fail with the same
        // error as the API.
        let mut invalid = Vec::new();
        for revision in [0, 2, 255] {
            invalid.push(make_sid(revision, 5, &[18]));
        }
        for count in [SID_MAX_SUB_AUTHORITIES + 1, 255] {
            invalid.push(make_sid(1, 5, &vec![1; count]));
        }
        for sid in &invalid {
            assert_eq!(
                api_sid_string(sid),
                Err(ERROR_INVALID_SID.0 as i32),
                "{:02X?}",
                sid
            );
            assert_invalid(sid);
        }
    }

    #[test]
    fn rejects_a_slice_that_does_not_match_the_sub_authority_count() {
        let sid = make_sid(1, 5, &[21, 1000]);
        for length in 0..sid.len() {
            assert_invalid(&sid[..length]);
        }
        let mut long = sid.clone();
        long.push(0);
        assert_invalid(&long);
    }
}
