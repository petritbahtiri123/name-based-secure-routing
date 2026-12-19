// Bounded coalescing for the benchmark transport only.
pub(crate) const CAP: usize = 4 + 12 + 1024 + 16;

pub(crate) fn small_frame<'a>(wire: &[u8], buf: &'a mut [u8; CAP]) -> Option<&'a [u8]> {
    if wire.len() > CAP - 4 {
        return None;
    }
    buf[..4].copy_from_slice(&(wire.len() as u32).to_be_bytes());
    buf[4..4 + wire.len()].copy_from_slice(wire);
    Some(&buf[..4 + wire.len()])
}

/// Every frame of the fixed 1024-byte workload has the same wire length.
/// Never commit a partially filled buffer or a frame with a different prefix.
pub(crate) fn complete(frame: &[u8; CAP], filled: usize) -> Result<bool, ()> {
    if filled > CAP || (filled >= 4 && frame[..4] != ((CAP-4) as u32).to_be_bytes()) {
        return Err(());
    }
    Ok(filled == CAP)
}

// Validate the first ordered chunk before lending it or staging its prefix.
pub(crate) fn first113(bytes: &[u8], frame: &mut [u8; CAP]) -> Result<bool, ()> {
    if bytes.is_empty() || bytes.len() > CAP { return Err(()); }
    if let Ok(full) = <&[u8; CAP]>::try_from(bytes) {
        return complete(full, CAP);
    }
    frame[..bytes.len()].copy_from_slice(bytes);
    complete(frame, bytes.len())
}
