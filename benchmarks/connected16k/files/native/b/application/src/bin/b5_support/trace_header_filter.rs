//! Filter only frame events that can contain response-header bytes.
pub(super) const FRAME_BYTES:u64=1056;
pub(super) const MAX_FRAME_TOUCHES:u64=4_000_000;
pub(super) fn touches_header(offset: u64, len: u64) -> bool {
    if len == 0 { return false; }
    let position = offset % FRAME_BYTES;
    position < 4 || len > FRAME_BYTES - position
}

#[derive(Default)]
pub(super) struct ObservationBounds {
    max_end: [u64; 8],
    touches: u64,
}

impl ObservationBounds {
    pub(super) fn observe(&mut self, slot: usize, offset: u64, len: u64) -> Result<bool, ()> {
        if slot >= 8 || len > 65535 { return Err(()); }
        let end=offset.checked_add(len).ok_or(())?;
        let touches=if len == 0 { 0 } else { (end-1)/FRAME_BYTES-offset/FRAME_BYTES+1 };
        let total=self.touches.checked_add(touches).ok_or(())?;
        if total>MAX_FRAME_TOUCHES { return Err(()); }
        self.touches=total;
        self.max_end[slot]=self.max_end[slot].max(end);
        Ok(touches_header(offset,len))
    }
    pub(super) fn within_terminals(&self, terminal: &[Option<u64>;8]) -> bool {
        (0..8).all(|i| terminal[i].and_then(|n| n.checked_mul(FRAME_BYTES))
                     .is_some_and(|limit| self.max_end[i]<=limit))
    }
}

#[cfg(test)]
mod tests {
    use super::{touches_header,ObservationBounds};
    const FRAME:u64=1056;

    fn oracle(offset:u64,len:u64)->bool {
        if len==0 {return false}
        let end=offset.checked_add(len).unwrap();
        let mut frame=offset/FRAME;
        while frame*FRAME<end {
            let h=frame*FRAME;
            if offset<h+4 && h<end {return true}
            frame+=1;
        }
        false
    }
    #[test]
    fn zero_and_boundary_fragments() {
        for (offset,len,expected) in [(0,0,false),(0,1,true),(3,1,true),(4,1,false),
            (4,1052,false),(4,1053,true),(1055,1,false),(1055,2,true),(1056,4,true)] {
            assert_eq!(touches_header(offset,len),expected,"{offset} {len}");
        }
    }
    #[test]
    fn matches_interval_oracle_at_many_offsets_and_lengths() {
        let mut state=0xacf65ab21022_u64;
        for _ in 0..200_000 {
            state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let offset=state%1_000_000;
            state=state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len=state%65536;
            assert_eq!(touches_header(offset,len),oracle(offset,len),"{offset} {len}");
        }
    }
    #[test]
    fn dropped_payload_still_enforces_terminal_bounds_and_touch_limits() {
        let mut bounds=ObservationBounds::default();
        assert_eq!(bounds.observe(0,4,100),Ok(false));
        assert_eq!(bounds.observe(0,1056,4),Ok(true));
        assert!(!bounds.within_terminals(&[Some(1);8]));
        assert!(bounds.within_terminals(&[Some(2);8]));
        assert!(bounds.observe(8,0,1).is_err());
        assert!(bounds.observe(0,u64::MAX,1).is_err());
        assert!(bounds.observe(0,0,65536).is_err());
        let mut limited=ObservationBounds::default();
        for _ in 0..63_492 { limited.observe(0,0,65535).unwrap(); }
        assert!(limited.observe(0,0,65535).is_err());
    }
}
