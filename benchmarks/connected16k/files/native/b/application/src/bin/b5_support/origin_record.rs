//! One publisher-side bridge from the existing relative clock to MONOTONIC.
pub(crate) fn bounds(origin:u64, relative:u64, before:u64, after:u64)->Result<(u64,u64), &'static str> {
    if relative<origin || after<before || after-before>1_000_000 {
        return Err("invalid origin clock bracket");
    }
    let elapsed=relative-origin;
    Ok((before.checked_sub(elapsed).ok_or("origin underflow")?,
        after.checked_sub(elapsed).ok_or("origin underflow")?))
}

#[cfg(target_os="linux")]
pub(crate) fn monotonic_ns()->Result<u64,&'static str>{
    let mut t=libc::timespec{tv_sec:0,tv_nsec:0};
    if unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut t)}!=0 || t.tv_sec<0 || !(0..1_000_000_000).contains(&t.tv_nsec){return Err("origin monotonic clock failed")}
    (t.tv_sec as u64).checked_mul(1_000_000_000).and_then(|s|s.checked_add(t.tv_nsec as u64)).ok_or("origin clock overflow")
}
#[cfg(not(target_os="linux"))]
pub(crate) fn monotonic_ns()->Result<u64,&'static str>{Err("origin record requires Linux")}

#[cfg(test)] mod tests{
    use super::*;
    #[test] fn origin_bracket_preserves_both_uncertainties(){assert_eq!(bounds(100,150,1000,1007),Ok((950,957)));}
    #[test] fn invalid_clocks_fail_closed(){for a in [(101,100,1000,1001),(0,0,1001,1000),(0,0,0,1_000_001),(0,100,50,60)]{assert!(bounds(a.0,a.1,a.2,a.3).is_err());}}
}
