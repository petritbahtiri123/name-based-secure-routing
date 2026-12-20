// Included only by the staged candidate. Prepared; NOT compiled or run.
#[test]
fn bounded_events_never_overwrite() {
    let mut e=Edges::default();
    for i in 0..16 { e.push(1,i,i,i+1); }
    let original=e.events;
    e.push(2,17,100,101);
    assert_eq!(e.events,original);
    assert_eq!(e.len,16);
    assert_eq!(e.overflow,1);
}
#[test]
fn reversed_local_interval_is_unknown() {
    let mut e=Edges::default();e.push(1,0,9,8);
    assert_eq!(e.invalid,1);
}
#[test]
fn wake_inside_poll_preserves_both_intervals() {
    let mut e=Edges::default();
    e.push(3,1,3,4); // Wake callback records while the poll is active.
    e.push(1,1,2,5); // Poll record appended when that poll returns.
    assert_eq!(e.events[0],[3,1,3,4]);
    assert_eq!(e.events[1],[1,1,2,5]);
    assert_eq!(e.invalid,0); // Append order is NOT timestamp order.
}
