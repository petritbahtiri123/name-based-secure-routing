use super::*;
#[test]
fn first_permit_predecessor_survives_later_permits() {
 let mut c=Client::new(4096);let k=Key{stream:4,sequence:1};
 c.permit_at(0,1,0);c.issue_at(0,k,2);
 c.window_boundary(0,10_000_000,false);
 c.preceding_completion(0,10_000_030,Some(10_000_025),10_000_028);c.complete(0);
 c.permit_at(0,10_000_040,10_000_000);c.issue_at(0,Key{stream:4,sequence:2},10_000_045);
 c.preceding_completion(0,10_000_070,Some(10_000_065),25);c.complete(0);
 c.permit_at(0,10_000_080,10_000_000);c.issue_at(0,Key{stream:4,sequence:3},10_000_085);
 c.window_boundary(0,20_000_000,true);
 let (permit,start,previous)=c.first_permit_rows[0].unwrap();
 assert_eq!((permit,start),(10_000_040,10_000_000));let previous=previous.unwrap();
 assert_eq!(previous.key,k);assert_eq!((previous.issued,previous.read,previous.observed),(2,Some(10_000_025),10_000_030));
 assert!(c.json("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").contains("\"first_permits\":[[0,10000000,20000000,10000040,[4,1,2,10000025,10000030,10000028]]]"));
}
#[test]
fn empty_and_skipped_windows_do_not_borrow_a_permit() {
 let mut c=Client::new(4096);c.permit_at(0,1,0);c.issue_at(0,Key{stream:4,sequence:1},2);
 c.window_boundary(0,30_000_000,true);
 assert!(c.first_permit_rows[0].is_some());assert!(c.first_permit_rows[1].is_none());assert!(c.first_permit_rows[2].is_none());
 assert_eq!(c.first_permit_rows.len(),c.window_rows.len());
}
#[test]
fn retention_1024_then_overflow_is_visible() {
 let mut c=Client::new(4096);c.window_boundary(0,10_250_000_000,true);
 assert_eq!(c.window_rows.len(),WINDOW_CAP);assert_eq!(c.first_permit_rows.len(),WINDOW_CAP);assert_eq!(c.window_overflow,1);
}
#[test]
fn first_permit_without_predecessor_is_explicit() {
 let mut c=Client::new(4096);c.permit_at(0,10,0);c.issue_at(0,Key{stream:4,sequence:1},11);c.window_boundary(0,10_000_000,true);
 let row=c.first_permit_rows[0].unwrap();assert_eq!(row.0,10);assert!(row.2.is_none());
}
#[test]
fn maximal_details_leave_two_mib_for_boundary_extension() {
 let mut c=Client::new(4096);let max=u64::MAX;let key=Key{stream:max,sequence:max};
 let previous=Previous{key,issued:max,read:Some(max),observed:max,response:max};
 for _ in 0..4096 {c.rows.push(Expiration{partition:7,first_slot:max,end_slot:max,after_ns:max,through_ns:max,occupant:Some(key)});}
 for i in 0..WINDOW_CAP {
  let snapshot=Some((max,max,Some(previous)));
  if i<TIMING_CAP {c.timings.push(TimingRow{issuance:snapshot,key,issued:max,completed:true,data:Some(ClientTiming{read:max,validated:max,entry:max,completion_observed:max,response:max,residual:max,phases:[[max;12];3]})});}
  c.window_rows.push(window::Row{partition:7,start:max,end:max,gap:max,pending:max,response:max,inflight:max,unknown:max,permits:max,issues:max,completions:max,first:Some(max),complete:true});
  c.first_permit_rows.push(snapshot);
 }
 let bytes=c.json("ffffffffffffffffffffffffffffffff").len();
 println!("MAXIMAL_CLIENT_JSON_BYTES={bytes}");
 assert!(bytes+2*1024*1024+65536<CLIENT_OUTPUT_CAP);
}
