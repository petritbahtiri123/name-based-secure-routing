//! P2C operates only on a pre-authorized benchmark channel. Both peers must
//! explicitly select the same mode. No retry or per-stream legacy fallback.
use nbsr_transport::{
    AuthenticatedConnection, ControlStream, STREAM_CREDIT_LOW_WATERMARK, SharedControlSession,
    StreamCreditRefill,
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Legacy,
    Credit,
}

pub fn parse(args: &[String]) -> Result<Mode, &'static str> {
    let mut mode = None;
    for (i, arg) in args.iter().enumerate() {
        if arg.starts_with("--admission-") {
            if arg != "--admission-mode" || mode.is_some() {
                return Err("unsupported or repeated admission option");
            }
            mode = Some(match args.get(i + 1).map(String::as_str) {
                Some("legacy") => Mode::Legacy,
                Some("credit-v1") if cfg!(feature = "benchmark-harness") => Mode::Credit,
                _ => return Err("invalid admission mode"),
            });
        }
    }
    if mode.is_some() && args.iter().any(|arg| arg.starts_with("--p2d-")) {
        return Err("P2C and P2D cannot share a shard");
    }
    Ok(mode.unwrap_or(Mode::Legacy))
}

pub fn validate(samples: u64, bytes: usize, rate: f64) {
    assert!((1..=8000).contains(&samples) && bytes == 1024);
    assert!(rate.is_finite() && (1.0..=1_000_000.0).contains(&rate));
}

pub struct Measurement {
    pub reply: Vec<u8>,
    pub admitted: Instant,
    pub completed: Instant,
    pub cleanup_ns: u128,
    pub refill_ns: u128,
}

// One outstanding operation, as in P2B. Failure ends the entire shard, so a
// timed-out control exchange cannot leave a reusable desynchronized session.
pub async fn exchange(
    connection: &AuthenticatedConnection,
    session: &SharedControlSession,
    control: &mut ControlStream,
    channel: [u8; 16],
    request: Option<&[u8]>,
    ordinal: u64,
) -> Measurement {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = if request.is_some() {
            connection
                .open_credited_session_stream(session, channel)
                .await
        } else {
            connection
                .accept_credited_session_stream(session, channel)
                .await
        }
        .expect("P2C admission failed");
        let id = stream.id();
        session
            .inspect(|s| s.application_stream_permit(channel, id))
            .expect("live credit permit");
        let admitted = Instant::now();
        let result = match request {
            Some(bytes) => stream.send_and_receive(bytes).await,
            None => stream.echo_once().await,
        };
        let completed = Instant::now();
        drop(stream);
        let state = session.update(|s| {
            s.release_stream(channel, id).expect("release live stream");
            while s.pop_audit_event().is_some() {}
            s.stream_credit_snapshot(channel).expect("live channel")
        });
        let cleanup_ns = completed.elapsed().as_nanos();
        let reply = result.expect("P2C transaction failed");
        assert_eq!(reply.as_slice(), &[0x5a; 1024]);
        assert_eq!(state.replay_entries as u64, ordinal + 1);
        let mut refill_ns = 0;
        if state.remaining_credits <= STREAM_CREDIT_LOW_WATERMARK {
            let start = Instant::now();
            let epoch = state.current_epoch.checked_add(1).expect("epoch exhausted");
            let refill = StreamCreditRefill {
                channel_id: channel,
                epoch,
            };
            if request.is_some() {
                assert_eq!(state.pending_refill, Some(epoch));
                control
                    .send_stream_credit_refill_request(refill)
                    .await
                    .unwrap();
                assert_eq!(
                    control.receive_stream_credit_refill_grant().await.unwrap(),
                    refill
                );
                session
                    .update(|s| s.confirm_stream_credit_refill(channel, epoch))
                    .unwrap();
            } else {
                assert_eq!(
                    control
                        .receive_stream_credit_refill_request()
                        .await
                        .unwrap(),
                    refill
                );
                session
                    .update(|s| s.grant_stream_credit_refill(channel, epoch))
                    .unwrap();
                control
                    .send_stream_credit_refill_grant(refill)
                    .await
                    .unwrap();
            }
            session
                .update(|s| s.retire_stream_credit_epoch(channel, state.current_epoch))
                .unwrap();
            refill_ns = start.elapsed().as_nanos();
        }
        Measurement {
            reply,
            admitted,
            completed,
            cleanup_ns,
            refill_ns,
        }
    })
    .await
    .expect("P2C admission/transaction deadline exceeded")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2c_mode_is_explicit_and_unambiguous() {
        let mode = |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert_eq!(mode(""), Ok(Mode::Legacy));
        assert_eq!(mode("--admission-mode legacy"), Ok(Mode::Legacy));
        assert_eq!(
            mode("--admission-mode credit-v1").is_ok(),
            cfg!(feature = "benchmark-harness")
        );
        for args in [
            "--admission-mode parallel --admission-window 2",
            "--admission-mode credit-v1 --admission-window 2",
            "--admission-mode parallel --admission-window 1 --admission-window 2",
            "--admission-mode",
            "--admission-mode credit-v2",
            "--admission-mode=credit-v1",
            "--admission-mode legacy --admission-mode credit-v1",
            "--admission-window 8",
            "--admission-mode legacy --p2d-mode after",
            "--admission-mode parallel",
        ] {
            assert!(mode(args).is_err());
        }
    }
}
