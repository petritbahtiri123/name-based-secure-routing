# NBSR 16k benchmark qualification checkpoint

This directory backs up the offline paired clock/lease regression only. It is not imported by the runtime or connected to Performance Lab. There is no dispatcher, VM configuration, lab material or captured traffic here.

Run the regression from the repository root:

```sh
python -B scripts/performance/qualification_16k_checkpoint/test_lease.py
```

The fixture checks both role bindings and original timing horizon, proves neither an extended lease nor stop grace is admitted, and checks the same identity against the exclusive postflight cutoff. It uses synthetic receipts and assumed conservative clock-error inputs. Native admission is explicitly disabled; the fixture does not authenticate clocks, certify drift, or qualify a workload.

A separate two-VM native no-load rehearsal and independent cleanup passed for that rehearsal only. Intermittent management TCP timeouts were reproduced without workload. A valid 16k result still requires fresh authenticated clock and TLS admission, the measured workload, and verified cleanup. No new throughput figure or Stage 4 activation is claimed.
