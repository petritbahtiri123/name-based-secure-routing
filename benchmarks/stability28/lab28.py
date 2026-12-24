"""Offline Performance Lab panel. No site publisher or runtime credentials."""
from hashlib import sha256
from io import StringIO
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from stability import DOMAIN, digest, encode
from supervisor import binding

from accounting import MINUTES, Minute, PER_MINUTE, TOTAL, reconcile
from stability import require
BINARIES = {'destination': ['wp8_interop_server', '637d2d67eb1384af7a40c828c383a05a925b9ce793885dabe9d114adbe331c00'], 'source': ['perf_rust_source', 'd17f9357cc43f95b32318125daded770943061dbf800fdeacf974cc7f62c7432']}
START=b'<!-- stability28:start -->'
END=b'<!-- stability28:end -->'
ANCHOR=b'<!-- matrix:end -->'


def panel(rows=()):
    require(not rows or len(rows)==MINUTES)
    cells=[]
    for i in range(1,MINUTES+1):
        values=['—']*5
        state='Pending'
        if rows:
            r=rows[i-1]
            require(type(r) is Minute and r.number==i)
            nums=(r.completed,r.unissued,r.errors,r.timeouts,r.ge400)
            require(all(type(v) is int and 0<=v<=PER_MINUTE for v in nums))
            require(r.completed+r.unissued==PER_MINUTE and r.ge400<=r.completed)
            values=[f'{v:,}' for v in nums]
            state='Within target' if r.target else 'Miss'
        cells.append(f'<tr><th scope="row">{i:02}</th>'+''.join(f'<td>{v}</td>' for v in values+[state])+'</tr>')
    status='Source evidence only · site verification pending' if rows else 'Not started · awaiting authorization'
    return f'''<section id="stability28" aria-labelledby="st28title">
<style>
#stability28{{color:#e8f6f1;background:#102f30;padding:24px 4vw;font:15px/1.55 system-ui;border-top:1px solid #52746d}}
#stability28 h2{{font-size:clamp(22px,3vw,34px);margin:4px 0 8px;color:#f4faf7}}
#stability28 strong{{color:#ffd088}} #stability28 summary{{cursor:pointer;color:#91e3cc;font-weight:650;padding:10px 0}}
#stability28 .scroll28{{overflow:auto;max-height:460px}} #stability28 table{{min-width:720px;width:100%;border-collapse:collapse;color:inherit;background:#0d2929;font-variant-numeric:tabular-nums}}
#stability28 :is(td,th){{text-align:right;padding:8px 12px;border-bottom:1px solid #345853;background:inherit;color:inherit}}
#stability28 thead th{{position:sticky;top:0;background:#214846;color:#e0f5ed}}
</style>
<strong>{status}</strong>
<h2 id="st28title">28K stability · 30 minutes</h2>
<div>28,000 requests/s · 12 streams · 1,024 B · One QUIC connection · Same two Rust processes</div>
<div>{TOTAL:,} planned · {PER_MINUTE:,} per minute · {len(rows)}/30 minutes reconciled</div>
<details><summary>Minute breakdown · full-population P99 target &lt; 400 µs</summary>
<p>Requests are grouped by their 10 ms reservation interval. At full delivery, at most 16,800 per minute may take ≥400 µs. The target also requires zero unissued requests, errors and timeouts. A dash means no verified count.</p>
<div class="scroll28" tabindex="0"><table aria-label="28K stability by minute"><thead><tr>
<th>Minute</th><th>Completed</th><th>Unissued</th><th>Errors</th><th>Timeouts</th><th>≥400 µs</th><th>Target</th>
</tr></thead><tbody>{''.join(cells)}</tbody></table></div></details></section>'''.encode()


def project(page,rows=()):
    require(page.count(ANCHOR)==1 and page.count(START)==page.count(END)<=1)
    prior,after=page.split(ANCHOR)
    if START in page:
        require(after.startswith(START) and END in after)
        after=after.split(END)[1]
    require(after.startswith(b'<section id="sphere16k-attempt"'))
    return prior+ANCHOR+START+panel(rows)+END+after


def preview(stdout,stderr):
    # The site publisher must additionally verify both owners and custody.
    return panel(reconcile(stdout,stderr))


def source_projection(page,plan,owners,stdout,stderr,signature):
    """Reconcile retained bytes only with a separately approved pinned plan.

    Never infer site authorization from this signature. The source cannot
    certify destination cleanup, runtime control or site PASS.
    """
    require(plan.seconds==1800 and plan.pair==binding(owners))
    require(all(o.binary==BINARIES[o.role][1] for o in owners))
    require(type(stdout) is bytes and type(stderr) is bytes and
            len(stdout)<=8*1024*1024 and len(stderr)<=64*1024*1024)
    message=DOMAIN+b'lab-source/'+encode([plan.fingerprint(),
                    sha256(stdout).hexdigest(),sha256(stderr).hexdigest()])
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(owners[0].public)).verify(signature,message)
    rows=reconcile(StringIO(stdout.decode('ascii')),StringIO(stderr.decode('ascii')))
    require(page==project(page))
    return project(page,rows)
