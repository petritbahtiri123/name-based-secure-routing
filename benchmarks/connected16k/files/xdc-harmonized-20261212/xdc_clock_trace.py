"""Validate observed XDC time coverage. Never infer a future drift bound."""
NS=1_000_000_000
PAIR={'source','destination'}


def verify(samples,pins,reported,t0):
    if any(set(q)!=PAIR for q in (samples,pins,reported)) or reported!=pins:
        raise ValueError('paired boot identity')
    if type(t0) is not int or t0<0:
        raise ValueError('controller origin')
    out={}
    for role, rows in samples.items():
        if len(rows)!=128:
            raise ValueError('complete observed horizon required')
        prior=None
        for row in rows:
            if len(row)!=7 or any(type(i) is not int or i<0 for i in row):
                raise ValueError('bounded sample schema')
            c0,c1,g0,raw,boot,utc,g1=row
            if not 0<c1-c0<=250_000_000 or not 0<=g1-g0<=250_000_000:
                raise ValueError('clock bracket')
            if prior:
                p0,p1,pg0,praw,pboot,putc,pg1=prior
                if not 0<c0-p0<=1_250_000_000 or c0<p1 or g0<=pg1 or raw<=praw or utc<=putc or boot<=pboot:
                    raise ValueError('gap or clock reversal')
                for delta in (raw-praw,boot-pboot,utc-putc):
                    if abs(delta-(g0-pg0))>50_000_000:
                        raise ValueError('step or suspend detected')
            prior=row
        if not t0<=rows[0][0]<=t0+250_000_000:
            raise ValueError('missing initial observed window')
        phases={}
        for seconds in (20,60,75,119,127):
            cut=t0+seconds*NS
            j=next((i for i,row in enumerate(rows) if row[1]>=cut),0)
            if not j:
                raise ValueError('missing end of phase')
            before,after=rows[j-1],rows[j]
            if cut-before[0]>1_250_000_000 or after[1]-cut>1_250_000_000:
                raise ValueError('missing phase coverage')
            phases[str(seconds)]=[before[0],after[1]]
        out[role]={'phase_brackets':phases}
    return {'roles':out,'native_admission':False,'future_drift_guarantee':False}


if __name__=='__main__':
    raise SystemExit('NATIVE_DISABLED: retrospective component only')
