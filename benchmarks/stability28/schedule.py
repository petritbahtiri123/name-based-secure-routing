"""Offline calculation of planned placement windows. No OS operations."""
NS = 1_000_000_000


def need(ok):
    if not ok:raise RuntimeError("manager comparison rejected")


def windows(origin,stamp,wall):
    cycle=600*NS
    first=cycle-wall%cycle
    return [(wall+i)//NS for i in range(first,1801*NS,cycle)
            if origin+18*NS<stamp+i<origin+1785*NS]


def schedule(origin,stamp,wall,role):
    need(role in ('source','destination'))
    jobs=[(stamp+t*NS-wall,0,t) for t in windows(origin,stamp,wall)]
    timers=[s for s,_,_ in jobs]
    for i in range(1,90):
        s=origin+i*20*NS-600_000_000
        if s<stamp+3*NS or any(-9*NS<=s-u<=3*NS for u in timers):continue
        jobs.append((s,i,None))
    return sorted(jobs)


def with_refresh(jobs,origin,stamp,wall,when):
    target=stamp+when-wall
    if not max(origin+18*NS,stamp+10*NS)<target<origin+1785*NS:return jobs
    for s,i,_ in jobs:
        # Keep sysstat and earlier refresh exclusions. After a short
        # renewal hold, admit only a distinct, independently checked job.
        if i and target-s>=900_000_000:continue
        if abs(target-s)<=(4 if i else 12)*NS:return jobs
    return sorted(jobs+[(target,-1,when)])


def refresh_lead(jobs,target):
    if any(i>0 and 900_000_000<=target-s<=4*NS for s,i,_ in jobs):
        return 650_000_000
    return 1_500_000_000


def separate(target,restored):
    return target-restored>=600_000_000
