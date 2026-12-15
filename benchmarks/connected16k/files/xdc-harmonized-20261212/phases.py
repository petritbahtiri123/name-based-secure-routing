"""Approved load-only absolute phases. No dispatch or clock conversion."""
import math,time
CUTS={'readiness':20,'active':60,'local':75,'cleanup':119,'publication':127}
class Phases:
 def __init__(self,t0,clock=time.monotonic):
  now=clock()
  if type(t0) not in (int,float) or not math.isfinite(t0) or not math.isfinite(now) or t0>now:raise ValueError('original monotonic T0')
  self.t0=t0;self.clock=clock;self.previous=now;self.archive_origin=None
  self.check('readiness')
 def end(self,name):return self.t0+CUTS[name]
 def check(self,name):
  now=self.clock()
  if not math.isfinite(now) or now<self.previous or now>=self.end(name):raise TimeoutError('original '+name+' cutoff')
  self.previous=now
 def archive(self):
  self.check('publication')
  if self.archive_origin is not None:raise ValueError('archive origin already consumed')
  self.archive_origin=self.clock();return self.archive_origin+60
