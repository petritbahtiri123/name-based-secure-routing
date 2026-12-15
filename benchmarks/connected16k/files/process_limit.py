"""Fixed parser worker containment. No privilege or native endpoint transport."""
import os
LIMIT=64*1024*1024
class WindowsJob:
    def __init__(self,process):
        if os.name!='nt':raise RuntimeError('Windows job only')
        import ctypes as c
        from ctypes import wintypes as w
        self.c=c;k=c.WinDLL('kernel32',use_last_error=True);self.k=k
        class Basic(c.Structure):
            _fields_=[('process_time',c.c_longlong),('job_time',c.c_longlong),('flags',w.DWORD),('minimum',c.c_size_t),('maximum',c.c_size_t),('processes',w.DWORD),('affinity',c.c_size_t),('priority',w.DWORD),('scheduling',w.DWORD)]
        class IO(c.Structure):_fields_=[(n,c.c_ulonglong) for n in ('read_ops','write_ops','other_ops','read_bytes','write_bytes','other_bytes')]
        class Extended(c.Structure):_fields_=[('basic',Basic),('io',IO),('process_memory',c.c_size_t),('job_memory',c.c_size_t),('peak_process',c.c_size_t),('peak_job',c.c_size_t)]
        self.Extended=Extended
        k.CreateJobObjectW.argtypes=[c.c_void_p,w.LPCWSTR];k.CreateJobObjectW.restype=w.HANDLE
        k.SetInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD];k.SetInformationJobObject.restype=w.BOOL
        k.QueryInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD,c.c_void_p];k.QueryInformationJobObject.restype=w.BOOL
        k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE];k.AssignProcessToJobObject.restype=w.BOOL
        k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
        if process is None:
            self.handle=None
            return # Query only: current worker job, never create/assign a replacement.
        self.handle=k.CreateJobObjectW(None,None)
        if not self.handle:raise OSError(c.get_last_error(),'CreateJobObject')
        try:
            limit=Extended();limit.basic.flags=0x100|0x200|0x2000|0x8;limit.basic.processes=1
            limit.process_memory=limit.job_memory=LIMIT
            if not k.SetInformationJobObject(self.handle,9,c.byref(limit),c.sizeof(limit)):raise OSError(c.get_last_error(),'SetInformationJobObject')
            if not k.AssignProcessToJobObject(self.handle,int(process._handle)):raise OSError(c.get_last_error(),'AssignProcessToJobObject')
            info=self.readback()
            if info['flags']!=limit.basic.flags or info['process_memory']!=LIMIT or info['job_memory']!=LIMIT or info['processes']!=1:raise RuntimeError('effective job limit mismatch')
        except BaseException:self.close();raise
    def readback(self):
        out=self.Extended()
        if not self.k.QueryInformationJobObject(self.handle,9,self.c.byref(out),self.c.sizeof(out),None):raise OSError(self.c.get_last_error(),'QueryInformationJobObject')
        return dict(flags=out.basic.flags,processes=out.basic.processes,process_memory=out.process_memory,job_memory=out.job_memory,peak_process=out.peak_process,peak_job=out.peak_job)
    def close(self):
        if self.handle:self.k.CloseHandle(self.handle);self.handle=None

def linux_before_import():
    if os.name!='posix':raise RuntimeError('POSIX limit only')
    import resource
    resource.setrlimit(resource.RLIMIT_AS,(LIMIT,LIMIT))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if resource.getrlimit(resource.RLIMIT_AS)!=(LIMIT,LIMIT):raise RuntimeError('effective RLIMIT_AS mismatch')

def require_current_limit():
    if os.name=='nt':
        row=WindowsJob(None).readback()
        if row['process_memory']!=LIMIT or row['job_memory']!=LIMIT or row['processes']!=1 or row['flags']!=(0x100|0x200|0x2000|0x8):raise RuntimeError('current parser job not bounded')
        return row
    import resource
    if resource.getrlimit(resource.RLIMIT_AS)!=(LIMIT,LIMIT) or resource.getrlimit(resource.RLIMIT_CORE)!=(0,0):raise RuntimeError('current parser AS not bounded')
    return {'rlimit_as':LIMIT,'core':0}
