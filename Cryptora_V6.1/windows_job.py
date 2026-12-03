"""Windows Job Object resource limits for the untrusted parser helper.

The packaged parser is onedir (one process, no onefile bootloader child). The parent
assigns the process to a Job Object before sending any document bytes over stdin.
This is resource containment, NOT an AppContainer, restricted token, filesystem ACL
sandbox, or network sandbox; the worker still runs under the user's Windows identity.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
from ctypes import wintypes
from typing import Any


class WindowsJobError(RuntimeError):
    pass


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _BASIC_LIMIT(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _EXTENDED_LIMIT(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BASIC_LIMIT),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


def assign_parser_to_limited_job(process: subprocess.Popen[Any], timeout_seconds: int,
                                 memory_limit_bytes: int = 1536 * 1024 * 1024) -> int:
    """Assign a child process to a job with time, memory, process-count and kill limits.

    Returns a native Job handle. The caller must close it after the process ends.
    Raises on any failure rather than silently running without configured limits.
    """
    if os.name != "nt":
        return 0
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel32.IsProcessInJob.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise WindowsJobError(f"CreateJobObjectW fehlgeschlagen: {ctypes.get_last_error()}")

    limits = _EXTENDED_LIMIT()
    limits.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    )
    limits.BasicLimitInformation.PerProcessUserTimeLimit = max(1, int(timeout_seconds)) * 10_000_000
    # The parser is built onedir, not onefile. It must not create child processes.
    limits.BasicLimitInformation.ActiveProcessLimit = 1
    limits.ProcessMemoryLimit = int(memory_limit_bytes)

    ok = kernel32.SetInformationJobObject(
        job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
    )
    if not ok:
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise WindowsJobError(f"Job-Ressourcenlimits konnten nicht gesetzt werden: {error}")
    process_handle = wintypes.HANDLE(int(process._handle))
    if not kernel32.AssignProcessToJobObject(job, process_handle):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise WindowsJobError(f"Parser-Prozess konnte keinem Job Object zugeordnet werden: {error}")
    in_job = wintypes.BOOL(False)
    if not kernel32.IsProcessInJob(process_handle, job, ctypes.byref(in_job)) or not in_job.value:
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise WindowsJobError(f"Parser-Prozesszugehörigkeit zum Job Object konnte nicht bestätigt werden: {error}")
    return int(job)


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


TH32CS_SNAPTHREAD = 0x00000004
THREAD_SUSPEND_RESUME = 0x0002


def resume_parser_process(process: subprocess.Popen[Any]) -> None:
    """Resume the sole primary thread after the suspended process joins its job.

    CPython closes CreateProcessW's primary-thread handle inside Popen. The
    process is still suspended, so enumerate its threads and require exactly one
    (the primary thread) before calling ResumeThread. Any ambiguity fails closed.
    """
    if os.name != "nt":
        return
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32First.restype = wintypes.BOOL
    kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32Next.restype = wintypes.BOOL
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if not snapshot or int(snapshot) == invalid_handle:
        raise WindowsJobError(f"Parser-Thread-Snapshot fehlgeschlagen: {ctypes.get_last_error()}")
    thread_handle = None
    try:
        entry = _THREADENTRY32()
        entry.dwSize = ctypes.sizeof(_THREADENTRY32)
        owned_threads: list[int] = []
        more = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while more:
            if int(entry.th32OwnerProcessID) == int(process.pid):
                owned_threads.append(int(entry.th32ThreadID))
            entry.dwSize = ctypes.sizeof(_THREADENTRY32)
            more = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
        if len(owned_threads) != 1:
            raise WindowsJobError(
                f"Für den angehaltenen Parser wurden {len(owned_threads)} statt genau einem Start-Thread gefunden."
            )
        thread_handle = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, owned_threads[0])
        if not thread_handle:
            raise WindowsJobError(f"Parser-Start-Thread konnte nicht geöffnet werden: {ctypes.get_last_error()}")
        previous_suspend_count = kernel32.ResumeThread(thread_handle)
        if previous_suspend_count == 0xFFFFFFFF:
            raise WindowsJobError(f"Parser-Thread konnte nicht freigegeben werden: {ctypes.get_last_error()}")
        if previous_suspend_count != 1:
            raise WindowsJobError(
                f"Unerwarteter Suspend-Zähler des Parser-Threads: {previous_suspend_count}."
            )
    finally:
        if thread_handle:
            kernel32.CloseHandle(thread_handle)
        kernel32.CloseHandle(snapshot)


def close_job(job_handle: int) -> None:
    if os.name != "nt" or not job_handle:
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle(wintypes.HANDLE(job_handle))
    except (AttributeError, OSError):
        pass
