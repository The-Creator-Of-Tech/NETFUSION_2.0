"""Hosted Windows QA only: a same-user restricted child within the existing Job.

The production desktop is deliberately a normal per-user application. Microsoft
GitHub-hosted runners may instead execute under an elevated token, which the
official PostgreSQL backend refuses. Drop Admin/Power Users and privileges in
the fixture, never bypass PostgreSQL's checks or adjust permissions/settings.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import subprocess
import sys


class TokenFixtureError(RuntimeError):
    def __init__(self, category):
        super().__init__(category)
        self.category = category


def need(condition, category):
    if not condition:
        raise TokenFixtureError(category)


class SidAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", w.DWORD)]


class StartupInfo(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR),
                ("title", w.LPWSTR), ("x", w.DWORD), ("y", w.DWORD),
                ("xsize", w.DWORD), ("ysize", w.DWORD), ("xchars", w.DWORD),
                ("ychars", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("reserved2size", w.WORD), ("reserved2", ctypes.c_void_p),
                ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE)]


class StartupInfoEx(ctypes.Structure):
    _fields_ = [("startup", StartupInfo), ("attributes", ctypes.c_void_p)]


class ProcessInfo(ctypes.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE),
                ("pid", w.DWORD), ("tid", w.DWORD)]


class WindowsToken:
    def __init__(self):
        need(os.name == "nt" and os.getenv("GITHUB_ACTIONS") == "true" and
             os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "host-guard")
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.a = ctypes.WinDLL("advapi32", use_last_error=True)
        def api(dll, name, result, *args):
            fn = getattr(dll, name)
            fn.restype, fn.argtypes = result, args
            return fn
        ptr, ph, pd = ctypes.c_void_p, ctypes.POINTER(w.HANDLE), ctypes.POINTER(w.DWORD)
        self.current = api(self.k, "GetCurrentProcess", w.HANDLE)
        self.close = api(self.k, "CloseHandle", w.BOOL, w.HANDLE)
        self.in_job = api(self.k, "IsProcessInJob", w.BOOL, w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL))
        self.open_token = api(self.a, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, ph)
        self.info = api(self.a, "GetTokenInformation", w.BOOL, w.HANDLE, w.DWORD, ptr, w.DWORD, pd)
        self.equal_sid = api(self.a, "EqualSid", w.BOOL, ptr, ptr)
        self.well_known = api(self.a, "CreateWellKnownSid", w.BOOL, ctypes.c_int, ptr, ptr, pd)
        self.restrict = api(self.a, "CreateRestrictedToken", w.BOOL, w.HANDLE, w.DWORD,
                            w.DWORD, ptr, w.DWORD, ptr, w.DWORD, ptr, ph)
        self.duplicate = api(self.a, "DuplicateToken", w.BOOL, w.HANDLE, ctypes.c_int, ph)
        self.membership = api(self.a, "CheckTokenMembership", w.BOOL, w.HANDLE, ptr, ctypes.POINTER(w.BOOL))
        self.init_attributes = api(self.k, "InitializeProcThreadAttributeList", w.BOOL, ptr, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.c_size_t))
        self.update_attributes = api(self.k, "UpdateProcThreadAttribute", w.BOOL, ptr, w.DWORD, ctypes.c_size_t, ptr, ctypes.c_size_t, ptr, ptr)
        self.delete_attributes = api(self.k, "DeleteProcThreadAttributeList", None, ptr)
        self.create = api(self.a, "CreateProcessAsUserW", w.BOOL, w.HANDLE, w.LPCWSTR, w.LPWSTR,
                          ptr, ptr, w.BOOL, w.DWORD, ptr, w.LPCWSTR, ptr, ctypes.POINTER(ProcessInfo))
        self.resume = api(self.k, "ResumeThread", w.DWORD, w.HANDLE)
        self.wait = api(self.k, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.terminate = api(self.k, "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)
        self.exit_code = api(self.k, "GetExitCodeProcess", w.BOOL, w.HANDLE, pd)

    def job_member(self, process):
        yes = w.BOOL()
        need(self.in_job(process, None, ctypes.byref(yes)) and yes.value, "job-inheritance")

    def group_sids(self):
        # WinBuiltinAdministratorsSid=26, WinBuiltinPowerUsersSid=29.
        groups = []
        for group in (26, 29):
            data = ctypes.create_string_buffer(68)  # SECURITY_MAX_SID_SIZE
            size = w.DWORD(len(data))
            need(self.well_known(group, None, data, ctypes.byref(size)), "token-group")
            groups.append(data)
        return groups

    def privileged(self, groups, token=None):
        imp = w.HANDLE()
        try:
            if token is not None:
                need(self.duplicate(token, 2, ctypes.byref(imp)), "token-group")
            for group in groups:
                yes = w.BOOL()
                need(self.membership(imp if token is not None else None, group, ctypes.byref(yes)), "token-group")
                if yes.value:
                    return True
            return False
        finally:
            if imp.value:
                self.close(imp)

    def user(self, token):
        size = w.DWORD()
        self.info(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        need(0 < size.value <= 4096, "token-user")
        data = ctypes.create_string_buffer(size.value)
        need(self.info(token, 1, data, size, ctypes.byref(size)), "token-user")
        return data

    def same_user(self, one, two):
        first, second = self.user(one), self.user(two)
        need(self.equal_sid(SidAttributes.from_buffer(first).sid, SidAttributes.from_buffer(second).sid), "token-user")


def current_is_privileged():
    api = WindowsToken()
    api.job_member(api.current())
    return api.privileged(api.group_sids())


def run_restricted_fixture(root, phase, script):
    # Called only AFTER the existing C# Job/START handshake. The outer Job has
    # KILL_ON_JOB_CLOSE and no breakaway flag. The restricted process inherits
    # that Job; we additionally validate both membership and actual child token
    # before resuming or sending the second private START.
    import msvcrt
    api = WindowsToken()
    api.job_member(api.current())
    need(phase in {"cold", "repeat"} and Path(script).name == "managed-db-vendor-smoke.py",
         "host-guard")
    groups = api.group_sids()
    need(api.privileged(groups), "token-group")
    original, restricted, child_token = w.HANDLE(), w.HANDLE(), w.HANDLE()
    pi = ProcessInfo()
    attr_ready = False
    pipe_read = pipe_write = None
    attrs = None
    null = None
    finished = False
    try:
        # Restrict the existing current-user primary token. Never request or
        # enable additional operating-system privileges.
        need(api.open_token(api.current(), 0x000B, ctypes.byref(original)), "token-open")
        disabled = (SidAttributes * len(groups))(*[SidAttributes(ctypes.addressof(g), 0) for g in groups])
        need(api.restrict(original, 0x1, len(groups), disabled, 0, None, 0, None, ctypes.byref(restricted)), "token-restrict")
        api.same_user(original, restricted)
        need(not api.privileged(groups, restricted), "token-group")

        pipe_read, pipe_write = os.pipe()
        read_handle = msvcrt.get_osfhandle(pipe_read)
        null = open(os.devnull, "wb")
        null_handle = msvcrt.get_osfhandle(null.fileno())
        os.set_handle_inheritable(read_handle, True)
        os.set_handle_inheritable(null_handle, True)
        # Explicit handle list: no unrelated inherited handle, only the START
        # pipe read endpoint and NUL for both output streams.
        handles = (w.HANDLE * 2)(read_handle, null_handle)
        size = ctypes.c_size_t()
        api.init_attributes(None, 1, 0, ctypes.byref(size))
        need(0 < size.value <= 65536, "handle-list")
        attrs = ctypes.create_string_buffer(size.value)
        need(api.init_attributes(attrs, 1, 0, ctypes.byref(size)), "handle-list")
        attr_ready = True
        need(api.update_attributes(attrs, 0, 0x00020002, handles, ctypes.sizeof(handles), None, None), "handle-list")
        si = StartupInfoEx()
        si.startup.cb = ctypes.sizeof(si)
        si.startup.flags = 0x100  # STARTF_USESTDHANDLES
        si.startup.stdin, si.startup.stdout, si.startup.stderr = read_handle, null_handle, null_handle
        si.attributes = ctypes.addressof(attrs)
        args = [sys.executable, "-I", "-B", str(Path(script).resolve()), str(root), phase, "--restricted-child"]
        cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        # EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW.
        # No CREATE_BREAKAWAY_FROM_JOB: same C# Job remains the hard fallback.
        need(api.create(restricted, sys.executable, cmd, None, None, True, 0x08080004,
                        None, str(root), ctypes.byref(si), ctypes.byref(pi)), "process-create")
        api.job_member(pi.process)
        need(api.open_token(pi.process, 0x000A, ctypes.byref(child_token)), "child-token")
        api.same_user(original, child_token)
        need(not api.privileged(groups, child_token), "child-token")
        os.close(pipe_read)
        pipe_read = None
        need(api.resume(pi.thread) != 0xffffffff, "child-resume")
        need(os.write(pipe_write, b"START\n") == 6, "child-handshake")
        os.close(pipe_write)
        pipe_write = None
        need(api.wait(pi.process, 35 * 60 * 1000) == 0, "child-timeout")
        finished = True
        code = w.DWORD()
        need(api.exit_code(pi.process, ctypes.byref(code)), "child-exit")
        return int(code.value)
    finally:
        # An exact process handle returned by this CreateProcessAsUserW call
        # is the only process ever terminated here. Outer C# Job owns descendants.
        if pi.process and not finished:
            api.terminate(pi.process, 1)
            api.wait(pi.process, 5000)
        if attr_ready:
            api.delete_attributes(attrs)
        for fd in (pipe_read, pipe_write):
            if fd is not None:
                os.close(fd)
        if null is not None:
            null.close()
        for handle in (pi.thread, pi.process, child_token, restricted, original):
            if handle:
                api.close(handle)
