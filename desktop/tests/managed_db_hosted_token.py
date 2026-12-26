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
import re
import time
from pathlib import Path
import subprocess
import sys


class TokenFixtureError(RuntimeError):
    def __init__(self, category, exit_status=None):
        super().__init__(category)
        self.category = category
        self.exit_status = exit_status if isinstance(exit_status, int) and 0 <= exit_status <= 0xffffffff else None


def need(condition, category):
    if not condition:
        raise TokenFixtureError(category)


# Immutable, fixed-label progress files. No raw logs or credentials; the
# parent can inspect the latest checkpoint even if the child is stuck or killed.
CHECKPOINTS = {
    "native-probe-start", "native-probe-passed", "python-probe-start", "python-probe-passed",
    "python-bootstrap", "python-runpy",
    "child-python-entry", "child-start-received", "child-token-verified",
    "fixture-preflight", "new-configuration", "retained-configuration",
    "database-startup", "mysql-startup", "postgres-startup", "mysql-initialize",
    "postgres-initdb", "mysql-listener", "postgres-listener", "mysql-admin-provision",
    "postgres-provision", "mysql-app-readiness", "postgres-admin-readiness", "postgres-app-readiness", "mysql-version",
    "postgres-version", "mysql-binding", "postgres-binding", "mysql-identity",
    "postgres-identity", "postgres-role", "mysql-grants", "mysql-insert",
    "postgres-insert", "mysql-row", "postgres-row", "database-stop",
    "shutdown", "integrity", "proof-written"
}


def last_checkpoint(root, phase):
    need(phase in {"cold", "repeat"}, "host-guard")
    best = (0, "none")
    for file in root.glob(phase + "-progress-*.flag"):
        match = re.fullmatch(phase + r"-progress-([0-9]{4})-([a-z-]+)\.flag", file.name)
        if match and match[2] in CHECKPOINTS and file.is_file():
            record = (int(match[1]), match[2])
            if record[0] > best[0]:
                best = record
    return best


def checkpoint(root, phase, stage):
    need(stage in CHECKPOINTS, "checkpoint-invalid")
    seq, _ = last_checkpoint(root, phase)
    need(seq < 9999, "checkpoint-invalid")
    # New file only: no concurrent replace/read race in Windows. The fixed
    # name itself is the complete nonsecret marker, no body or raw text.
    with (root / f"{phase}-progress-{seq + 1:04d}-{stage}.flag").open("xb"):
        pass


def checkpoint_budget(stage):
    # The real helper's own command/readiness timeouts remain unchanged.
    # Fail the hosted fixture promptly if a known phase stops making progress;
    # retain the outer 35-minute absolute limit as backup.
    return {"mysql-startup": 600, "postgres-startup": 360, "database-startup": 120,
            "mysql-initialize": 240, "postgres-initdb": 240, "mysql-listener": 90,
            "postgres-listener": 90, "mysql-admin-provision": 600,
            "postgres-provision": 150, "database-stop": 120, "shutdown": 60}.get(stage, 90)


def token_dacl_status(root, phase):
    need(phase in {"cold", "repeat"}, "host-guard")
    found = [value for value in ("existing", "repaired") if (root / (phase + "-token-dacl-" + value + ".flag")).is_file()]
    need(len(found) <= 1, "token-dacl-verify")
    return found[0] if found else "none"


class SidAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", w.DWORD)]


class TokenDefaultDacl(ctypes.Structure):
    _fields_ = [("acl", ctypes.c_void_p)]


class AclSizeInfo(ctypes.Structure):
    _fields_ = [("ace_count", ctypes.c_uint32), ("in_use", ctypes.c_uint32), ("free", ctypes.c_uint32)]


class AceHeader(ctypes.Structure):
    _fields_ = [("kind", ctypes.c_ubyte), ("flags", ctypes.c_ubyte), ("size", ctypes.c_uint16)]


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
        self.set_info = api(self.a, "SetTokenInformation", w.BOOL, w.HANDLE, w.DWORD, ptr, w.DWORD)
        self.acl_info = api(self.a, "GetAclInformation", w.BOOL, ptr, ptr, w.DWORD, w.DWORD)
        self.get_ace = api(self.a, "GetAce", w.BOOL, ptr, w.DWORD, ctypes.POINTER(ptr))
        self.init_acl = api(self.a, "InitializeAcl", w.BOOL, ptr, w.DWORD, w.DWORD)
        self.add_ace = api(self.a, "AddAce", w.BOOL, ptr, w.DWORD, w.DWORD, ptr, w.DWORD)
        self.add_allow = api(self.a, "AddAccessAllowedAceEx", w.BOOL, ptr, w.DWORD, w.DWORD, w.DWORD, ptr)
        self.valid_sid = api(self.a, "IsValidSid", w.BOOL, ptr)
        self.sid_length = api(self.a, "GetLengthSid", w.DWORD, ptr)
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
        self.get_error_mode = api(self.k, "GetErrorMode", w.UINT)
        self.set_error_mode = api(self.k, "SetErrorMode", w.UINT, w.UINT)
        self.resume = api(self.k, "ResumeThread", w.DWORD, w.HANDLE)
        self.wait = api(self.k, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.wait_many = api(self.k, "WaitForMultipleObjects", w.DWORD, w.DWORD, ptr, w.BOOL, w.DWORD)
        self.make_event = api(self.k, "CreateEventW", w.HANDLE, ptr, w.BOOL, w.BOOL, w.LPCWSTR)
        self.signal_event = api(self.k, "SetEvent", w.BOOL, w.HANDLE)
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

    def token_blob(self, token, kind, category):
        size = w.DWORD()
        self.info(token, kind, None, 0, ctypes.byref(size))
        need(0 < size.value <= 65536, category)
        data = ctypes.create_string_buffer(size.value)
        need(self.info(token, kind, data, size, ctypes.byref(size)), category)
        return data

    def default_dacl(self, token, user_sid):
        # Return the existing ACL revision, byte-exact ACE list in original
        # order, and whether the exact same user already has a sufficient
        # explicit full-access ACE. Never output SID, ACL or ACE bytes.
        data = self.token_blob(token, 6, "token-dacl-read")  # TokenDefaultDacl
        need(len(data) >= ctypes.sizeof(TokenDefaultDacl), "token-dacl-read")
        acl = TokenDefaultDacl.from_buffer(data).acl
        need(bool(acl), "token-dacl-read")  # A NULL DACL is never accepted.
        info = AclSizeInfo()
        need(self.acl_info(acl, ctypes.byref(info), ctypes.sizeof(info), 2), "token-dacl-read")
        revision = ctypes.c_ubyte.from_address(acl).value
        need(revision in {2, 4} and 8 <= info.in_use <= 65535 and info.ace_count <= 1024, "token-dacl-read")
        entries, granted, total = [], False, 8
        for i in range(info.ace_count):
            addr = ctypes.c_void_p()
            need(self.get_ace(acl, i, ctypes.byref(addr)) and addr.value, "token-dacl-read")
            header = AceHeader.from_address(addr.value)
            need(4 <= header.size <= info.in_use - total, "token-dacl-read")
            raw = ctypes.string_at(addr.value, header.size)
            entries.append(raw)
            total += header.size
            if header.kind == 0 and header.size >= 16 and not (header.flags & 0x08):
                # ACCESS_ALLOWED_ACE: header (4), access mask (4), SID.
                sid = addr.value + 8
                subauthorities = raw[9]
                sid_size = 8 + 4 * subauthorities
                if (sid_size <= header.size - 8 and self.valid_sid(sid) and
                        self.sid_length(sid) == sid_size and self.equal_sid(sid, user_sid) and
                        int.from_bytes(raw[4:8], "little") & 0x10000000):
                    granted = True
        need(total == info.in_use, "token-dacl-read")
        return revision, entries, granted

    def repair_restricted_default_dacl(self, token, original, groups):
        # PostgreSQL REL_17_12 src/common/exec.c AddUserToTokenDacl documents
        # why elevated Windows default DACLs may contain Admins+SYSTEM only.
        # Removing Admins then prevents the restricted child from creating
        # private objects/processes. Mirror the same-user-only repair on the
        # NEW restricted token, retaining all original ACEs and privileges.
        # No original token, filesystem, windowstation or machine ACL changes.
        self.same_user(original, token)
        need(not self.privileged(groups, token), "token-group")
        before_privileges = bytes(self.token_blob(token, 3, "token-dacl-verify"))  # TokenPrivileges
        user = self.user(token)
        sid = SidAttributes.from_buffer(user).sid
        need(self.valid_sid(sid), "token-dacl-read")
        sid_size = self.sid_length(sid)
        need(8 <= sid_size <= 68, "token-dacl-read")
        revision, entries, granted = self.default_dacl(token, sid)
        result = "existing"
        if not granted:
            size = 8 + sum(len(entry) for entry in entries) + 8 + sid_size
            need(size <= 65535, "token-dacl-write")
            acl = ctypes.create_string_buffer(size)
            need(self.init_acl(acl, size, revision), "token-dacl-write")
            for raw in entries:
                ace = ctypes.create_string_buffer(raw)
                need(self.add_ace(acl, revision, 0xffffffff, ace, len(raw)), "token-dacl-write")
            # OBJECT_INHERIT_ACE + GENERIC_ALL for only this same user SID,
            # consistent with PostgreSQL's own restricted-process launcher.
            need(self.add_allow(acl, revision, 0x01, 0x10000000, sid), "token-dacl-write")
            updated = TokenDefaultDacl(ctypes.addressof(acl))
            need(self.set_info(token, 6, ctypes.byref(updated), ctypes.sizeof(updated)), "token-dacl-write")
            after_revision, after_entries, after_granted = self.default_dacl(token, sid)
            need(after_revision == revision and after_entries[:-1] == entries and
                 len(after_entries) == len(entries) + 1 and after_granted, "token-dacl-verify")
            result = "repaired"
        # Exact process privileges must remain identical across this change,
        # as must user identity and disabled Admin/Power Users membership.
        need(bytes(self.token_blob(token, 3, "token-dacl-verify")) == before_privileges, "token-dacl-verify")
        self.same_user(original, token)
        need(not self.privileged(groups, token), "token-group")
        return result


def current_is_privileged():
    api = WindowsToken()
    api.job_member(api.current())
    return api.privileged(api.group_sids())


def await_restricted_start(root, phase, start_handle, ack_handle):
    # Child side: both events are unnamed and inherited via the explicit
    # handle list. Never perform real database work until START and an
    # independent self-token/Job check succeed.
    api = WindowsToken()
    need(0 < start_handle < (1 << (8 * ctypes.sizeof(w.HANDLE))) and
         0 < ack_handle < (1 << (8 * ctypes.sizeof(w.HANDLE))) and start_handle != ack_handle, "child-handshake")
    try:
        checkpoint(root, phase, "child-python-entry")
        api.job_member(api.current())
        need(api.wait(start_handle, 15000) == 0, "child-start-timeout")
        checkpoint(root, phase, "child-start-received")
        need(not api.privileged(api.group_sids()), "child-token")
        checkpoint(root, phase, "child-token-verified")
        need(api.signal_event(ack_handle), "child-handshake")
    finally:
        api.close(start_handle)
        api.close(ack_handle)


def create_fixture_process(api, restricted, args, root, si, pi):
    # The test parent is a private process. Suppress Windows loader/crash
    # dialogs only in its child inheritance, then immediately restore its own
    # original process error mode. No machine/UI/registry setting is changed.
    saved = api.get_error_mode()
    api.set_error_mode(saved | 0x8003)  # FAILCRITICALERRORS, NOGPFAULTERRORBOX, NOOPENFILEERRORBOX
    try:
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        return api.create(restricted, args[0], command, None, None, True, 0x08080004,
                          None, str(root), ctypes.byref(si), ctypes.byref(pi))
    finally:
        api.set_error_mode(saved)


def probe_fixture_process(api, original, restricted, groups, args, root, si, kind, timeout):
    # The two bounded probes have no database work. Each is a new owned process
    # in exactly the same reduced token/Job/handle/working-directory mode as the
    # actual child. Nothing is allowed to execute before token/Job checks.
    need(kind in {"native-probe", "python-probe"}, "host-guard")
    pi = ProcessInfo()
    child_token = w.HANDLE()
    finished = False
    try:
        need(create_fixture_process(api, restricted, args, root, si, pi), kind + "-create")
        api.job_member(pi.process)
        need(api.open_token(pi.process, 0x000A, ctypes.byref(child_token)), kind + "-token")
        api.same_user(original, child_token)
        need(not api.privileged(groups, child_token), kind + "-token")
        need(api.resume(pi.thread) == 1, kind + "-resume")
        result = api.wait(pi.process, timeout)
        need(result == 0, kind + ("-timeout" if result == 0x102 else "-wait"))
        finished = True
        code = w.DWORD()
        need(api.exit_code(pi.process, ctypes.byref(code)), kind + "-exit")
        if code.value != 0:
            raise TokenFixtureError(kind + "-exit", int(code.value))
    finally:
        if pi.process and not finished:
            api.terminate(pi.process, 1)
            api.wait(pi.process, 5000)
        for handle in (pi.thread, pi.process, child_token):
            if handle:
                api.close(handle)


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
    start_handle = ack_handle = None
    attrs = None
    null = None
    finished = False
    try:
        # Restrict the existing current-user primary token. Never request or
        # enable additional operating-system privileges.
        # TOKEN_ADJUST_DEFAULT handle right is required for the new
        # restricted token's default ACL; this does not enable privileges.
        need(api.open_token(api.current(), 0x008B, ctypes.byref(original)), "token-open")
        disabled = (SidAttributes * len(groups))(*[SidAttributes(ctypes.addressof(g), 0) for g in groups])
        need(api.restrict(original, 0x1, len(groups), disabled, 0, None, 0, None, ctypes.byref(restricted)), "token-restrict")
        api.same_user(original, restricted)
        need(not api.privileged(groups, restricted), "token-group")
        dacl_status = api.repair_restricted_default_dacl(restricted, original, groups)
        need(dacl_status in {"existing", "repaired"}, "token-dacl-verify")
        with (root / (phase + "-token-dacl-" + dacl_status + ".flag")).open("xb"):
            pass

        # Unnamed START/ACK events are a private bounded native handshake,
        # independent of Python CRT stdin/pipe initialization under a reduced
        # token. Explicitly inherit only these two events and a single NUL
        # handle for the three standard streams. No unrelated handle escapes.
        start_handle = api.make_event(None, True, False, None)
        ack_handle = api.make_event(None, True, False, None)
        need(start_handle and ack_handle, "child-events")
        null = open(os.devnull, "r+b")
        null_handle = msvcrt.get_osfhandle(null.fileno())
        for handle in (start_handle, ack_handle, null_handle):
            os.set_handle_inheritable(handle, True)
        handles = (w.HANDLE * 3)(start_handle, ack_handle, null_handle)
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
        si.startup.stdin = si.startup.stdout = si.startup.stderr = null_handle
        si.attributes = ctypes.addressof(attrs)
        # First distinguish Windows restricted-process launch itself from
        # Python's loader/site/bootstrap. Fixed commands, no shell input or DB.
        checkpoint(root, phase, "native-probe-start")
        cmd_exe = str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe")
        probe_fixture_process(api, original, restricted, groups,
                              [cmd_exe, "/d", "/c", "exit", "0"], root, si, "native-probe", 5000)
        checkpoint(root, phase, "native-probe-passed")
        checkpoint(root, phase, "python-probe-start")
        probe_marker = root / (phase + "-python-probe.flag")
        need(not probe_marker.exists(), "python-probe-marker")
        probe_fixture_process(api, original, restricted, groups,
                              [sys.executable, "-I", "-B", "-S", "-c",
                               "import sys; open(sys.argv[1], 'xb').close()", str(probe_marker)],
                              root, si, "python-probe", 10000)
        need(probe_marker.is_file() and probe_marker.stat().st_size == 0, "python-probe-marker")
        checkpoint(root, phase, "python-probe-passed")
        # First two real-child checkpoints run before the fixture's own guard,
        # imports or START/ACK. -S skips optional site/.pth startup; all actual
        # managed database code is standard-library-only and remains unchanged.
        seq, _ = last_checkpoint(root, phase)
        first = root / f"{phase}-progress-{seq + 1:04d}-python-bootstrap.flag"
        second = root / f"{phase}-progress-{seq + 2:04d}-python-runpy.flag"
        bootstrap = ("import sys; open(sys.argv[1], 'xb').close(); import runpy; "
                     "open(sys.argv[2], 'xb').close(); sys.argv=sys.argv[3:]; "
                     "runpy.run_path(sys.argv[0], run_name='__main__')")
        args = [sys.executable, "-I", "-B", "-S", "-c", bootstrap, str(first), str(second),
                str(Path(script).resolve()), str(root), phase, "--restricted-child", str(start_handle), str(ack_handle)]
        # EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW.
        # No CREATE_BREAKAWAY_FROM_JOB: same C# Job remains the hard fallback.
        need(create_fixture_process(api, restricted, args, root, si, pi), "process-create")
        api.job_member(pi.process)
        need(api.open_token(pi.process, 0x000A, ctypes.byref(child_token)), "child-token")
        api.same_user(original, child_token)
        need(not api.privileged(groups, child_token), "child-token")
        need(api.resume(pi.thread) == 1, "child-resume")
        need(api.signal_event(start_handle), "child-handshake")
        # Either ACK or early child exit; do not spend the database deadline
        # waiting for an interpreter that has never reached its own handshake.
        ready = (w.HANDLE * 2)(ack_handle, pi.process)
        result = api.wait_many(2, ready, False, 20000)
        if result == 1:
            code = w.DWORD()
            need(api.exit_code(pi.process, ctypes.byref(code)), "child-exit")
            finished = True
            raise TokenFixtureError("child-exit", int(code.value))
        need(result == 0, "child-ack-timeout" if result == 0x102 else "child-wait")
        begun = changed = time.monotonic()
        last = last_checkpoint(root, phase)
        while True:
            result = api.wait(pi.process, 1000)
            if result == 0:
                finished = True
                break
            need(result == 0x102, "child-wait")
            current = last_checkpoint(root, phase)
            now = time.monotonic()
            if current != last:
                last, changed = current, now
            need(now - begun < 35 * 60 and now - changed < checkpoint_budget(last[1]), "child-timeout")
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
        if null is not None:
            null.close()
        for handle in (pi.thread, pi.process, child_token, restricted, original, start_handle, ack_handle):
            if handle:
                api.close(handle)
