"""Desktop-owned native startup. Do not invoke directly; the desktop opens a private job first."""
import _thread
import os
from pathlib import Path
import runpy
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parent.parent

def control():
    # EOF also means the desktop parent closed. Interrupt main so the existing
    # launcher runs its finally block; the Windows Job is the hard fallback.
    try:
        os.read(sys.stdin.fileno(), 4096)
    finally:
        _thread.interrupt_main()

def native_tshark_path(native_file):
    # Match start_native.py exactly. Explicit configuration is authoritative;
    # never silently use another decoder if the configured executable fails.
    config = dict(x.split("=", 1) for x in native_file.read_text(encoding="utf-8-sig").splitlines()
                  if x.strip() and not x.lstrip().startswith("#") and "=" in x)
    path = (config.get("TSHARK_PATH") or shutil.which("tshark") or
            ("C:/Program Files/Wireshark/tshark.exe" if os.name == "nt" else "tshark"))
    candidate = Path(path)
    # Do not allow network or relative paths, shell script wrappers, or a
    # differently named executable. The operator chooses a trusted vendor install.
    name = "tshark.exe" if os.name == "nt" else "tshark"
    if (not candidate.is_absolute() or str(candidate).startswith(("\\", "//")) or
            candidate.name.lower() != name or not candidate.is_file()):
        raise RuntimeError("A trusted, installed TShark decoder is required.")
    if os.name == "nt":
        import ctypes
        resolved = candidate.resolve(strict=True)
        # Fixed/removable drives only, including the actual reparse target.
        for local in (candidate, resolved):
            if ctypes.windll.kernel32.GetDriveTypeW(str(local.anchor)) not in (2, 3):
                raise RuntimeError("TShark must be on a local drive.")
        if resolved.name.lower() != name:
            raise RuntimeError("Unexpected TShark executable name.")
    return candidate

def supported_tshark_banner(banner):
    # Stable patched lines explicitly accepted in this release. Reject older,
    # prerelease and unknown release branches until reviewed against vendor advisories.
    match = re.match(rb"^TShark \(Wireshark\) (4\.6|5\.0)\.([0-9]{1,3})(?=\s|$)", banner)
    if not match:
        return False
    minimum = 11 if match.group(1) == b"4.6" else 1
    return int(match.group(2)) >= minimum

def supported_npcap_api_banner(banner):
    # The loaded DLL's direct pcap_lib_version() must use its own exact prefix.
    match = re.match(rb"^Npcap[ \t]+version[ \t]+([0-9]{1,3})\.([0-9]{1,3})(?:\.[0-9]{1,5})?(?=[ \t\r\n,]|$)", banner)
    return bool(match and int(match.group(1)) == 1 and int(match.group(2)) >= 90)

def supported_npcap_banner(banner):
    # Wireshark 4.6.11's actual Windows runtime banner has a feature line
    # "+Npcap 1.90, libpcap ..." under Runtime info, not "Npcap version".
    # Do not accept compile-time support, disabled features, prereleases,
    # WinPcap, unknown major versions, or arbitrary prose containing Npcap.
    runtime = re.search(rb"(?m)^Runtime info:[ \t]*\r?$", banner)
    modern = (re.findall(rb"(?m)^[ \t]*\+Npcap[ \t]+([0-9]{1,3})\.([0-9]{1,3})(?:\.[0-9]{1,5})?,[ \t]+libpcap[ \t]+[0-9]", banner[runtime.end():])
              if runtime else [])
    legacy = re.findall(rb"(?m)^[ \t]*(?:Running on[^\r\n]*?[ \t]+)?with[ \t]+Npcap(?:[ \t]+version)?[ \t]+([0-9]{1,3})\.([0-9]{1,3})(?:\.[0-9]{1,5})?(?=[ \t\r\n,]|$)", banner)
    matches = modern + legacy
    return len(matches) == 1 and int(matches[0][0]) == 1 and int(matches[0][1]) >= 90

def has_native_npcap_interface(output):
    # TShark -D lines may include extcap pseudo-devices or named pipes.
    # Count only the native Windows NPF GUID / loopback entries; never
    # disclose interface names/descriptions in status or logs.
    native = rb"(?m)^\s*[0-9]{1,6}\.\s+\\Device\\NPF_(?:Loopback|\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\})(?=[\s(]|$)"
    return re.search(native, output, flags=re.IGNORECASE) is not None

def probe_npcap_api():
    # Read-only Windows API probe executed in a timeout-bounded subprocess.
    # No StartService, configuration changes, driver install, pcap_open_live,
    # pcap_activate, packet reads, sends, or capture files.
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes as w
    import winreg

    # Admin-only Npcap can invoke an elevation helper when queried by an
    # ordinary user. Do not trigger it or change the organization's policy.
    # Missing/unreadable settings are unknown and therefore refused.
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Services\npcap\Parameters",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        admin_only, kind = winreg.QueryValueEx(key, "AdminOnly")
        if kind != winreg.REG_DWORD or admin_only != 0:
            return False

    class ServiceStatusProcess(ctypes.Structure):
        _fields_ = [(name, w.DWORD) for name in
                    ("service_type", "current_state", "controls_accepted", "win32_exit_code",
                     "service_specific_exit_code", "check_point", "wait_hint", "process_id", "service_flags")]

    scm = ctypes.WinDLL("advapi32", use_last_error=True, winmode=0x00000800)
    scm.OpenSCManagerW.argtypes = (w.LPCWSTR, w.LPCWSTR, w.DWORD)
    scm.OpenSCManagerW.restype = w.HANDLE
    scm.OpenServiceW.argtypes = (w.HANDLE, w.LPCWSTR, w.DWORD)
    scm.OpenServiceW.restype = w.HANDLE
    scm.QueryServiceStatusEx.argtypes = (w.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                          w.DWORD, ctypes.POINTER(w.DWORD))
    scm.QueryServiceStatusEx.restype = w.BOOL
    scm.CloseServiceHandle.argtypes = (w.HANDLE,)
    scm.CloseServiceHandle.restype = w.BOOL
    manager = scm.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT only
    if not manager:
        return False
    try:
        service = scm.OpenServiceW(manager, "npcap", 0x0004)  # SERVICE_QUERY_STATUS only
        if not service:
            return False
        try:
            status = ServiceStatusProcess()
            needed = w.DWORD()
            if not scm.QueryServiceStatusEx(service, 0, ctypes.byref(status), ctypes.sizeof(status),
                                             ctypes.byref(needed)):
                return False
            if status.service_type != 0x0001 or status.current_state != 0x0004:  # kernel driver, RUNNING
                return False
        finally:
            scm.CloseServiceHandle(service)
    finally:
        scm.CloseServiceHandle(manager)

    # Obtain the OS's actual system directory (not a caller-controlled env
    # path), require the installed driver image and official Npcap DLL folder.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x00000800)
    kernel.GetSystemDirectoryW.argtypes = (w.LPWSTR, w.UINT)
    kernel.GetSystemDirectoryW.restype = w.UINT
    buf = ctypes.create_unicode_buffer(32768)
    count = kernel.GetSystemDirectoryW(buf, len(buf))
    if not count or count >= len(buf):
        return False
    system = Path(buf.value).resolve(strict=True)
    driver = system / "drivers" / "npcap.sys"
    # Verify registered service image is the expected local kernel driver, not
    # merely a coincident file with the right name. The SCM already confirmed
    # the kernel service is running; Windows enforces its driver load policy.
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SYSTEM\CurrentControlSet\Services\npcap",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        image, kind = winreg.QueryValueEx(key, "ImagePath")
        accepted_images = {str(driver).casefold(), (r"\??" + "\\" + str(driver)).casefold(),
                           r"\systemroot\system32\drivers\npcap.sys",
                           r"system32\drivers\npcap.sys",
                           r"%systemroot%\system32\drivers\npcap.sys"}
        if (kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or
                not isinstance(image, str) or image.strip().strip('"').casefold() not in accepted_images):
            return False
    dll_dir = system / "Npcap"
    wpcap = dll_dir / "wpcap.dll"
    packet = dll_dir / "Packet.dll"
    for file in (driver, wpcap, packet):
        if not file.is_file() or file.resolve(strict=True) != file:
            return False
    # Absolute local DLL; dependencies may resolve only from this DLL's folder
    # or trusted System32, never from the project folder or arbitrary PATH.
    pcap = ctypes.CDLL(str(wpcap), winmode=0x00000100 | 0x00000800)
    pcap.pcap_lib_version.argtypes = ()
    pcap.pcap_lib_version.restype = ctypes.c_char_p
    banner = pcap.pcap_lib_version()
    if not banner or len(banner) > 8192 or not banner.startswith(b"Npcap version") or not supported_npcap_api_banner(banner):
        return False
    # Enumeration only. The API may refuse device access under the current
    # account; a zero-result or empty list is not readiness.
    pcap.pcap_findalldevs.argtypes = (ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_char))
    pcap.pcap_findalldevs.restype = ctypes.c_int
    pcap.pcap_freealldevs.argtypes = (ctypes.c_void_p,)
    pcap.pcap_freealldevs.restype = None
    head = ctypes.c_void_p()
    err = ctypes.create_string_buffer(256)
    rc = pcap.pcap_findalldevs(ctypes.byref(head), err)
    try:
        return rc == 0 and bool(head.value)
    finally:
        if head.value:
            pcap.pcap_freealldevs(head)

def bounded_tool(candidate, arguments, env, timeout, limit=8192):
    with tempfile.TemporaryFile(mode="w+b") as output:
        result = subprocess.run([str(candidate), *arguments], cwd=ROOT, env=env, check=False,
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                timeout=timeout, text=False)
        output.seek(0)
        data = output.read(limit + 1)
    if result.returncode != 0 or len(data) > limit:
        raise RuntimeError("The local prerequisite probe failed.")
    return data

def validate_windows_npcap(candidate, banner, env):
    # Probe the actual local system driver/API in a child so an
    # unresponsive driver cannot hang desktop startup.
    check = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--npcap-api-check"],
                           cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10, check=False)
    if check.returncode != 0 or not supported_npcap_banner(banner):
        raise RuntimeError("Npcap driver or loaded TShark capture library is unavailable.")
    interfaces = bounded_tool(candidate, ["-n", "-D"], env, timeout=10, limit=65536)
    if not has_native_npcap_interface(interfaces):
        raise RuntimeError("TShark did not enumerate a native Npcap interface.")

def validate_tshark(native_file, *, profile="live"):
    if profile not in {"live", "offline"}:
        raise SystemExit("Unknown desktop launch profile.")
    # No user plugins, extcap programs, profiles or name-resolution settings
    # participate in these read-only prerequisite probes. Vendor defaults and
    # the trusted installed program are the only basis for the check.
    with tempfile.TemporaryDirectory(prefix="netfusion-probe-") as probe_dir:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("WIRESHARK_")}
        env.update(WIRESHARK_CONFIG_DIR=probe_dir, WIRESHARK_EXTCAP_DIR=probe_dir,
                   WIRESHARK_PLUGIN_DIR=probe_dir)
        try:
            candidate = native_tshark_path(native_file)
            banner = bounded_tool(candidate, ["--version"], env, timeout=8)
            if not supported_tshark_banner(banner):
                raise RuntimeError("TShark version probe did not identify a supported patched release.")
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            print("NF_DESKTOP:TSHARK_REQUIRED", flush=True)
            raise SystemExit("TShark 4.6.11+ (4.6 series) or 5.0.1+ (5.0 series) is required for offline evidence decoding. Obtain a current supported installer at https://www.wireshark.org/download.html and configure TSHARK_PATH in .env.native.")
        print("NF_DESKTOP:TSHARK_OK", flush=True)
        if os.name == "nt" and profile == "live":
            try:
                validate_windows_npcap(candidate, banner, env)
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                print("NF_DESKTOP:NPCAP_REQUIRED", flush=True)
                raise SystemExit("Npcap 1.90+ is required for Windows desktop startup. Install/review the official licensed driver at https://npcap.com/; ensure the service and capture interface are available to this account. NetFusion never changes driver policy, elevates or captures during this check.")
            print("NF_DESKTOP:NPCAP_OK", flush=True)

def initialize_private_config():
    # The desktop owns stdin as a private, blocking control pipe. On Windows
    # an inherited synchronous pipe with a concurrent read can hang a child
    # during interpreter startup. Never pass the control handle to helpers.
    if not (ROOT / ".env").exists():
        subprocess.run([sys.executable, "-B", str(ROOT / "scripts/setup.py")],
                       cwd=ROOT, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=30)

def desktop_profile(handshake, *, terminated):
    # The private launcher control pipe chooses the mode once. No fallback.
    value = bytes(handshake)
    if value.strip() == b"START":
        return "live"
    if terminated and value in (b"START_OFFLINE", b"START_OFFLINE\r"):
        return "offline"
    raise SystemExit("Start from the NetFusion 2.0 desktop application.")


def main():
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Desktop startup requires Python 3.12.")
    # No native startup or child processes until the parent has assigned the
    # process to its kill-on-close Job and sent this private stdin handshake.
    if os.name == "nt":
        # The private pipe protocol uses bytes, not the current console code
        # page or CRT CR/LF translation.
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    handshake = bytearray()
    while len(handshake) < 16:
        char = os.read(sys.stdin.fileno(), 1)
        if not char or char == b"\n":
            break
        handshake.extend(char)
    profile = desktop_profile(handshake, terminated=char == b"\n")
    print("NF_DESKTOP:HANDSHAKE_OK", flush=True)
    if profile == "offline":
        print("NF_DESKTOP:PROFILE_OFFLINE", flush=True)
    threading.Thread(target=control, daemon=True).start()
    if not (ROOT / ".env.native").is_file():
        raise SystemExit("Configure dedicated local MySQL and PostgreSQL databases first.")
    validate_tshark(ROOT / ".env.native", profile=profile)
    # Preserve existing configuration. The upstream setup helper displays the
    # generated password; suppress it in desktop startup output. The operator
    # reads their private credentials locally in .env when required.
    initialize_private_config()
    os.chdir(ROOT)
    # Same process, so its services inherit the desktop-owned Windows Job.
    print("NF_DESKTOP:RUN_NATIVE", flush=True)
    if os.path.normcase(os.environ.get("NF_MANAGED_WORKSPACE", "")) == os.path.normcase(str(ROOT)) and (ROOT / ".managed-workspace").is_file():
        print("NF_DESKTOP:MANAGED_DB", flush=True)
        manager = runpy.run_path(str(ROOT / "scripts/managed_databases.py"))["managed_databases"]
        with manager(ROOT):
            runpy.run_path(str(ROOT / "scripts/start_native.py"), run_name="__main__", init_globals={"_DESKTOP_LAUNCH_PROFILE":profile})
    else:
        runpy.run_path(str(ROOT / "scripts/start_native.py"), run_name="__main__", init_globals={"_DESKTOP_LAUNCH_PROFILE":profile})

if __name__ == "__main__":
    if sys.argv[1:] == ["--npcap-api-check"]:
        # Deliberately limited to a local, read-only status code; this branch
        # cannot run native startup or bypass the mandatory production gate.
        try:
            raise SystemExit(0 if probe_npcap_api() else 1)
        except Exception:
            raise SystemExit(1)
    try:
        main()
    except KeyboardInterrupt:
        pass
