"""Low-level tshark command construction and execution."""

import subprocess
from typing import Iterable, List, Optional

from core.config import TSHARK_PATH

PROTOCOL_FIELD = "_ws.col.Protocol"

PACKET_LIST_FIELDS = [
    "frame.number",
    "frame.time",
    "ip.src",
    "ip.dst",
    "eth.src",
    "eth.dst",
    "_ws.col.protocol",
    "frame.len",
    "_ws.col.info",
    "dhcp.option.hostname",
    "http.host",
    "nbns.name",
    "nbns.netbios_name",
    "dns.qry.name",
    "ipv6.src",
    "ipv6.dst",
    "tls.handshake.extensions_server_name",
]

CONVERSATION_FIELDS = [
    "ip.src",
    "ip.dst",
    PROTOCOL_FIELD,
]

HTTP_REQUEST_FIELDS = [
    "http.host",
    "http.request.method",
    "http.request.uri",
]

DNS_QUERY_FIELDS = [
    "dns.qry.name",
]


def build_tshark_command(*args: str) -> List[str]:
    return [TSHARK_PATH, "-n", *args]


def run_tshark(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        build_tshark_command(*args),
        capture_output=True,
        text=True,
        timeout=kwargs.pop('timeout', 45),
        **kwargs,
    )


def validate_tshark_result(result: subprocess.CompletedProcess) -> None:
    if result.returncode != 0:
        raise RuntimeError(f"tshark failed: {result.stderr.strip()}")


def extract_fields(
    path: str,
    fields: Iterable[str],
    display_filter: Optional[str] = None,
) -> subprocess.CompletedProcess:
    args = ["-r", path, "-T", "fields"]
    for field in fields:
        args.extend(["-e", field])
    if display_filter:
        args.extend(["-Y", display_filter])
    result=run_tshark(*args)
    validate_tshark_result(result)
    return result


def list_interfaces() -> List[dict]:
    result = run_tshark("-D")
    interfaces = []

    for line in result.stdout.splitlines():
        if "." not in line:
            continue

        idx, name = line.split(".", 1)
        name_val = name.strip()

        if "(" in name_val and name_val.endswith(")"):
            value, label_part = name_val.split("(", 1)
            value = value.strip()
            label = label_part[:-1].strip()
        else:
            value = name_val
            label = name_val

        # Standardize labels for Wi-Fi, Ethernet, Loopback
        if "loopback" in label.lower() or "loopback" in value.lower():
            label = "Loopback"
        elif "wi-fi" in label.lower() or "wifi" in label.lower():
            label = "Wi-Fi"
        elif "ethernet" in label.lower():
            label = "Ethernet"

        interfaces.append({
            "label": label,
            "value": value,
        })

    return interfaces


def extract_protocol_lines(path: str) -> List[str]:
    result = extract_fields(path, [PROTOCOL_FIELD])
    protocols = []

    for line in result.stdout.splitlines():
        protocol = line.strip()
        if protocol:
            protocols.append(protocol)

    return protocols


def extract_conversation_lines(path: str) -> List[str]:
    result = extract_fields(path, CONVERSATION_FIELDS)
    return result.stdout.splitlines()


def extract_packet_list_output(path: str) -> subprocess.CompletedProcess:
    result = extract_fields(path, PACKET_LIST_FIELDS)
    validate_tshark_result(result)
    return result


def get_packet_verbose_details(path: str, packet_number: int) -> subprocess.CompletedProcess:
    return run_tshark(
        "-r",
        path,
        "-Y",
        f"frame.number=={packet_number}",
        "-V",
    )


def get_tcp_stream_id(path: str, packet_number: int) -> str:
    result = extract_fields(
        path,
        ["tcp.stream"],
        display_filter=f"frame.number=={packet_number}",
    )
    return result.stdout.strip()


def follow_tcp_stream(path: str, stream_id: str) -> subprocess.CompletedProcess:
    return run_tshark(
        "-r",
        path,
        "-q",
        "-z",
        f"follow,tcp,ascii,{stream_id}",
    )


def extract_http_request_lines(path: str) -> List[str]:
    result = extract_fields(
        path,
        HTTP_REQUEST_FIELDS,
        display_filter="http.request",
    )
    return result.stdout.splitlines()


def extract_dns_query_lines(path: str) -> List[str]:
    result = extract_fields(path, DNS_QUERY_FIELDS)
    return result.stdout.splitlines()


def extract_http_host_lines(path: str) -> List[str]:
    result = extract_fields(path, ["http.host"])
    return result.stdout.splitlines()


def extract_tls_session_lines(path: str) -> List[str]:
    result = extract_fields(
        path,
        ["tls.handshake.extensions_server_name", "ssl.handshake.extensions_server_name"],
    )
    return result.stdout.splitlines()

