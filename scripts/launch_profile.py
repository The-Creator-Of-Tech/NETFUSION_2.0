"""Runtime policy for the private desktop launcher; never read from HTTP or .env."""
from __future__ import annotations

OFFLINE_OVERRIDES = {
    "NETFUSION_ENABLE_BOUNDED_CAPTURE": "0",
    "NETFUSION_ENABLE_LIVE_CAPTURE": "0",
    "NETFUSION_ALLOWED_CIDRS": "",
    "NETFUSION_CAPTURE_INTERFACES": "",
    "NETFUSION_CAPTURE_CIDRS": "",
    "NETFUSION_CAPTURE_SENSOR_INTERFACES": "",
    "NETFUSION_ALLOW_EXTERNAL_AI": "0",
    "NETFUSION_ALLOW_EXTERNAL_LOOKUPS": "0",
    "GROQ_API_KEY": "",
    "ABUSEIPDB_API_KEY": "",
}


def validate_launch_profile(profile: str) -> str:
    if profile not in ("live", "offline"):
        raise SystemExit("Unknown desktop launch profile.")
    return profile


def apply_launch_profile(environment: dict, profile: str) -> dict:
    """A new child environment, independent of inherited mode and stale config."""
    profile = validate_launch_profile(profile)
    result = {**environment, "NETFUSION_LAUNCH_PROFILE": profile}
    if profile == "offline":
        result.update(OFFLINE_OVERRIDES)
    return result
