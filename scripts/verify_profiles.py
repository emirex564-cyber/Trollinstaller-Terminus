#!/usr/bin/env python3
"""Verify Zenmine offline profiles against their bundled kernel resources.

Runs on macOS/Linux in CI before the IPA build. Fails closed on any mismatch.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "Application/Dopamine/Resources"
MANIFEST = RES / "ZenmineProfiles.json"
GEOM_KEYS = [
    "read_post_object_link_offset",
    "read_sink_low_plane",
    "read_sink_high_plane",
    "write_low_plane",
    "write_high_plane",
]
REQUIRED_EXTRA = [
    "static_kernel_base", "image_size", "trace_ring_base", "trace_ring_counter",
    "scratch_base", "scratch_size", "host_vm_info64_control_base",
    "host_vm_info64_data_base", "host_vm_info64_size",
    "socket_pid_hash_descriptor", "socket_aperture_count_pointer",
    "socket_aperture_table_pointer", "socket_debug", "bulk_read_control_base",
    "bulk_read_data_base", "bulk_read_ack_control_base",
    "bulk_read_ack_data_base", "read_post_object_link_offset",
    "read_sink_low_plane", "read_sink_high_plane", "write_low_plane",
    "write_high_plane", "hwx_cpusubtype", "ane_hwx_cpu_subtype",
]
# Raw SHA256 of the bundled files and decompressed kernel digest (matches profile).
EXPECTED = {
    ("iPhone12,1", "24A5390f"): {
        "decompressed": "023cd1efa2e9bbb04e73dde6fa19c6f85eb58954848debff2931f92178347163",
        "raw": {"kernelcache": "011f644fa83683341f667da7c401212dad2593f3923e04ab91b45b52faa7c81a"},
    },
    ("iPhone12,1", "24B156"): {
        "decompressed": "31bfa6e44934c0cfce3a1633eab90f27555cb285b6f417402965bcf8eca07a9e",
        "raw": {
            "kernelcache.iPhone12,1-24B156": "b809248cfe59f63eee79c7c1b562319d70652496120ab4362b563ccad4fcba70",
            "sptm.iPhone12,1-24B156.img4": "2a17979fe8ee35cec2b017b2258c71aafb4b9298a4c394846059d1c714bfea7a",
            "txm.iPhone12,1-24B156.img4": "284e5413dfd447dc81c8840e92748dc8a390b474142f390c1fddee1ac1c716b6",
        },
        # Exact runtime-consumed layout for the 27.2.1 iPhone12,1 kernelcache.
        "extra_values": {
            "static_kernel_base": 0xFFFFFFF00700C000,
            "image_size": 0x3FE8000,
            "trace_ring_base": 0xFFFFFFF00AFB3190,
            "trace_ring_counter": 0xFFFFFFF00AFB3190 + 0x18000,
            "scratch_base": 0xFFFFFFF00AD9D000,
            "scratch_size": 0x3000,
            "text_exec_base": 0xFFFFFFF00A1A4000,
            "host_vm_info64_control_base": 0xFFFFFFF00ACD00F0,
            "host_vm_info64_data_base": 0xFFFFFFF00AD5D650,
            "host_vm_info64_size": 0x1A0,
            "bulk_read_control_base": 0xFFFFFFF00ACD01E0,
            "bulk_read_data_base": 0xFFFFFFF00AD5D8EC,
            "bulk_read_ack_control_base": 0xFFFFFFF00ACD0118,
            "bulk_read_ack_data_base": 0xFFFFFFF00AD5D7F0,
            "socket_pid_hash_descriptor": 0xFFFFFFF00AD97058,
            "socket_aperture_count_pointer": 0xFFFFFFF007C7F1B8,
            "socket_aperture_table_pointer": 0xFFFFFFF007C7F1C0,
            "socket_debug": 0xFFFFFFF00AD58038,
            "read_post_object_link_offset": 0,
            "read_sink_low_plane": 235,
            "read_sink_high_plane": 236,
            "write_low_plane": 91,
            "write_high_plane": 92,
            "hwx_cpusubtype": 3,
            "ane_hwx_cpu_subtype": 3,
        },
    },
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fail(message: str) -> None:
    print("ERROR: " + message, file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decompressed-dir", type=Path,
                        help="optional dir with <machine>-<build>.dec decompressed kernelcaches")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST.read_text())
    profiles = manifest.get("profiles", [])
    seen = set()
    for entry in profiles:
        if entry.get("status") != "validated":
            continue
        machine = entry["machine"]
        build = entry["build"]
        seen.add((machine, build))
        chip = manifest["chips"].get(entry["chip"])
        if not isinstance(chip, dict):
            fail(f"profile {entry.get('id')} references unknown chip {entry.get('chip')}")
        resource = RES / entry["resource"]
        if not resource.is_file():
            fail(f"missing profile resource {resource}")
        doc = json.loads(resource.read_text())
        profile = doc.get("profile")
        if not isinstance(profile, dict):
            fail(f"{resource.name}: missing profile object")
        for key in ("machine", "build", "kernel_uuid", "kernel_sha256"):
            if profile.get(key) != entry.get(key):
                fail(f"{resource.name}: profile {key} does not match manifest pin")
            if doc.get(key) is not None and doc.get(key) != entry.get(key):
                fail(f"{resource.name}: top-level {key} does not match manifest pin")
        extra = profile.get("extra_db_offsets")
        if not isinstance(extra, dict):
            fail(f"{resource.name}: extra_db_offsets missing")
        for key in REQUIRED_EXTRA:
            if not isinstance(extra.get(key), int):
                fail(f"{resource.name}: extra_db_offsets.{key} missing or non-numeric")

        variants = chip.get("geometry_variants") or [chip]
        matched = False
        for variant in variants:
            if not isinstance(variant, dict):
                continue
            values = [variant.get(key) for key in GEOM_KEYS]
            if all(isinstance(value, int) for value in values) and \
                    all(extra.get(key) == value for key, value in zip(GEOM_KEYS, values)):
                matched = True
                break
        if not matched:
            fail(f"{resource.name}: geometry does not match any {entry['chip']} geometry_variants entry")

        expected = EXPECTED.get((machine, build), {})
        for key, value in expected.get("extra_values", {}).items():
            if extra.get(key) != value:
                fail(f"{resource.name}: extra_db_offsets.{key}={extra.get(key)!r}, expected {value!r}")

        resources = entry.get("resources", {})
        for kind, filename in resources.items():
            path = RES / filename
            if not path.is_file():
                fail(f"{entry['id']}: missing bundled {kind} resource {filename}")
            raw_expected = expected.get("raw", {}).get(filename)
            if raw_expected and sha256_file(path) != raw_expected:
                fail(f"{filename}: raw sha256 mismatch")
        if expected.get("decompressed") and args.decompressed_dir:
            dec = args.decompressed_dir / f"{machine}-{build}.dec"
            if dec.is_file() and sha256_file(dec) != expected["decompressed"]:
                fail(f"{dec.name}: decompressed kernel sha256 mismatch")
        print(f"OK {entry['id']}: uuid={entry['kernel_uuid']} sha256={entry['kernel_sha256']}")

    if ("iPhone12,1", "24B156") not in seen:
        fail("manifest has no validated iPhone12,1-24B156 profile")
    print(f"verified {len(seen)} validated profile(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
