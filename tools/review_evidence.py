#!/usr/bin/env python3
"""Validate sanitized nanoFirewall hardware logs without activating anything.

This tool is intentionally review-only. It never edits source, never flips a
qualification bit and never emits gateway/address bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any

HEX = r"0x([0-9a-fA-F]{8})"

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def read_text(path: str) -> tuple[str, str]:
    raw = Path(path).read_bytes()
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError(f"{path}: evidence log too large")
    text = raw.decode("utf-8")
    if "\x00" in text:
        raise ValueError(f"{path}: NUL byte rejected")
    return text, sha256(raw)

def one(pattern: str, text: str, label: str, flags: int = 0) -> re.Match[str]:
    matches = list(re.finditer(pattern, text, flags))
    if len(matches) != 1:
        raise ValueError(f"{label}: expected exactly one match, got {len(matches)}")
    return matches[0]

def raw32(group: str) -> int:
    value = int(group, 16)
    return value - (1 << 32) if value & 0x80000000 else value

def review_readonly(diagnostic_path: str, calibration_path: str) -> dict[str, Any]:
    diagnostic, diagnostic_hash = read_text(diagnostic_path)
    calibration, calibration_hash = read_text(calibration_path)

    fw = one(r"^firmware=13\.60 raw=0x([0-9a-fA-F]{8}) target_13_60=1$",
             diagnostic, "diagnostic firmware", re.M)
    one(r"^routing_domains=1 strict_eligible=1$", diagnostic,
        "routing-domain count", re.M)

    route_counts: dict[str, dict[str, int]] = {}
    for family in ("IPv4", "IPv6"):
        match = one(
            rf"^route_snapshot={family} fib=0 bytes=(\d+) records=(\d+) "
            rf"defaults=(\d+) connected=(\d+) gateway_specific=(\d+) "
            rf"other=(\d+) parse=OK$",
            diagnostic, f"{family} route snapshot", re.M)
        values = list(map(int, match.groups()))
        if values[0] <= 0 or values[1] <= 0:
            raise ValueError(f"{family}: empty route snapshot")
        if values[2] != 1:
            raise ValueError(f"{family}: mutation probe requires exactly one default")
        if values[4] != 0 or values[5] != 0:
            raise ValueError(f"{family}: specific/other routed path present")
        route_counts[family.lower()] = {
            "bytes": values[0], "records": values[1],
            "defaults": values[2], "connected": values[3],
        }

        scope = one(
            rf"^route_scope={family} connected=(\\d+) matchable=(\\d+) "
            rf"unmatched=(\\d+) addresses_logged=0$",
            diagnostic, f"{family} connected-route scope", re.M)
        scope_connected, matchable, unmatched = map(int, scope.groups())
        if scope_connected != values[3]:
            raise ValueError(f"{family}: route/scope connected counts disagree")
        if unmatched != 0 or matchable != scope_connected:
            raise ValueError(
                f"{family}: connected routes are not all scope-correlatable")
        route_counts[family.lower()]["scope_matchable"] = matchable

    interface_lines = re.findall(
        r"^interface name=([A-Za-z0-9_.-]+) index=(\d+) "
        r"up=([01]) loopback=([01]) point_to_point=([01])$",
        diagnostic, re.M)
    candidates = [
        {"name": name, "route_ifindex": int(index)}
        for name, index, up, loopback, point_to_point in interface_lines
        if up == "1" and loopback == "0" and point_to_point == "0"
    ]
    if not candidates:
        raise ValueError("diagnostic: no up non-loopback non-P2P interface")

    one(r"^firmware=13\.60 raw=0x([0-9a-fA-F]{8})$",
        calibration, "calibration firmware", re.M)
    symbols = one(
        r"^symbols init=1 term=1 get4=1 get6=1 name_to_index=1 "
        r"mutators_resolved=0$",
        calibration, "read-only symbol set", re.M)
    del symbols

    init = one(rf"^sceNetInit raw_rc_signed=-?\d+ raw_rc_hex={HEX}$",
               calibration, "sceNetInit", re.M)
    get4 = one(
        rf"^get_default_v4 raw_rc_signed=-?\d+ raw_rc_hex={HEX} "
        rf"output_changed=1 bytes_logged=0$",
        calibration, "IPv4 getter", re.M)
    get6 = one(
        rf"^get_default_v6 raw_rc_signed=-?\d+ raw_rc_hex={HEX} "
        rf"output_changed=1 bytes_logged=0$",
        calibration, "IPv6 getter", re.M)

    mapping = []
    for native_id, signed, hex_value in re.findall(
        rf"^name_to_index native_id=(\d+) raw_rc_signed=(-?\d+) "
        rf"raw_rc_hex={HEX}$", calibration, re.M):
        mapping.append({
            "native_id": int(native_id),
            "raw_signed": int(signed),
            "raw_hex": f"0x{hex_value.lower()}",
        })
    if len(mapping) != 16 or [x["native_id"] for x in mapping] != list(range(16)):
        raise ValueError("calibration: expected complete Sony interface scan 0..15")

    term_match = re.findall(
        rf"^sceNetTerm raw_rc_signed=(-?\d+) raw_rc_hex={HEX}$",
        calibration, re.M)
    term = None
    if len(term_match) > 1:
        raise ValueError("sceNetTerm: duplicate result")
    if term_match:
        term = {
            "raw_signed": int(term_match[0][0]),
            "raw_hex": f"0x{term_match[0][1].lower()}",
        }
    elif "sceNetTerm skipped=init-result-not-zero" not in calibration:
        raise ValueError("sceNetTerm: neither measured nor explicitly deferred")

    init_raw = raw32(init.group(1))
    get4_raw = raw32(get4.group(1))
    get6_raw = raw32(get6.group(1))

    return {
        "schema": 1,
        "stage": "readonly-review",
        "firmware": "13.60",
        "review_required": True,
        "auto_activates_anything": False,
        "evidence_sha256": {
            "diagnostic": diagnostic_hash,
            "calibration": calibration_hash,
        },
        "firmware_raw_hex": f"0x{fw.group(1).lower()}",
        "route_summary": route_counts,
        "candidate_interfaces": candidates,
        "native_readonly": {
            "init_success_raw": init_raw,
            "get_v4_success_raw": get4_raw,
            "get_v6_success_raw": get6_raw,
            "term": term,
            "name_to_index_scan": mapping,
        },
        "mutation_probe_profile_prerequisites_met": True,
        "mutation_probe_profile_must_remain_disabled_until_human_review": True,
    }

def load_review(path: str) -> tuple[dict[str, Any], str]:
    raw = Path(path).read_bytes()
    obj = json.loads(raw)
    if obj.get("schema") != 1 or obj.get("stage") != "readonly-review":
        raise ValueError("read-only review JSON has unexpected schema/stage")
    if obj.get("firmware") != "13.60":
        raise ValueError("read-only review is not firmware 13.60")
    if obj.get("review_required") is not True:
        raise ValueError("read-only review lost review-required marker")
    return obj, sha256(raw)

def review_mutation(readonly_json: str, mutation_log: str) -> dict[str, Any]:
    readonly, readonly_hash = load_review(readonly_json)
    log, log_hash = read_text(mutation_log)

    one(r"^probe=ARMED token=consumed$", log, "arm token", re.M)
    del4 = one(rf"^del4 raw={HEX} effect=DEFAULT_REMOVED$", log, "del4", re.M)
    set4 = one(rf"^set4 raw={HEX} restore=PROVEN$", log, "set4", re.M)
    del6 = one(rf"^del6 raw={HEX} effect=DEFAULT_REMOVED$", log, "del6", re.M)
    set6 = one(rf"^set6 raw={HEX} restore=PROVEN$", log, "set6", re.M)
    init = one(rf"^net_init raw={HEX} expected=1$", log, "probe init", re.M)
    get4 = one(rf"^get4 raw={HEX} expected=1$", log, "probe get4", re.M)
    get6 = one(rf"^get6 raw={HEX} expected=1$", log, "probe get6", re.M)
    term = one(
        rf"^net_term raw={HEX} expectation_known=([01]) match_if_known=1$",
        log, "probe term", re.M)

    expected = readonly["native_readonly"]
    observed_readonly = {
        "init_success_raw": raw32(init.group(1)),
        "get_v4_success_raw": raw32(get4.group(1)),
        "get_v6_success_raw": raw32(get6.group(1)),
    }
    for key, value in observed_readonly.items():
        if expected.get(key) != value:
            raise ValueError(f"{key}: mutation probe disagrees with read-only evidence")

    qualification = one(
        rf"^qualification del4={HEX} set4={HEX} del6={HEX} set6={HEX}$",
        log, "qualification summary", re.M)
    summary = [raw32(x) for x in qualification.groups()]
    individual = [
        raw32(del4.group(1)), raw32(set4.group(1)),
        raw32(del6.group(1)), raw32(set6.group(1)),
    ]
    if summary != individual:
        raise ValueError("mutation summary disagrees with individual effects")

    raw_values = [
        observed_readonly["init_success_raw"],
        raw32(term.group(1)),
        observed_readonly["get_v4_success_raw"],
        individual[0], individual[1],
        observed_readonly["get_v6_success_raw"],
        individual[2], individual[3],
    ]

    evidence_id = int(
        hashlib.sha256((readonly_hash + log_hash).encode("ascii")).hexdigest()[:16],
        16,
    )
    if evidence_id == 0:
        evidence_id = 1

    return {
        "schema": 1,
        "stage": "native-abi-review",
        "firmware": "13.60",
        "review_required": True,
        "auto_activates_anything": False,
        "evidence_sha256": {
            "readonly_review_json": readonly_hash,
            "mutation_log": log_hash,
        },
        "native_abi_profile_template": {
            "schema": 2,
            "hardware_qualified_after_human_review": True,
            "firmware_major": 13,
            "firmware_minor": 60,
            "success_known": [1] * 8,
            "success_raw": raw_values,
        },
        "broader_qualification_template": {
            "capabilities_ready_after_human_review": [
                "READONLY_GETTERS",
                "ROUTE_SNAPSHOT",
                "INTERFACE_MAPPING",
                "MUTATE_DEFAULTS",
                "RESTORE_DEFAULTS",
            ],
            "evidence_id": evidence_id,
            "release_capabilities_not_yet_proven": [
                "LIFECYCLE",
                "EXTERNAL_CAPTURE",
            ],
        },
        "production_release_ready": False,
    }

def write_json(obj: dict[str, Any], output: str) -> None:
    data = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    Path(output).write_text(data, encoding="utf-8")

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ro = sub.add_parser("readonly")
    ro.add_argument("--diagnostic", required=True)
    ro.add_argument("--calibration", required=True)
    ro.add_argument("--output", required=True)

    mu = sub.add_parser("mutation")
    mu.add_argument("--readonly-review", required=True)
    mu.add_argument("--mutation-log", required=True)
    mu.add_argument("--output", required=True)

    args = parser.parse_args()
    if args.command == "readonly":
        result = review_readonly(args.diagnostic, args.calibration)
    else:
        result = review_mutation(args.readonly_review, args.mutation_log)
    write_json(result, args.output)

if __name__ == "__main__":
    main()
