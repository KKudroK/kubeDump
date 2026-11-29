"""Verify the retained baseline evidence from the synthetic Pod."""

import hashlib
import json
from pathlib import Path
import random
import struct
import sys


def load(path):
    return json.loads(path.read_text())


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify_pod(directory, fixture, identity, executable, page):
    manifest = load(directory / "manifest.json")
    assert manifest["pod_uid"] == identity["uid"], "wrong Pod UID"
    assert manifest["build_provenance"]["runtime_executable_sha256"] == sha256(executable)
    process = next(
        row for row in manifest["processes"]
        if row["identity"]["pid"] == identity["pid"]
    )
    assert process["identity"]["container_id"] == identity["container_id"]
    assert process["status"] == "complete", process["status"]
    assert manifest["status"] == "complete", manifest["status"]
    assert process["details"]["coverage"]["complete"] is True
    for row in manifest["processes"]:
        assert sha256(directory / row["file"]) == row["details"]["core_sha256"]

    with (directory / process["file"]).open("rb") as core:
        elf_header = core.read(64)
        assert elf_header[:6] == b"\x7fELF\x02\x01"
        assert struct.unpack_from("<HH", elf_header, 16) == (4, 62), "wrong ELF type or machine"
        phoff, phsize, phcount = struct.unpack_from("<Q14xHH", elf_header, 32)
        core.seek(phoff)
        headers = [
            struct.unpack_from("<IIQQQQQQ", core.read(phsize)) for _ in range(phcount)
        ]
        assert any(header[0] == 4 for header in headers), "missing PT_NOTE"
        address = fixture["address"]
        for kind, _, offset, vaddr, _, file_size, _, _ in headers:
            if kind == 1 and vaddr <= address <= vaddr + file_size - len(page):
                core.seek(offset + address - vaddr)
                assert core.read(len(page)) == page, "wrong bytes at the fixture address"
                break
        else:
            raise AssertionError("fixture address outside captured PT_LOAD ranges")
    return {
        "status": manifest["status"],
        "core_hashes_verified": len(manifest["processes"]),
        "fixture_bytes": len(page),
    }


def verify_kernel(directory, mode, executable, fixture_pid, page):
    manifest = load(directory / "manifest.json")
    assert manifest["status"] == "complete_for_policy", manifest["status"]
    assert manifest["unavailable_bytes"] == manifest["unprocessed_bytes"] == 0
    assert manifest["retention_mode"] == mode
    assert manifest["build_provenance"]["runtime_executable_sha256"] == sha256(executable)
    ledger = directory / "ranges.jsonl"
    assert sha256(ledger) == manifest["ranges_sha256"], "ranges.jsonl SHA-256 mismatch"
    image = directory / manifest["artifact"]
    image_digest = hashlib.sha256()
    counts = {"selected": 0, "excluded": 0, "unavailable": 0}
    selected_ranges = 0
    linked_tmpfs_matches = 0
    with ledger.open() as ranges, image.open("rb") as dump:
        for line in ranges:
            row = json.loads(line)
            start, length = row["physical_start"], row["bytes"]
            if row["status"] != "selected":
                key = "excluded" if row["status"] == "policy_excluded" else "unavailable"
                counts[key] += length
                continue
            assert dump.tell() == row["file_offset"], "range offset mismatch"
            header = dump.read(32)
            assert header == struct.pack("<IIQQQ", 0x4C694D45, 1, start, start + length - 1, 0)
            body = dump.read(length)
            assert len(body) == length
            assert hashlib.sha256(body).hexdigest() == row["sha256"]
            image_digest.update(header)
            image_digest.update(body)
            counts["selected"] += length
            selected_ranges += 1
            for ref in row.get("resource_pages_before", []):
                reference = ref["reference"]
                origin = reference.get("origin", {})
                if (
                    ref["category"] == "file_cache"
                    and ref["same_fields"] is True
                    and reference.get("role") == "file_bytes"
                    and reference.get("pid") == fixture_pid
                    and reference.get("file_offset") == 0
                    and origin.get("kind") == "extended_linked_tmpfs"
                    and origin["nlink"] > 0
                ):
                    offset = ref["physical"] - start
                    assert 0 <= offset <= length - len(page), "tmpfs page outside LiME range"
                    linked_tmpfs_matches += body[offset:offset + len(page)] == page
        assert dump.tell() == image.stat().st_size == manifest["file_bytes"]
    assert image_digest.hexdigest() == manifest["lime_sha256"], "LiME SHA-256 mismatch"
    for key, field in (("selected", "payload_bytes"), ("excluded", "policy_excluded_bytes"),
                       ("unavailable", "unavailable_bytes")):
        assert counts[key] == manifest[field], f"{field} mismatch"
    return {
        "status": manifest["status"],
        "selected_ranges": selected_ranges,
        "payload_bytes": counts["selected"],
        "linked_tmpfs_matches": linked_tmpfs_matches,
    }


def main(root):
    evidence = root / "evidence"
    fixture = load(evidence / "fixture-log.json")
    identity = load(evidence / "fixture-identity.json")
    pod = verify_pod(evidence / "pod", fixture, identity, root / "bin/poddump",
                     random.Random(43102).randbytes(4096))
    page = random.Random(43103).randbytes(4096)
    kernels = {
        mode: verify_kernel(
            evidence / f"kernel-{mode}", mode, root / "bin/kerneldump", identity["pid"], page
        )
        for mode in ("default", "extended")
    }
    assert kernels["default"]["linked_tmpfs_matches"] == 0
    assert kernels["extended"]["linked_tmpfs_matches"] > 0, "missing linked tmpfs fixture page"
    print(json.dumps({"pod": pod, "kernel": kernels}, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run verification with Python assertions enabled.")
    main(Path(sys.argv[1]))
