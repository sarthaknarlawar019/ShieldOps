"""Correlate normalized scanner observations with the same scan's CycloneDX graph."""
import hashlib
import json
import sys
from collections import defaultdict, deque


def recommendations(report):
    imports = set()
    for row in report["rows"]:
        imports.update(row.get("imports", []))
    components = defaultdict(list)
    parents = defaultdict(set)
    for item in report["components"]:
        if item.get("bom-ref") and item.get("version"):
            components[(item.get("name"), item["version"])].append(item["bom-ref"])
    for link in report["dependencies"]:
        for child in link.get("dependsOn", []):
            parents[child].add(link["ref"])

    ordered = []
    for row in report["rows"]:
        package = row.get("packageName")
        evidence = []
        if package:
            digest = hashlib.sha256(package.encode()).hexdigest()[:24]
            if digest in imports and row.get("packageEcosystem") in (None, "npm"):
                evidence.append("possible source import")
            refs = components.get((package, row.get("installedVersion")), [])
            if len(refs) == 1:
                pending = deque(refs)
                seen = set(refs)
                while pending:
                    for parent in parents[pending.popleft()]:
                        if parent not in seen:
                            seen.add(parent)
                            pending.append(parent)
                evidence.append(f"SBOM version match with {len(seen)-1} upstream components")
        weight = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2}.get(row["severity"], 1)
        if row.get("exposure") == "current":
            weight += 2
        ordered.append((weight, len(evidence), row["fingerprint"], evidence))
    return [{"fingerprint": key, "confidence": ["scanner only", "corroborated", "multiple signals"][score],
             "evidence": evidence} for _, score, key, evidence in sorted(ordered, reverse=True)[:8]]


if __name__ == "__main__":
    json.dump(recommendations(json.load(sys.stdin)), sys.stdout)
