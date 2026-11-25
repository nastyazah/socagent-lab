import json
import re
from pathlib import Path


def _attack_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _short(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = " ".join(text.split())
    text = re.sub(r"\s+([.,;:])", r"\1", text)
    first = text.split(". ")[0].strip()
    return first[:240]


def build(stix_path, out_path):
    data = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    objs = data["objects"]
    by_id = {o["id"]: o for o in objs if "id" in o}
    revoked_by = {o["source_ref"]: o["target_ref"] for o in objs
                  if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"}
    techniques = {}
    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        tid = _attack_id(o)
        if not tid:
            continue
        status = "revoked" if o.get("revoked") else ("deprecated" if o.get("x_mitre_deprecated") else "active")
        entry = {"name": o["name"], "status": status,
                 "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                 "desc": _short(o.get("description"))}
        if status == "revoked" and o["id"] in revoked_by:
            target = by_id.get(revoked_by[o["id"]])
            if target and _attack_id(target):
                entry["replaced_by"] = _attack_id(target)
        techniques[tid] = entry
    coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    meta = {"attack_version": coll.get("x_mitre_version"), "modified": coll.get("modified"), "count": len(techniques)}
    out = {"meta": meta, "techniques": dict(sorted(techniques.items()))}
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return meta
