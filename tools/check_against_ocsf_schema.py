"""Check emitted events against the official OCSF schema repository.

    git clone --depth 1 --branch v1.3.0 https://github.com/ocsf/ocsf-schema.git
    python tools/check_against_ocsf_schema.py ./ocsf-schema [events.ocsf.jsonl]

For every event it verifies that each attribute name exists on the event class
(or on the nested object it belongs to), and that every *_id value is a valid
enum member. Free-form objects (`unmapped`) are not descended into.
"""
import json
import os
import sys
from pathlib import Path

CLASS_FILES = {1007: "events/system/process.json", 4001: "events/network/network_activity.json"}
FREE_FORM = {"unmapped", "raw_data"}


class Schema:
    def __init__(self, root):
        self.root = Path(root)
        self.dictionary = self._load("dictionary.json")["attributes"]

    def _load(self, rel):
        with open(self.root / rel, encoding="utf-8") as fh:
            return json.load(fh)

    def attributes(self, rel):
        """Attribute definitions of a class/object, following `extends` and `$include`."""
        doc = self._load(rel)
        out = {}
        parent = doc.get("extends")
        if parent:
            folder = "objects" if rel.startswith("objects") else "events"
            candidates = [f"{folder}/{parent}.json"] + [
                f"events/{d}/{parent}.json" for d in os.listdir(self.root / "events")
                if (self.root / "events" / d).is_dir()]
            for cand in candidates:
                if (self.root / cand).exists():
                    out.update(self.attributes(cand))
                    break
        attrs = doc.get("attributes", {})
        includes = attrs.get("$include", [])
        for inc in includes if isinstance(includes, list) else []:
            if (self.root / inc).exists():
                out.update({k: v for k, v in self._load(inc).get("attributes", {}).items() if k != "$include"})
        out.update({k: v for k, v in attrs.items() if k != "$include"})
        return out

    def check(self, obj, attrs, where, problems):
        for key, value in obj.items():
            if key not in attrs:
                problems.append(f"{where}.{key}: not an attribute of this class/object")
                continue
            if key in FREE_FORM:
                continue
            object_type = self.dictionary.get(key, {}).get("type")
            if isinstance(value, dict) and object_type and (self.root / "objects" / f"{object_type}.json").exists():
                self.check(value, self.attributes(f"objects/{object_type}.json"), f"{where}.{key}", problems)
            enum = attrs[key].get("enum") or self.dictionary.get(key, {}).get("enum")
            if key.endswith("_id") and enum and str(value) not in enum:
                problems.append(f"{where}.{key}={value}: not one of {sorted(enum)}")


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    schema = Schema(argv[0])
    events_path = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent / "output" / "events.ocsf.jsonl"
    events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    problems = []
    for ev in events:
        attrs = schema.attributes(CLASS_FILES[ev["class_uid"]])
        schema.check(ev, attrs, ev["class_name"], problems)
    print(f"checked {len(events)} events from {events_path}")
    print("\n".join(sorted(set(problems))) or "OK: every attribute and enum value exists in the OCSF schema")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
