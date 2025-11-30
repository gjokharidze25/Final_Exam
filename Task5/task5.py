import hashlib
import json
import sys
from pathlib import Path

def compute_hashes(path: Path):
    hashes = {
        "sha256": hashlib.sha256(),
        "sha1": hashlib.sha1(),
        "md5": hashlib.md5(),
    }
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}


def save_hashes(file_path: Path, hashes: dict, out_json: Path):
    data = {
        "file": str(file_path),
        "hashes": hashes,
    }
    out_json.write_text(json.dumps(data, indent=2))


def load_hashes(json_path: Path):
    return json.loads(json_path.read_text())


def main():
    if len(sys.argv) < 3:
        print("Usage:")
        print("  python hash_util.py init <file>       # compute & store hashes")
        print("  python hash_util.py check <file>      # recompute & compare")
        sys.exit(1)

    mode = sys.argv[1]
    target = Path(sys.argv[2])
    json_file = Path("hashes.json")

    if mode == "init":
        hashes = compute_hashes(target)
        save_hashes(target, hashes, json_file)
        print("Stored hashes for", target, "in hashes.json")
    elif mode == "check":
        if not json_file.exists():
            print("hashes.json not found, run init first.")
            sys.exit(1)

        stored = load_hashes(json_file)
        stored_hashes = stored["hashes"]
        current = compute_hashes(target)

        print("Stored hashes:", stored_hashes)
        print("Current hashes:", current)

        if current == stored_hashes:
            print("Integrity check: PASS")
        else:
            print("Integrity check: FAIL (file has been modified!)")
    else:
        print("Unknown mode:", mode)
        sys.exit(1)


if __name__ == "__main__":
    main()

