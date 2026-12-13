import json
import sys
import probes


def main() -> None:
    payload = json.loads(sys.stdin.read())
    entrypoint = payload["entrypoint"]
    params = payload.get("params", {})
    artifact_paths = payload.get("artifact_paths", [])
    fn = getattr(probes, entrypoint)
    result = fn(params=params, artifact_paths=artifact_paths)
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    main()
