from __future__ import annotations

import json
import random
import urllib.request


class DDoSSimulator:
    @staticmethod
    def generate_event() -> dict[str, object]:
        return {
            "kind": "ddos",
            "title": "DDoS flood emulation launched",
            "source_ip": ".".join(
                [
                    str(random.choice([45, 52, 77, 92, 103, 185])),
                    str(random.randint(1, 254)),
                    str(random.randint(1, 254)),
                    str(random.randint(1, 254)),
                ]
            ),
            "intensity": random.randint(88, 99),
        }

    @staticmethod
    def push(base_url: str = "http://127.0.0.1:8000") -> dict[str, object]:
        request = urllib.request.Request(
            f"{base_url.rstrip('/')}/api/simulate/ddos",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))


if __name__ == "__main__":
    print(json.dumps(DDoSSimulator.push(), indent=2))
