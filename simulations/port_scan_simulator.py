from __future__ import annotations

import json
import random
import urllib.request


class PortScanSimulator:
    @staticmethod
    def generate_event() -> dict[str, object]:
        return {
            "kind": "port_scan",
            "title": "Port scan emulation launched",
            "source_ip": ".".join(
                [
                    str(random.choice([8, 31, 61, 134, 172, 203])),
                    str(random.randint(1, 254)),
                    str(random.randint(1, 254)),
                    str(random.randint(1, 254)),
                ]
            ),
            "port_count": random.randint(18, 42),
        }

    @staticmethod
    def push(base_url: str = "http://127.0.0.1:8000") -> dict[str, object]:
        request = urllib.request.Request(
            f"{base_url.rstrip('/')}/api/simulate/port-scan",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))


if __name__ == "__main__":
    print(json.dumps(PortScanSimulator.push(), indent=2))
