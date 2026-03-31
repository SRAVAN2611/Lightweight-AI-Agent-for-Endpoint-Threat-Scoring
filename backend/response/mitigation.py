from __future__ import annotations

from typing import Any


class MitigationEngine:
    """Simulates endpoint containment actions without changing the local machine."""

    def block_ip(self, ip_address: str) -> dict[str, Any]:
        return {
            "action": "block_ip",
            "target": ip_address,
            "status": "simulated",
            "details": f"Firewall deny rule staged for {ip_address}.",
        }

    def kill_process(self, process_name: str) -> dict[str, Any]:
        return {
            "action": "kill_process",
            "target": process_name,
            "status": "simulated",
            "details": f"Endpoint kill signal staged for process {process_name}.",
        }

    def isolate_host(self, host: str) -> dict[str, Any]:
        return {
            "action": "isolate_host",
            "target": host,
            "status": "simulated",
            "details": f"Containment VLAN isolation queued for {host}.",
        }
