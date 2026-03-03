import json
import os
import threading


class CRPDatabase:
    """Thread-safe JSON-backed Challenge-Response Pair database."""

    def __init__(self, filepath="crp_store.json"):
        self.filepath = filepath
        self.lock = threading.Lock()
        if os.path.exists(filepath):
            with open(filepath, "r") as f:
                self.data = json.load(f)
        else:
            self.data = {"devices": {}}

    def _save(self):
        with open(self.filepath, "w") as f:
            json.dump(self.data, f, indent=2)

    def store_crp(self, device_id, challenge_hex, response_hex):
        """Store a challenge-response pair for a device."""
        with self.lock:
            if device_id not in self.data["devices"]:
                self.data["devices"][device_id] = {"crp_pairs": []}
            self.data["devices"][device_id]["crp_pairs"].append({
                "challenge": challenge_hex,
                "response": response_hex,
                "used": False,
            })
            self._save()

    def clear_device(self, device_id):
        """Remove all CRP pairs for a device (for re-enrollment)."""
        with self.lock:
            if device_id in self.data["devices"]:
                self.data["devices"][device_id]["crp_pairs"] = []
                self._save()

    def get_unused_crp(self, device_id):
        """Get the first unused CRP pair for a device, or None."""
        with self.lock:
            if device_id not in self.data["devices"]:
                return None
            for crp in self.data["devices"][device_id]["crp_pairs"]:
                if not crp["used"]:
                    return crp
            return None

    def mark_crp_used(self, device_id, challenge_hex):
        """Mark a specific CRP pair as consumed."""
        with self.lock:
            if device_id not in self.data["devices"]:
                return
            for crp in self.data["devices"][device_id]["crp_pairs"]:
                if crp["challenge"] == challenge_hex:
                    crp["used"] = True
                    break
            self._save()

    def get_stats(self, device_id):
        """Get enrollment stats for a device."""
        with self.lock:
            if device_id not in self.data["devices"]:
                return {"total": 0, "used": 0, "available": 0}
            pairs = self.data["devices"][device_id]["crp_pairs"]
            used = sum(1 for p in pairs if p["used"])
            return {
                "total": len(pairs),
                "used": used,
                "available": len(pairs) - used,
            }
