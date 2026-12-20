from typing import Dict, List, Any, Optional


class FrameIndex:
    def __init__(self):
        self.records: List[Dict[str, Any]] = []

    def add(self, record: Dict[str, Any]) -> None:
        self.records.append(record)

    def clear(self) -> None:
        self.records = []

    def query(
        self,
        object_filter: Optional[str] = None,
        zone_filter: Optional[str] = None,
        min_severity: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        severity_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        min_rank = severity_order.get(min_severity or "NONE", 0)

        results = []
        for r in self.records:
            if object_filter and object_filter.lower() != "all":
                q = object_filter.lower()
                if not any(q in obj for obj in r["objects"]) and q not in r["description"].lower():
                    continue
            if zone_filter and zone_filter.lower() != "all":
                if r["zone"].lower() != zone_filter.lower():
                    continue
            if severity_order.get(r["highest_severity"], 0) < min_rank:
                continue
            if start_time and r["timestamp"] < start_time:
                continue
            if end_time and r["timestamp"] > end_time:
                continue
            results.append(r)
        return results

    def all_objects(self) -> List[str]:
        objs = set()
        for r in self.records:
            for o in r["objects"]:
                objs.add(o)
        return sorted(objs)

    def all_zones(self) -> List[str]:
        return sorted({r["zone"] for r in self.records})

    def all_alerts(self) -> List[Dict[str, Any]]:
        out = []
        for r in self.records:
            for a in r["alerts"]:
                out.append({
                    "frame_id": r["frame_id"],
                    "timestamp": r["timestamp"],
                    "zone": r["zone"],
                    **a,
                })
        return out



