from typing import Dict, List, Any


def _hour_from_ts(timestamp: str) -> int:
    try:
        return int(timestamp.split(":")[0])
    except Exception:
        return 12


def is_after_hours(timestamp: str) -> bool:
    """After-hours window: 22:00 through 05:59."""
    hour = _hour_from_ts(timestamp)
    return hour >= 22 or hour < 6


def evaluate_frame_rules(frame: Dict[str, Any], state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate deterministic security & safety rules against a single frame
    while updating cross-frame state (repeat sightings, loitering streak).
    """
    ts = frame.get("timestamp", "00:00")
    zone = frame.get("zone", "Unknown")
    desc = frame.get("description", "")
    desc_lower = desc.lower()
    objects = [o.lower() for o in frame.get("objects", [])]
    battery = frame.get("battery_pct", 100)

    # Track named vehicles across frames
    vehicle_counts = state.setdefault("vehicle_counts", {})
    vehicle_last_seen = state.setdefault("vehicle_last_seen", {})
    repeat_events: List[str] = []

    tracked_vehicles = [o for o in objects if any(k in o for k in ["f150", "truck", "van", "sedan"])]
    for v in tracked_vehicles:
        vehicle_counts[v] = vehicle_counts.get(v, 0) + 1
        prev_ts = vehicle_last_seen.get(v)
        # Only count as a repeat visit if seen later (distinct timestamp > 60 min or returning after another zone)
        if prev_ts and prev_ts != ts and vehicle_counts[v] >= 2:
            if prev_ts[:2] != ts[:2] or state.get("last_zone") != zone:
                repeat_events.append(f"{v.title()} seen again (count: {vehicle_counts[v]}, prior: {prev_ts})")
        vehicle_last_seen[v] = ts

    # Track consecutive person sightings in same zone (loitering)
    loiter_tracker = state.setdefault("loiter_tracker", {})
    if "person" in objects:
        if state.get("last_zone") == zone:
            loiter_tracker[zone] = loiter_tracker.get(zone, 1) + 1
        else:
            loiter_tracker[zone] = 1
    else:
        loiter_tracker[zone] = 0

    state["last_zone"] = zone

    alerts: List[Dict[str, str]] = []
    severity = "NONE"

    def bump(level: str):
        order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        nonlocal severity
        if order[level] > order[severity]:
            severity = level

    # Rule 1: Breach / forced entry keywords
    if any(k in desc_lower for k in ["climbing", "pry open", "breach", "forced", "breaking"]):
        alerts.append({
            "rule": "PERIMETER_BREACH",
            "severity": "CRITICAL",
            "message": f"Possible perimeter breach or forced entry at {zone} ({ts}).",
            "recommendation": "Dispatch security immediately, activate floodlights, and hold drone at safe observation altitude.",
        })
        bump("CRITICAL")

    # Rule 2: After-hours person
    if "person" in objects and is_after_hours(ts):
        if loiter_tracker.get(zone, 0) >= 2:
            alerts.append({
                "rule": "AFTER_HOURS_LOITERING",
                "severity": "HIGH",
                "message": f"Person loitering at {zone} ({ts}) for {loiter_tracker[zone]} consecutive frames.",
                "recommendation": "Verify identity via intercom, alert on-duty guard, and continue orbital tracking.",
            })
            bump("HIGH")
        else:
            alerts.append({
                "rule": "AFTER_HOURS_PERSON",
                "severity": "HIGH",
                "message": f"Unidentified person spotted after hours at {zone} ({ts}).",
                "recommendation": "Zoom optical feed, check access logs, and monitor movement across zones.",
            })
            bump("HIGH")

    # Rule 3: Headlights off vehicle after hours
    if is_after_hours(ts) and ("headlights off" in desc_lower or "idling" in desc_lower):
        alerts.append({
            "rule": "SUSPICIOUS_VEHICLE_AFTER_HOURS",
            "severity": "HIGH",
            "message": f"Suspicious idling vehicle with low visibility near {zone} ({ts}).",
            "recommendation": "Capture license plate angle if safe and notify local response contact.",
        })
        bump("HIGH")

    # Rule 4: Repeat vehicle sighting
    for ev in repeat_events:
        if "blue ford f150" in ev.lower() or "truck" in ev.lower():
            alerts.append({
                "rule": "REPEAT_VEHICLE",
                "severity": "LOW",
                "message": f"{ev} at {zone} ({ts}).",
                "recommendation": "Cross-check against authorized contractor/resident log.",
            })
            bump("LOW")

    # Rule 5: Drone low battery
    if battery < 20:
        alerts.append({
            "rule": "LOW_BATTERY",
            "severity": "MEDIUM",
            "message": f"Drone battery critical ({battery}%) during active patrol at {zone} ({ts}).",
            "recommendation": "Trigger Return-to-Dock after capturing final evidence frame; hand off to backup camera.",
        })
        bump("MEDIUM")

    return {
        "frame_id": frame.get("frame_id"),
        "timestamp": ts,
        "zone": zone,
        "battery_pct": battery,
        "altitude_m": frame.get("altitude_m", 0),
        "objects": objects,
        "description": desc,
        "repeat_events": repeat_events,
        "loiter_count": loiter_tracker.get(zone, 0),
        "highest_severity": severity,
        "alerts": alerts,
    }
