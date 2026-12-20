import json
from rules import evaluate_frame_rules
from indexer import FrameIndex


def load_scenario(name):
    with open("scenarios.json", "r") as f:
        return json.load(f)[name]


def run(frames):
    state, idx = {}, FrameIndex()
    for fr in frames:
        idx.add(evaluate_frame_rules(fr, state))
    return idx


def test_repeat_truck_logged():
    idx = run(load_scenario("Repeat Vehicle & Daytime Patrol"))
    truck_frames = idx.query(object_filter="f150")
    assert len(truck_frames) == 3
    rules = [a["rule"] for a in idx.all_alerts()]
    assert "REPEAT_VEHICLE" in rules


def test_midnight_loitering_alert():
    idx = run(load_scenario("Midnight Loitering Alert"))
    rules = [a["rule"] for a in idx.all_alerts()]
    assert "AFTER_HOURS_LOITERING" in rules


def test_emergency_breach_and_low_battery():
    idx = run(load_scenario("Emergency Fence Breach & Low Battery"))
    rules = [a["rule"] for a in idx.all_alerts()]
    assert "PERIMETER_BREACH" in rules
    assert "LOW_BATTERY" in rules


def test_time_range_query():
    idx = run(load_scenario("Repeat Vehicle & Daytime Patrol"))
    midday = idx.query(start_time="11:00", end_time="13:00")
    assert len(midday) == 2
    assert midday[0]["timestamp"] == "12:00"