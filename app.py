import json
import os
import pandas as pd
import streamlit as st
from rules import evaluate_frame_rules
from indexer import FrameIndex
from agent import generate_patrol_summary, answer_followup

st.set_page_config(page_title="Drone Security Analyst Agent", layout="wide")

# Load Streamlit Cloud secrets into env if present
if "ZAI_API_KEY" in st.secrets and not os.getenv("ZAI_API_KEY"):
    os.environ["ZAI_API_KEY"] = st.secrets["ZAI_API_KEY"]

with open("scenarios.json", "r") as f:
    SCENARIOS = json.load(f)


def run_pipeline(frames):
    state = {}
    index = FrameIndex()
    for frame in frames:
        record = evaluate_frame_rules(frame, state)
        index.add(record)
    return index, state


st.title("Drone Security Analyst Agent")
st.caption("Autonomous docked-drone telemetry + video frame analysis, indexing, and alerting.")

with st.sidebar:
    st.header("Patrol Controls")
    scenario_name = st.selectbox("Select Patrol Scenario", list(SCENARIOS.keys()))
    if "active_scenario" not in st.session_state or st.session_state.active_scenario != scenario_name:
        st.session_state.active_scenario = scenario_name
        st.session_state.custom_frames = list(SCENARIOS[scenario_name])
        st.session_state.chat_history = []

    st.divider()
    st.subheader("Inject Live Frame (Dynamic Test)")
    with st.form("inject_frame"):
        inj_ts = st.text_input("Timestamp (HH:MM)", value="00:15")
        inj_zone = st.text_input("Zone", value="Main Gate")
        inj_bat = st.slider("Battery %", 5, 100, 18)
        inj_desc = st.text_area("Frame Description", value="Person crouching near Main Gate keypad.")
        inj_objs = st.text_input("Objects (comma-separated)", value="person")
        submitted = st.form_submit_button("Add & Re-analyze Frame")
        if submitted:
            next_id = len(st.session_state.custom_frames) + 1
            st.session_state.custom_frames.append({
                "frame_id": next_id,
                "timestamp": inj_ts.strip(),
                "zone": inj_zone.strip(),
                "lat": 26.1445,
                "lon": 91.7362,
                "altitude_m": 12,
                "battery_pct": inj_bat,
                "description": inj_desc.strip(),
                "objects": [o.strip().lower() for o in inj_objs.split(",") if o.strip()],
            })
            st.success(f"Injected Frame {next_id}!")

    if st.button("Reset Scenario"):
        st.session_state.custom_frames = list(SCENARIOS[scenario_name])
        st.session_state.chat_history = []
        st.rerun()

index, _ = run_pipeline(st.session_state.custom_frames)
alerts = index.all_alerts()
summary, mode = generate_patrol_summary(index.records)

# Top KPIs
severity_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
max_sev = max((r["highest_severity"] for r in index.records), key=lambda s: severity_order[s], default="NONE")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Frames Indexed", len(index.records))
c2.metric("Unique Objects", len(index.all_objects()))
c3.metric("Active Alerts", len(alerts))
c4.metric("Highest Severity", max_sev)

st.info(f"**One-Sentence AI Summary ({mode}):** {summary}")

# Alerts Panel
st.subheader("Security & Safety Alerts")
if not alerts:
    st.success("No alerts triggered during this patrol.")
else:
    for a in alerts:
        label = f"**[{a['severity']}]** `{a['rule']}` — {a['message']}"
        if a["severity"] in ("CRITICAL", "HIGH"):
            st.error(f"{label}\n\n*Recommended action:* {a['recommendation']}")
        elif a["severity"] == "MEDIUM":
            st.warning(f"{label}\n\n*Recommended action:* {a['recommendation']}")
        else:
            st.info(f"{label}\n\n*Recommended action:* {a['recommendation']}")

# Frame-by-Frame Index Explorer
st.subheader("Frame-by-Frame Index")
fc1, fc2, fc3 = st.columns(3)
obj_f = fc1.selectbox("Filter by Object", ["all"] + index.all_objects())
zone_f = fc2.selectbox("Filter by Zone", ["all"] + index.all_zones())
sev_f = fc3.selectbox("Minimum Severity", ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"])

filtered = index.query(object_filter=obj_f, zone_filter=zone_f, min_severity=sev_f)
if filtered:
    df = pd.DataFrame([
        {
            "Frame": r["frame_id"],
            "Time": r["timestamp"],
            "Zone": r["zone"],
            "Battery %": r["battery_pct"],
            "Objects": ", ".join(r["objects"]) or "-",
            "Severity": r["highest_severity"],
            "Description": r["description"],
        }
        for r in filtered
    ])
    st.dataframe(df, use_container_width=True, hide_index=True)
else:
    st.caption("No frames match your current filters.")

# Follow-up Q&A
st.subheader("Ask the Security Agent")
q_input = st.text_input("Ask a follow-up question (e.g., 'What objects were in the video?' or 'Show all truck events')")
if st.button("Ask Agent") and q_input.strip():
    ans, qa_mode = answer_followup(q_input.strip(), index.records)
    st.session_state.chat_history.append((q_input.strip(), ans, qa_mode))

for q, a, m in reversed(st.session_state.chat_history):
    st.markdown(f"**You:** {q}")
    st.markdown(f"**Agent ({m}):** {a}")
    st.divider()
    