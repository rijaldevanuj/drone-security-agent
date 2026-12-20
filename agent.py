import os
from typing import List, Dict, Any, Tuple
from openai import OpenAI


def _get_client() -> Tuple[OpenAI | None, str]:
    api_key = os.getenv("ZAI_API_KEY", "").strip()
    base_url = os.getenv("LLM_BASE_URL", "https://api.z.ai/api/paas/v4/").strip()
    model = os.getenv("LLM_MODEL", "glm-4.7-flash").strip()
    if not api_key:
        return None, model
    return OpenAI(api_key=api_key, base_url=base_url, timeout=20.0), model


def generate_patrol_summary(records: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Returns (summary_sentence, mode_used)."""
    if not records:
        return "No frames processed yet.", "fallback"

    alerts = [a for r in records for a in r["alerts"]]
    high_alerts = [a for a in alerts if a["severity"] in ("HIGH", "CRITICAL")]
    objects = sorted({o for r in records for o in r["objects"]})
    zones = sorted({r["zone"] for r in records})

    client, model = _get_client()
    if client:
        try:
            context = "\n".join(
                f"- Frame {r['frame_id']} [{r['timestamp']}] {r['zone']} (bat {r['battery_pct']}%): {r['description']} | Severity: {r['highest_severity']}"
                for r in records
            )
            resp = client.chat.completions.create(
                model=model,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a concise drone security analyst. Summarize the patrol in exactly ONE factual sentence, mentioning key objects, zones, and any critical/high alerts.",
                    },
                    {"role": "user", "content": context},
                ],
                max_tokens=120,
            )
            text = (resp.choices[0].message.content or "").strip()
            if text:
                return text, f"live ({model})"
        except Exception:
            pass

    # Deterministic fallback
    obj_str = ", ".join(objects) if objects else "no notable objects"
    if high_alerts:
        return (
            f"Across {len(records)} frames ({', '.join(zones)}), the drone detected {obj_str} and raised {len(high_alerts)} high/critical alert(s), starting with: {high_alerts[0]['message']}",
            "fallback",
        )
    return (
        f"Across {len(records)} frames covering {', '.join(zones)}, the drone logged {obj_str} with {len(alerts)} low/routine alert(s) and no critical threats.",
        "fallback",
    )


def answer_followup(question: str, records: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Answers follow-up questions grounded strictly in the indexed patrol frames."""
    if not records:
        return "No patrol data is indexed yet. Run a scenario first.", "fallback"

    client, model = _get_client()
    context = "\n".join(
        f"Frame {r['frame_id']} | {r['timestamp']} | {r['zone']} | Objects: {', '.join(r['objects']) or 'none'} | Battery: {r['battery_pct']}% | Severity: {r['highest_severity']} | {r['description']}"
        for r in records
    )

    if client:
        try:
            resp = client.chat.completions.create(
                model=model,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a Drone Security Analyst Agent. Answer strictly using the indexed frames provided. Cite frame IDs and timestamps. If something is not in the data, say so clearly.",
                    },
                    {"role": "user", "content": f"INDEXED FRAMES:\n{context}\n\nQUESTION: {question}"},
                ],
                max_tokens=220,
            )
            text = (resp.choices[0].message.content or "").strip()
            if text:
                return text, f"live ({model})"
        except Exception:
            pass

    # Deterministic fallback Q&A
    q = question.lower()
    if "object" in q or "what" in q:
        objs = sorted({o for r in records for o in r["objects"]})
        return f"Indexed objects across {len(records)} frames: {', '.join(objs) if objs else 'none detected'}.", "fallback"
    if "alert" in q or "danger" in q or "suspicious" in q:
        alerts = [a for r in records for a in r["alerts"]]
        if not alerts:
            return "No alerts were raised in this patrol.", "fallback"
        return "Alerts raised: " + " | ".join(f"[{a['severity']}] {a['message']}" for a in alerts), "fallback"
    if "truck" in q or "f150" in q or "vehicle" in q:
        matches = [r for r in records if any(k in " ".join(r["objects"]) for k in ["truck", "f150", "vehicle", "van", "sedan"])]
        if not matches:
            return "No vehicles were spotted in this patrol.", "fallback"
        return f"Found {len(matches)} vehicle frame(s): " + "; ".join(f"Frame {r['frame_id']} ({r['timestamp']} at {r['zone']})" for r in matches), "fallback"
    return f"Checked {len(records)} indexed frames. Try asking about objects, alerts, vehicles, or a specific zone.", "fallback"