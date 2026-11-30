"""Streamlit only submits jobs and displays stored state; it runs no scanners."""
import os
from uuid import uuid4

import httpx
import streamlit as st


API = os.getenv("VAPT_API_URL", "http://127.0.0.1:8001")
st.set_page_config(page_title="VAPT assessment", page_icon="🛡️", layout="wide")
st.title("VAPT assessment")
st.caption("Playwright + ZAP · Local passive assessment · Optional OCI AI")


def request(method, path, **kwargs):
    try:
        with httpx.Client(base_url=API, timeout=10, trust_env=False) as client:
            response = client.request(method, path, **kwargs)
        if response.is_error:
            detail = response.json().get("detail", "Request failed")
            st.error(detail if isinstance(detail, str) else "Check the entered fields.")
            return None
        return response
    except httpx.HTTPError:
        st.error("Backend unavailable. Start it with the command in README.md.")
        return None


if "request_id" not in st.session_state:
    st.session_state.request_id = str(uuid4())

with st.sidebar:
    st.subheader("Start assessment")
    mode = st.radio("Controller", ["deterministic", "oci"],
                    format_func=lambda value: "Deterministic" if value == "deterministic" else "OCI AI-assisted")
    with st.form("assessment"):
        target = st.text_input("Local target URL", "http://127.0.0.1:8765/")
        api_url = st.text_input("Optional API URL", "http://127.0.0.1:8765/api/items")
        key = st.text_input("ZAP MCP key", type="password", help="Leave blank if supplied through ZAP_MCP_KEY or authentication is disabled.")
        authorized = st.checkbox("I am authorised to assess this local application and its same-origin resources.")
        cloud_consent = st.checkbox(
            "Allow redacted lab URLs, page titles, and scanner finding details to be sent to OCI.") if mode == "oci" else False
        submitted = st.form_submit_button("Start assessment", type="primary")
    if submitted:
        if not authorized:
            st.error("Confirm authorisation before starting.")
        else:
            result = request("POST", "/assessments", json={
                "request_id": st.session_state.request_id, "target": target,
                "api_url": api_url, "zap_key": key, "authorized": True,
                "mode": mode, "cloud_consent": cloud_consent,
            })
            if result is not None:
                st.session_state.run_id = result.json()["id"]
                st.session_state.request_id = str(uuid4())
    st.divider()
    if st.button("Load recent assessments"):
        result = request("GET", "/assessments")
        if result is not None:
            st.session_state.recent_runs = result.json()
    for run in st.session_state.get("recent_runs", []):
        if st.button(f"{run['status']} · {run['id'][:8]}", key=run["id"]):
            st.session_state.run_id = run["id"]
    st.caption("Local lab assessment. Passive checks only. One assessment at a time.")


@st.fragment(run_every="2s")
def show_assessment():
    run_id = st.session_state.get("run_id")
    if not run_id:
        st.info("Enter your local target and start an assessment. The existing demo uses port 8765.")
        return
    response = request("GET", f"/assessments/{run_id}")
    if response is None:
        return
    run = response.json()
    left, middle, right = st.columns(3)
    left.metric("Status", run["status"])
    middle.metric("Phase", run["phase"])
    right.metric("Finding instances", len(run["findings"]))
    st.caption(f"Assessment {run_id} · {run['target']} · Mode: {run['mode']}")
    if run["status"] in {"queued", "running"}:
        if st.button("Stop assessment", key=f"stop-{run_id}"):
            result = request("POST", f"/assessments/{run_id}/cancel")
            if result is not None:
                st.info("Stopping the assessment and closing its browser context…")
    elif run["status"] != "completed":
        st.warning("Assessment incomplete. Review the activity and coverage below.")
    elif not run["findings"]:
        st.info("No scanner findings for the observed traffic. This does not establish that the application is secure.")

    activity, findings, ai, coverage, downloads = st.tabs(["Activity", "Findings & evidence", "AI decisions", "Coverage", "Reports"])
    with activity:
        if run["events"]:
            st.dataframe(run["events"], hide_index=True, width="stretch")
        st.text(f"Browser cleanup: {run['cleanup']}")
    with findings:
        severities = sorted({str(f["severity"]) for f in run["findings"]})
        selected = st.multiselect("Severity", severities, default=severities, key=f"severity-{run_id}")
        st.caption("All findings are scanner-reported. Verification is not implemented.")
        for index, finding in enumerate(run["findings"]):
            if str(finding["severity"]) not in selected:
                continue
            with st.expander(f"{finding['severity']} · {finding['title']} · {finding['method']}"):
                # JSON/text rendering prevents target HTML from executing.
                st.json(finding)
                ref = finding["history_ref"].removeprefix("zap://history/")
                if ref in run["http_evidence"]:
                    st.json(run["http_evidence"][ref])
    with coverage:
        st.json(run["coverage"])
        st.json(run["tools"])
        for limitation in run["limitations"]:
            st.text(limitation)
    with ai:
        if run["mode"] == "oci":
            st.caption("Model explanations are advisory. Scanner severity and verification status are unchanged.")
            st.json(run.get("ai", {}))
        else:
            st.info("This assessment used the deterministic controller. No data was sent to OCI.")
    with downloads:
        if run["status"] not in {"queued", "running"}:
            for extension in ("html", "json"):
                result = request("GET", f"/assessments/{run_id}/report?format={extension}")
                if result is not None:
                    st.download_button(f"Download {extension.upper()}", result.content,
                                       f"assessment-{run_id}.{extension}",
                                       mime="text/html" if extension == "html" else "application/json",
                                       key=f"download-{extension}-{run_id}")
        else:
            st.info("Reports will be available when the assessment stops.")


show_assessment()
