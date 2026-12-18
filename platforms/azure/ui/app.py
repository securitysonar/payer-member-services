"""Streamlit UI for the Neptune Healthcare Azure & Microsoft Foundry agent (synthetic data).

Run after a deploy:  uv run --no-project --extra ui streamlit run ui/app.py
"""

from __future__ import annotations

import streamlit as st
from az_client import (
    SignInError,
    ask,
    complete_device_flow,
    load_deployment,
    start_device_flow,
)

st.set_page_config(
    page_title="Neptune Healthcare member services (Azure / Foundry)",
    page_icon=":material/health_and_safety:",
)

try:
    dep = load_deployment()
except (FileNotFoundError, KeyError) as exc:
    st.error(f"No deployment found ({exc}). Run scripts/deploy.sh first.")
    st.stop()

state = st.session_state
state.setdefault("session", None)
state.setdefault("messages", [])
state.setdefault("others", {})
state.setdefault("pending_flow", None)

with st.sidebar:
    st.header("Sign in (Entra ID)")
    if state.session is None:
        if state.pending_flow is None:
            if st.button("Sign in with Microsoft Entra ID"):
                try:
                    state.pending_flow = start_device_flow(dep)
                    st.rerun()
                except SignInError as exc:
                    st.error(str(exc))
        else:
            app, flow = state.pending_flow
            st.info(flow["message"])
            if st.button("Complete sign-in"):
                try:
                    state.session = complete_device_flow(app, flow, dep)
                    state.others[state.session.username] = state.session
                    state.pending_flow = None
                    state.messages = []
                    st.rerun()
                except SignInError as exc:
                    state.pending_flow = None
                    st.error(str(exc))
    else:
        claims = state.session.claims()
        st.success(f"Signed in as **{state.session.username}**")
        st.caption(
            f"Member ID: `{claims.get(dep.member_id_claim, '?')}`  \n"
            f"Entra oid: `{claims.get('oid', '?')}`"
        )
        if st.button("Sign out"):
            state.session, state.messages = None, []
            st.rerun()

        st.divider()
        st.subheader("Identity test")
        st.caption(
            "Override or omit `x-client-member-token` while calling Foundry as yourself. "
            "Omitting it must fail closed; swapping another member's token scopes strictly "
            "to the verified token's member (never cross-member leakage)."
        )
        others = [u for u in state.others if u != state.session.username]
        choice = st.selectbox("x-client-member-token to send", ["my own", "(omit token)", *others])
        state.omit_token = choice == "(omit token)"
        state.swap_token = (
            None
            if choice in ("my own", "(omit token)")
            else state.others[choice].member_token
        )

    st.divider()
    st.caption(
        f"Agent: `{dep.agent_name}:{dep.agent_version}`  \n"
        "All members, plans, and claims are synthetic. Each question is stateless (v1)."
    )

st.title("Neptune Healthcare member services")

if state.session is None:
    st.info(
        f"Sign in from the sidebar. Test members: test-member-a@{dep.default_domain} (M1001), "
        f"test-member-b@{dep.default_domain} (M1002), test-member-c@{dep.default_domain} (M1003)."
    )
    st.stop()

for msg in state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

if prompt := st.chat_input("Ask about your claims, benefits or an appeal"):
    state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)
    with st.chat_message("assistant"), st.spinner("Thinking..."):
        answer = ask(
            dep,
            state.session,
            prompt,
            member_token=state.get("swap_token"),
            omit_member_token=bool(state.get("omit_token", False)),
        )
        st.markdown(answer)
    state.messages.append({"role": "assistant", "content": answer})
