"""Streamlit UI for the payer member services agent (synthetic data).

Run after a deploy:  uv run --extra ui streamlit run ui/app.py
"""

import streamlit as st
from client import SignInError, ask, load_deployment, sign_in

st.set_page_config(
    page_title="Neptune Healthcare member services (synthetic)",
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
state.setdefault("others", {})  # username -> Session, for the mismatch demo

with st.sidebar:
    st.header("Sign in")
    if state.session is None:
        with st.form("sign_in"):
            username = st.text_input("Username", value="test-member-a")
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in"):
                try:
                    state.session = sign_in(dep, username.strip(), password)
                    state.others[state.session.username] = state.session
                    state.messages = []
                    st.rerun()
                except SignInError as exc:
                    st.error(str(exc))
    else:
        claims = state.session.claims()
        st.success(f"Signed in as **{state.session.username}**")
        st.caption(f"Member ID: `{claims.get('custom:member_id', '?')}`  \n"
                   f"Cognito sub: `{claims.get('sub', '?')}`")
        if st.button("Sign out"):
            state.session, state.messages = None, []
            st.rerun()

        st.divider()
        st.subheader("Identity test")
        st.caption("Send another signed-in member's ID token with your access token. "
                   "The agent should treat you as signed out. (Sign in as another "
                   "member once to make their token available here.)")
        others = [u for u in state.others if u != state.session.username]
        swap = st.selectbox("ID token to send", ["my own", *others])
        state.swap = None if swap == "my own" else state.others[swap].id_token

    st.divider()
    st.caption(f"Runtime: `{dep.runtime_arn.split('/')[-1]}` · {dep.region}  \n"
               "All members, plans and claims are synthetic. Each question is answered "
               "on its own; v1 has no conversation memory.")

st.title("Neptune Healthcare member services")

if state.session is None:
    st.info("Sign in from the sidebar. Test members: test-member-a (M1001), "
            "test-member-b (M1002), test-member-c (M1003).")
    st.stop()

for msg in state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

if prompt := st.chat_input("Ask about your claims, benefits or an appeal"):
    state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)
    with st.chat_message("assistant"), st.spinner("Thinking..."):
        answer = ask(dep, state.session, prompt, id_token=state.get("swap"))
        st.markdown(answer)
    state.messages.append({"role": "assistant", "content": answer})
