
import streamlit as st
import psutil
import pandas as pd
from datetime import datetime
from sklearn.ensemble import IsolationForest

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="AI OS Threat Detection",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI-Based OS Threat Detection & Prevention System")
st.caption("Real-Time Operating System Security Monitoring")

# ---------------- SYSTEM MONITORING ----------------

cpu = psutil.cpu_percent(interval=1)
ram = psutil.virtual_memory()

col1, col2, col3 = st.columns(3)

col1.metric("CPU Usage", f"{cpu}%")
col2.metric("RAM Usage", f"{ram.percent}%")
col3.metric("Running Processes", len(psutil.pids()))

st.divider()

# ---------------- PROCESS MONITORING ----------------

st.subheader("🔍 Running Processes")

process_data = []

for process in psutil.process_iter(
    ["pid", "name", "cpu_percent", "memory_percent"]
):
    try:
        info = process.info

        process_data.append({
            "PID": info["pid"],
            "Process": info["name"],
            "CPU": info["cpu_percent"] or 0,
            "Memory": round(info["memory_percent"] or 0, 2)
        })

    except (psutil.NoSuchProcess, psutil.AccessDenied):
        continue

df = pd.DataFrame(process_data)

if not df.empty:

    df["CPU"] = pd.to_numeric(
        df["CPU"], errors="coerce"
    ).fillna(0)

    df["Memory"] = pd.to_numeric(
        df["Memory"], errors="coerce"
    ).fillna(0)

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

# ---------------- AI THREAT DETECTION ----------------

st.divider()
st.subheader("🤖 AI-Based Threat Detection")

if len(df) >= 10:

    features = df[["CPU", "Memory"]].copy()

    model = IsolationForest(
        contamination=0.05,
        random_state=42
    )

    model.fit(features)

    df["AI Result"] = model.predict(features)

    suspicious = df[df["AI Result"] == -1]

    st.metric(
        "Suspicious Processes",
        len(suspicious)
    )

    if not suspicious.empty:

        st.warning("⚠️ Unusual process activity detected!")

        st.dataframe(
            suspicious[
                ["PID", "Process", "CPU", "Memory"]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No unusual activity detected.")

else:
    st.info("Not enough process data for AI analysis.")

# ---------------- THREAT PREVENTION ----------------

st.divider()
st.subheader("🚨 Threat Prevention")

st.warning(
    "Process termination is irreversible. "
    "Only terminate processes you understand."
)

if not df.empty:

    selected_pid = st.selectbox(
        "Select Process PID",
        df["PID"].tolist()
    )

    selected_process = df[
        df["PID"] == selected_pid
    ]

    process_name = selected_process[
        "Process"
    ].iloc[0]

    st.write("Selected Process:", process_name)

    protected_processes = [
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe"
    ]

    confirm = st.checkbox(
        "I understand that terminating a process may affect my system."
    )

    if st.button("🛑 Terminate Process"):

        if not confirm:
            st.error("Please confirm before proceeding.")

        elif process_name.lower() in protected_processes:
            st.error("Protected system process. Termination blocked.")

        else:
            try:
                psutil.Process(
                    int(selected_pid)
                ).terminate()

                st.success(
                    f"Termination signal sent to {process_name}"
                )

            except psutil.AccessDenied:
                st.error(
                    "Access denied. Try running VS Code as administrator."
                )

            except psutil.NoSuchProcess:
                st.error("Process is no longer running.")

            except Exception as error:
                st.error(f"Error: {error}")

# ---------------- SYSTEM STATUS ----------------

st.divider()

st.subheader("📊 System Security Status")

if cpu > 80 or ram.percent > 85:
    st.warning("High system resource usage detected.")
else:
    st.success("System resource usage is within normal limits.")

st.caption(
    "Developed using Python, Streamlit, Psutil and Scikit-learn"
)

st.caption(
    f"Last Updated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}"
)

# ---------------- REFRESH ----------------

if st.button("🔄 Refresh Dashboard"):
    st.rerun()
