import os
import datetime
import pandas as pd
import joblib
from androguard.misc import AnalyzeAPK
from fpdf import FPDF
import streamlit as st
import matplotlib.pyplot as plt
import seaborn as sns
import requests
import json
import numpy as np

# Load trained ML model
model = joblib.load("model.pkl")
API_KEY = "f977a399b6f334db3044c8db75555c1482483d113b6c3b8bd33bb0e52d73b766"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/files"

# Function to get VirusTotal Report
def get_virustotal_report(apk_path):
    headers = {"x-apikey": API_KEY}
    files = {"file": (os.path.basename(apk_path), open(apk_path, "rb"))}
    response = requests.post(VIRUSTOTAL_URL, headers=headers, files=files)
    if response.status_code == 200:
        result = json.loads(response.text)
        return result["data"]["links"]["self"]
    return "Not Available"

# Streamlit UI
st.title("APK Vulnerability Analysis")
if uploaded_file := st.file_uploader("Upload an APK File", type=['apk']):
    apk_path = f"temp_{uploaded_file.name}"
    with open(apk_path, "wb") as f:
        f.write(uploaded_file.read())

    apk, dex, analysis = AnalyzeAPK(apk_path)
    permissions = apk.get_permissions()
    apk_details = {
        "File Name": uploaded_file.name,
        "Package Name": apk.get_package(),
        "Scan Date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "App Name": apk.get_app_name(),
        "Version Code": apk.get_androidversion_code(),
        "APK Size": os.path.getsize(apk_path),
        "DEX Size": len(apk.get_dex()),
        "Permissions": permissions,
        "Certificate Info": apk.get_signature_name(),
    }

    input_data = pd.DataFrame([{ "apk_size": apk_details["APK Size"], "dex_size": apk_details["DEX Size"], "vercode": apk_details["Version Code"], "days_since_scan": 0 }])
    prediction = model.predict(input_data)[0]
    security_score = model.predict_proba(input_data)[0][1] * 100

    apk_details["Vulnerable"] = "Yes" if prediction else "No"
    apk_details["Security Score"] = f"{security_score:.2f}"
    apk_details["Grade"] = "A" if security_score > 80 else "B" if security_score > 60 else "C"
    apk_details["VirusTotal Scan URL"] = get_virustotal_report(apk_path)

    if permissions:
        sensitive_permissions = [perm for perm in permissions if "READ" in perm or "WRITE" in perm or "INTERNET" in perm or "GET" in perm]
    else:
        sensitive_permissions = []

    apk_details["Risk Mitigation Tips"] = "No sensitive permissions found. The app seems secure." if not sensitive_permissions else f"Sensitive permissions found: {', '.join(sensitive_permissions)}"

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt="APK Vulnerability Analysis Report", ln=True, align="C")
    pdf.ln(10)
    for key, value in apk_details.items():
        if isinstance(value, list):
            pdf.multi_cell(200, 10, txt=f"{key}: {', '.join(value)}")
        else:
            pdf.cell(200, 10, txt=f"{key}: {value}", ln=True)

    pdf.ln(10)
    pdf.cell(200, 10, txt="Risk Mitigation Tips:", ln=True)
    pdf.multi_cell(200, 10, txt=apk_details["Risk Mitigation Tips"])

    if len(permissions) > 0:
        plt.figure(figsize=(6, 6))
        labels = ["Normal Permissions", "Sensitive Permissions"]
        sizes = [len(permissions) - len(sensitive_permissions), len(sensitive_permissions)]
        colors = ['#66b3ff', '#ff6666']
        sizes = [0 if np.isnan(size) else size for size in sizes]
        plt.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=140)
        plt.title("Permission Distribution")
        plt.savefig("permission_chart.png")
        pdf.image("permission_chart.png", x=60, y=pdf.get_y() + 10, w=100)

    pdf_path = f"{apk_details['File Name']}_report.pdf"
    pdf.output(pdf_path)

    st.write(apk_details)
    with open(pdf_path, "rb") as f:
        st.download_button("Download Report", f, file_name=pdf_path)

    if os.path.exists("permission_chart.png"):
        st.image("permission_chart.png")
        os.remove("permission_chart.png")

    os.remove(apk_path)
    os.remove(pdf_path)
