import os
import datetime
import pandas as pd
import numpy as np
import joblib
import streamlit as st
from androguard.misc import AnalyzeAPK
import hashlib
from datetime import datetime

# Helper function to calculate file hashes
def calculate_hash(file_path, hash_type="sha256"):
    hash_func = hashlib.new(hash_type)
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_func.update(chunk)
    return hash_func.hexdigest()

# Load the trained model, scaler, and imputer
model = joblib.load("anomaly_detection_model.pkl")
scaler = joblib.load("scaler.pkl")
imputer = joblib.load("imputer.pkl")

# Streamlit App
st.title("APK Anomaly Detection with Real-Time Features")

# Simplified uploader with a named expression
if uploaded_file := st.file_uploader("Upload an APK File", type=['apk']):
    try:
        # Save the uploaded APK locally
        apk_path = f"temp_{uploaded_file.name}"
        with open(apk_path, "wb") as f:
            f.write(uploaded_file.read())

        # Analyze APK using Androguard
        apk, dex, analysis = AnalyzeAPK(apk_path)

        # Extract permissions
        permissions = apk.get_permissions()
        permissions_count = len(permissions)

        # Define a list of dangerous permissions
        DANGEROUS_PERMISSIONS = [
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.CALL_PHONE",
            "android.permission.READ_PHONE_STATE"
        ]
        dangerous_permissions = [perm for perm in permissions if perm in DANGEROUS_PERMISSIONS]
        dangerous_permissions_count = len(dangerous_permissions)

        # Calculate days since current date for real-time feature
        current_date = datetime.now()
        scan_date = current_date.strftime("%Y-%m-%d")
        days_since_scan = 0  # For real-time scans, days since scan will be 0

        # Generate APK features
        apk_features = {
            "apk_size": os.path.getsize(apk_path),  # Actual APK size
            "dex_size": len(apk.get_dex()),         # DEX size
            "vercode": apk.get_androidversion_code(),  # Version code
            "activities_count": len(apk.get_activities()),  # Number of activities
            "services_count": len(apk.get_services()),      # Number of services
            "permissions_count": permissions_count,  # Total permissions
            "dangerous_permissions_count": dangerous_permissions_count,  # Dangerous permissions
            "days_since_scan": days_since_scan,  # Real-time scan feature
            "sha256": calculate_hash(apk_path, "sha256"),
            "sha1": calculate_hash(apk_path, "sha1"),
            "md5": calculate_hash(apk_path, "md5"),
        }

        # Convert features to DataFrame for model input
        input_data = pd.DataFrame([apk_features])

        # Preprocess the input data
        input_data_scaled = scaler.transform(input_data[[
            "apk_size", "dex_size", "vercode", "activities_count",
            "services_count", "permissions_count",
            "dangerous_permissions_count", "days_since_scan"
        ]])
        input_data_imputed = imputer.transform(input_data_scaled)

        # Predict anomaly status
        prediction = model.predict(input_data_imputed)
        anomaly_status = "Anomalous" if prediction[0] == -1 else "Normal"

        # Add anomaly detection result to features
        apk_features["anomaly_status"] = anomaly_status

        # Display results in Streamlit
        st.write("### APK Details:")
        st.json({k: v for k, v in apk_features.items() if k not in ["permissions", "dangerous_permissions"]})

        st.write("### Total Permissions:")
        st.write(f"Count: {permissions_count}")
        st.write("Names:")
        st.write("\n".join(permissions))

        st.write("### Dangerous Permissions:")
        st.write(f"Count: {dangerous_permissions_count}")
        st.write("Names:")
        st.write("\n".join(dangerous_permissions))

        # Cleanup
        os.remove(apk_path)

    except Exception as e:
        st.error(f"An error occurred: {str(e)}")