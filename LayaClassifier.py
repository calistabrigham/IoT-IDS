import asyncio
import gc
import random
import json
import logging
import os
import numpy as np
import pandas as pd
import pyshark
from collections import Counter
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler
from tqdm import tqdm
from pathlib import Path
from scapy.all import rdpcap, IP, TCP, UDP, Scapy_Exception
from trafficanalyzer import TrafficAnalyzer
from decimal import Decimal
from scapy.utils import EDecimal
import laya

# ==========================================
# 1. Configuration & Column Setup
# ==========================================
logger = logging.Logger("SGDClassifier")
CONFIG_FILE = "ids.config"
with open(CONFIG_FILE) as f:
    config = dict(json.loads(f.read()))
    # Where your CSV files are located
    DATASET_DIRECTORY = config.get("DATASET_DIRECTORY", "dataset/CSV/")
    # Where your pcap is located
    CAPTURED_DATA = config.get("CAPTURED_DATA", "captured.pcap")
    # Adjusts the size of the packet window
    WINDOW_SIZE = int(config.get("WINDOW_SIZE", 100))
    logger.log(logging.DEBUG, 
               """
               ===Loaded settings===\n
               Dataset directory: %s\n
               Capture file: %s\n
               Packet window size: %d
               """,
               DATASET_DIRECTORY,
               CAPTURED_DATA,
               WINDOW_SIZE
    )
    

# Modified by Calista to remove columns not found in actual CSV files
X_columns = [
    "Header_Length",
    "Protocol Type",
    "Rate",
    "fin_flag_number",
    "syn_flag_number",
    "rst_flag_number",
    "psh_flag_number",
    "ack_flag_number",
    "ece_flag_number",
    "cwr_flag_number",
    "ack_count",
    "syn_count",
    "fin_count",
    "rst_count",
    "HTTP",
    "HTTPS",
    "DNS",
    "Telnet",
    "SMTP",
    "SSH",
    "IRC",
    "TCP",
    "UDP",
    "DHCP",
    "ARP",
    "ICMP",
    "IPv",
    "LLC",
    "Tot sum",
    "Min",
    "Max",
    "AVG",
    "Std",
    "Tot size",
    "IAT",
    "Number",
    "Variance"
]
y_column = "label"

# Label-mapping dictionaries
# Modified by Calista to reflect the fact that this project uses only the benign and DoS/DDoS files
dict_3classes = {
    "BenignTraffic": "Benign",
    "DDoS-RSTFINFlood": "DDoS",
    "DDoS-PSHACK_Flood": "DDoS",
    "DDoS-SYN_Flood": "DDoS",
    "DDoS-UDP_Flood": "DDoS",
    "DDoS-TCP_Flood": "DDoS",
    "DDoS-ICMP_Flood": "DDoS",
    "DDoS-SynonymousIP_Flood": "DDoS",
    "DDoS-ACK_Fragmentation": "DDoS",
    "DDoS-UDP_Fragmentation": "DDoS",
    "DDoS-ICMP_Fragmentation": "DDoS",
    "DDoS-SlowLoris": "DDoS",
    "DDoS-HTTP_Flood": "DDoS",
    "DoS-UDP_Flood": "DoS",
    "DoS-SYN_Flood": "DoS",
    "DoS-TCP_Flood": "DoS",
    "DoS-HTTP_Flood": "DoS"
}

dict_2classes = {
    k: ("Benign" if v == "Benign" else "Attack")
    for k, v in dict_3classes.items()
}

questions = {
    "is_threat": {
        "type": "noul",
        "instructions": "Is there a denial of service or \
            distributed denial of service attack occurring?"
    },
    "attack_type": {
        "type": "choice",
        "instructions": "What type of attack is occurring? \
            If none, then choose 'Beneign'",

        # Can be modified depending on classification type
        # (i.e. 2dict can make this 'Attack' & 'Beneign')
        "criteria": {
            "DoS": "A denial of service attack",
            "DDoS": "A distributed denial of service attack",
            "Beneign": "No attack is occurring"
        }
    }
}

# Columns that are aggegated as mode values instead
#  of averages
MODE_COLUMNS = {
    "Protocol Type",
    "fin_flag_number",
    "syn_flag_number",
    "rst_flag_number",
    "psh_flag_number",
    "ack_flag_number",
    "ece_flag_number",
    "cwr_flag_number",
    "HTTP",
    "HTTPS",
    "DNS",
    "Telnet",
    "SMTP",
    "SSH",
    "IRC",
    "TCP",
    "UDP",
    "DHCP",
    "ARP",
    "ICMP",
    "IPv",
    "LLC",
}

# ==========================================
# 2. Memory-Optimized Data Cleaner
# ==========================================
def extract_label_from_filename(file_path, valid_classes):
    """Matches the filename against known classes (e.g.
    'BenignTraffic2.pcap.csv' -> 'BenignTraffic').
    """
    filename = os.path.basename(file_path).lower()

    # Sort classes by length descending so longer names match first
    # (e.g. 'DDoS-SYN_Flood' matches before 'DoS-SYN_Flood')
    for cls in sorted(valid_classes, key=len, reverse=True):
        if cls.lower() in filename:
            return cls

    raise ValueError(
        f"Could not map file '{os.path.basename(file_path)}' to any known class"
        " in dict_3classes."
    )

def load_and_clean_csv(file_path, x_cols):
    """Loads a CSV, cleans infinity/NaN values, and returns valid rows."""
    # Enforce float32 to cut memory usage by 50%
    df = pd.read_csv(file_path, usecols=x_cols, dtype={col: np.float32 for col in x_cols})

    # Automatically assigns 'BenignTraffic' for BenignTraffic.pcap.csv, BenignTraffic1.pcap.csv, etc.
    df["label"] = extract_label_from_filename(
        file_path, valid_classes=dict_3classes.keys()
    )

    # Replace infinities and drop NaNs
    df[x_cols] = df[x_cols].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=x_cols)

    return df

# ==========================================
# 3. File Discovery & Shuffled Train/Test Split
# ==========================================
if not os.path.exists(DATASET_DIRECTORY):
    raise FileNotFoundError(
        f"Dataset directory '{DATASET_DIRECTORY}' does not exist. Please update"
        " DATASET_DIRECTORY."
    )

# Use recursive search to find all CSV files
# Added by Calista
csv_files = list(Path(DATASET_DIRECTORY).rglob("*.csv"))
if not csv_files:
    raise ValueError(f"No CSV files found in '{DATASET_DIRECTORY}'.")

# Shuffle before splitting so both train and test get a representative mix of classes
random.seed(42)
random.shuffle(csv_files)

# Split dataset into training data (first 80%) and testing data (last 20%)
split_idx = int(len(csv_files) * 0.8)
training_sets = csv_files[:split_idx]
test_sets = csv_files[split_idx:]
logger.log(
    logging.INFO,
    f"Found {len(csv_files)} files. Train: {len(training_sets)}, Test:\n" + \
    f" {len(test_sets)}"
)

"""
Summarize labeled training CSVs into a compact, JSON-friendly profile.
For features that are numeric, an average is taken. Otherwise, a mode
is used to summarize #TODO: Fine tune the data summary type? Make sure
that it makes sense to do these.

AI Usage Note: Copilot was used to assist in the writing of this function,
which was human-reviewed and edited before full implementation.
"""
def train_laya_profile(training_files=training_sets)->dict:
    totals = {}

    for file_path in training_files:
        source_label = extract_label_from_filename(
            file_path, valid_classes=dict_3classes.keys()
        )
        attack_type = dict_3classes[source_label]
        df = load_and_clean_csv(file_path, X_columns)

        if df.empty:
            continue

        class_totals = totals.setdefault(
            attack_type,
            {
                column: {"sum": 0.0, "count": 0, "mode_counts": Counter()}
                for column in X_columns
            },
        )

        # Collect stats for each feature
        for column in X_columns:
            values = df[column].dropna()
            if values.empty:
                continue

            stats = class_totals[column]
            stats["sum"] += float(values.sum())
            stats["count"] += len(values)

            if column in MODE_COLUMNS:
                stats["mode_counts"].update(values.to_numpy())

    profile = {} # The data profile for the training data
    for attack_type, columns in totals.items():
        profile[attack_type] = {}

        for column, stats in columns.items():
            if stats["count"] == 0:
                continue

            metrics = {
                "mean": round(stats["sum"] / stats["count"], 3)
            }

            if stats["mode_counts"]:
                mode = float(stats["mode_counts"].most_common(1)[0][0])
                metrics["mode"] = int(mode) if mode.is_integer() else round(mode, 3)

            profile[attack_type][column] = metrics

    if not profile:
        raise ValueError("No usable training rows found for the Laya profile.")

    return profile

training_profile = train_laya_profile()




def evaluate(agent, traffic_analyzer)->tuple[list,list]:
    threats, metadatas = [],[]

     # Reads data from capture
    try:
        capture = rdpcap(CAPTURED_DATA)
    except Scapy_Exception as e:
        if "No data could be read!" in str(e):
            return threats, metadatas
        else:
            logger.error(e)
            raise
    count = 0

    # Iterates through the windows of the capture
    print("Iterating...")
    for i in range(0, len(capture), WINDOW_SIZE):

        window = capture[i:i+WINDOW_SIZE]

        try:
            count += len(window) # May be less than WINDOW_SIZE at end of array

            # Samples the window for information
            si = 0
            sample = window[si]
            sampled = False
            while not sampled and si < len(window):
                if IP not in sample and (si+1) < len(window):
                        si += 1
                        sample = window[si]
                elif IP in sample:
                    sampled = True
            # No IP packets to sample in window
            if not sampled:
                continue

            # Extract details

            src_ip = sample[IP].src
            dst_ip = sample[IP].dst
            src_port = "N/A"
            dst_port = "N/A"
            if TCP in sample:
                src_port = sample[TCP].sport
                dst_port = sample[TCP].dport
            elif UDP in sample:
                src_port = sample[UDP].sport
                dst_port = sample[UDP].dport

            if traffic_analyzer:
                feature_dict = traffic_analyzer.extract_features_from_window(window)

                # Convert to serializable types
                for key, value in feature_dict.items():
                    if type(value) in (Decimal, EDecimal):
                        feature_dict[key] = float(value)
            else:
                feature_dict = {col: 0 for col in X_columns}

            #TODO: Change 'questions' based on parameter


            
            state = (
                "Training-data summary by attack type and feature:\n"
                f"{json.dumps(training_profile, separators=(',', ':'))}\n\n"
                "The current packet window is being scrutinized for a potential attack.\n"
                f"Current packet window data:\n{json.dumps(feature_dict, separators=(',', ':'))}"
            )

            # Calculate anomaly probabilities

            result = agent.predict_long(state, questions)
            answers = result["answers"]

            # Handle anomaly presence (>50% chance of presence)
            if answers["is_threat"]["confidence"] > 0.5:
                print(f"Threat detected in window {i/WINDOW_SIZE}.")
                confidence = answers["is_threat"]["confidence"]

                threat = {
                    "type": "anomaly",
                    "confidence": confidence,
                }

                metadata = {
                    "detection_source": "laya",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "source_port": src_port,
                    "destination_port": dst_port
                }

                threats.append(threat)
                metadatas.append(metadata)

        except AttributeError as e:
            logger.info(f"Issue reading packet data: {e}")

    # Log threat windows
    logger.log(logging.INFO, f"Analyzed {count} packets.\n {len(threats)} threats:\n")
    for i,t,m in zip(range(len(threats)), threats, metadatas): 
        if t.get("type") == "anomaly":
            logger.info(f"{i:04d}) Confidence: {t["confidence"]} | {m["source_ip"]}:{m["source_port"]} -> {m["destination_ip"]}:{m["destination_port"]}")
    gc.collect()

    return threats, metadatas