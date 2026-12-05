import argparse
import asyncio
from collections import Counter
from decimal import Decimal
import gc
import json
import laya
import logging
import numpy as np
import os
import pandas as pd
from pathlib import Path
import pyshark
import random
from scapy.all import IP, rdpcap, Scapy_Exception, TCP, UDP
from scapy.utils import EDecimal
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import StandardScaler
from tqdm import tqdm
from trafficanalyzer import TrafficAnalyzer

# ==========================================
# 1. Configuration & Column Setup
# ==========================================
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("Laya Classifier")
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
            If none, then choose 'Benign'",

        # Can be modified depending on classification type
        # (i.e. 2dict can make this 'Attack' & 'Benign')
        "criteria": {
            "DoS": "A denial of service attack",
            "DDoS": "A distributed denial of service attack",
            "Benign": "No attack is occurring"
        }
    }
}

# Protocol Type contains integer category codes; the other selected columns
#  are numeric flow measurements or proportions. TODO: Update?
CATEGORICAL_COLUMNS = {"Protocol Type"}

# The Laya model needs to have context of what these fields mean beyond the
#  name; feature names are not intuitive, so further detail is needed
FEATURE_DESCRIPTIONS = {
    "Header_Length": "Packet header length.",
    "Protocol Type": "Network protocol category encoded as an integer, such as IP, UDP, TCP, IGMP, ICMP, or Unknown.",
    "Rate": "Rate of packet transmission in a flow.",
    "fin_flag_number": "FIN flag value.",
    "syn_flag_number": "SYN flag value.",
    "rst_flag_number": "RST flag value.",
    "psh_flag_number": "PSH flag value.",
    "ack_flag_number": "ACK flag value.",
    "ece_flag_number": "ECE flag value.",
    "cwr_flag_number": "CWR flag value.",
    "ack_count": "Number of packets with the ACK flag set in the same flow.",
    "syn_count": "Number of packets with the SYN flag set in the same flow.",
    "fin_count": "Number of packets with the FIN flag set in the same flow.",
    "rst_count": "Number of packets with the RST flag set in the same flow.",
    "HTTP": "Indicates whether the application-layer protocol is HTTP.",
    "HTTPS": "Indicates whether the application-layer protocol is HTTPS.",
    "DNS": "Indicates whether the application-layer protocol is DNS.",
    "Telnet": "Indicates whether the application-layer protocol is Telnet.",
    "SMTP": "Indicates whether the application-layer protocol is SMTP.",
    "SSH": "Indicates whether the application-layer protocol is SSH.",
    "IRC": "Indicates whether the application-layer protocol is IRC.",
    "TCP": "Indicates whether the transport-layer protocol is TCP.",
    "UDP": "Indicates whether the transport-layer protocol is UDP.",
    "DHCP": "Indicates whether the application-layer protocol is DHCP.",
    "ARP": "Indicates whether the link-layer protocol is ARP.",
    "ICMP": "Indicates whether the network-layer protocol is ICMP.",
    "IPv": "Indicates whether the network-layer protocol is IP.",
    "LLC": "Indicates whether the link-layer protocol is LLC.",
    "Tot sum": "Sum of packet lengths in the flow.",
    "Min": "Minimum packet length in the flow.",
    "Max": "Maximum packet length in the flow.",
    "AVG": "Mean packet length in the flow.",
    "Std": "Standard deviation of packet lengths in the flow.",
    "Tot size": "Packet length.",
    "IAT": "Time difference from the previous packet.",
    "Number": "Number of packets in the flow.",
    "Variance": "Variance of packet lengths in the flow.",
}

# Summarizes a feature according to a best-fit statistic (i.e., average or mode)
FEATURE_SUMMARY_TYPES = {
    column: (
        "mode (most common category code) across training rows"
        if column in CATEGORICAL_COLUMNS
        else "arithmetic mean across training rows"
    )
    for column in X_columns
}

# Complete context of a feature
FEATURE_DEFINITIONS = {
    column: {
        "description": FEATURE_DESCRIPTIONS[column],
        "training_summary_type": FEATURE_SUMMARY_TYPES[column],
    }
    for column in X_columns
}

PROFILE_CACHE_FILE = "laya_profile.json"

# ==========================================
# 2. Memory-Optimized Data Cleaner
# ==========================================
"""
Matches the filename against known classes 
(e.g. 'BenignTraffic2.pcap.csv' -> 'BenignTraffic').
"""
def extract_label_from_filename(file_path, valid_classes):
    filename = os.path.basename(file_path).lower()

    # Sort classes by length descending so longer names match first
    #  (e.g. 'DDoS-SYN_Flood' matches before 'DoS-SYN_Flood')
    for cls in sorted(valid_classes, key=len, reverse=True):
        if cls.lower() in filename:
            return cls

    raise ValueError(
        f"Could not map file '{os.path.basename(file_path)}' to any known class"
        " in dict_3classes."
    )

"""
Loads a CSV, cleans infinity/NaN values, and returns valid rows.
"""
def load_and_clean_csv(file_path, x_cols):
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
# 3. Stream chunks for a bounded, benign-vs.-attack-balanced training sample
# ==========================================
CHUNK_ROWS = 25_000
MAX_ROWS_PER_CLASS = 1_000
TEST_FRACTION = 0.2
RANDOM_SEED = 4
TRAINING_PRIORITY_COLUMN = "_sampling_priority"

training_set = None
testing_set = None
training_profile = None

"""
Retrieves data from CSV dataset and shuffles the samples from the
malicious and benign files.

AI Disclosure: Generative AI was used to refactor the original code
so that the dataset would only be parsed in chunks. Original efforts
to create this function are human--GenAI merely optimized it. All GenAI
modifications have been manually reviewed and edited before being finalized.
"""
def load_and_split_data():
    if not os.path.exists(DATASET_DIRECTORY):
        raise FileNotFoundError(
            f"Dataset directory '{DATASET_DIRECTORY}' does not exist. Please update"
            " DATASET_DIRECTORY."
        )

    csv_files = sorted(Path(DATASET_DIRECTORY).rglob("*.csv"))
    if not csv_files:
        raise ValueError(f"No CSV files found in '{DATASET_DIRECTORY}'.")

    # The reservoir table for each grouped label retains at most
    #  MAX_ROWS_PER_CLASS rows, regardless of the total dataset size.
    expected_classes = list(dict.fromkeys(dict_3classes.values()))

    # Dataset samples kept in memory
    reservoirs = {label: pd.DataFrame() for label in expected_classes}
    
    rng = np.random.default_rng(RANDOM_SEED)
    dtype = {column: np.float32 for column in X_columns}

    # Determine file's class, then parse in chunks.
    for file_path in tqdm(csv_files, desc="Sampling dataset in chunks"):
        source_label = extract_label_from_filename(
            file_path, valid_classes=dict_3classes.keys()
        )
        # Combine individual attack types into the three prediction categories.
        class_label = dict_3classes[source_label]

        for chunk in pd.read_csv(
            file_path,
            usecols=X_columns,
            dtype=dtype,
            chunksize=CHUNK_ROWS,
        ):
            # Remove invalid feature rows before considering them for sampling.
            chunk = chunk.replace([np.inf, -np.inf], np.nan).dropna(subset=X_columns)
            if chunk.empty:
                continue

            # Preserve the source label for later conversion to Benign/DoS/DDoS.
            chunk[y_column] = source_label

            # Assign random priorities so retaining the highest priorities gives
            #  each row seen so far an equal chance of entering this class sample.
            chunk[TRAINING_PRIORITY_COLUMN] = rng.random(len(chunk))

            # Only the existing reservoir and current chunk coexist here.
            candidates = pd.concat(
                [reservoirs[class_label], chunk], ignore_index=True
            )

            # Keep the reservoir bounded as more chunks are processed.
            if len(candidates) > MAX_ROWS_PER_CLASS:
                candidates = candidates.nlargest(
                    MAX_ROWS_PER_CLASS, TRAINING_PRIORITY_COLUMN
                )
            reservoirs[class_label] = candidates.reset_index(drop=True)

    # Downsample each class to the smallest available reservoir so classes are
    #  balanced. The cap above bounds the maximum number of retained rows.
    balanced_rows = min(len(reservoirs[label]) for label in expected_classes)
    if balanced_rows < 2:
        raise ValueError(
            "Need at least two valid sampled rows for every class to create "
            "non-empty training and test sets."
        )

    training_frames = []
    testing_frames = []
    for class_label in expected_classes:
        # Remove the internal sampling priority and select the same row count
        # from every class before making a per-class train/test split.
        class_sample = reservoirs[class_label].drop(
            columns=TRAINING_PRIORITY_COLUMN
        ).sample(
            n=balanced_rows,
            random_state=RANDOM_SEED,
        ).reset_index(drop=True)

        split_index = int(balanced_rows * (1 - TEST_FRACTION))
        training_frames.append(class_sample.iloc[:split_index])
        testing_frames.append(class_sample.iloc[split_index:])

    # Combine the per-class splits and shuffle so rows are not grouped by label.
    training_data = pd.concat(training_frames, ignore_index=True).sample(
        frac=1, random_state=RANDOM_SEED
    ).reset_index(drop=True)
    testing_data = pd.concat(testing_frames, ignore_index=True).sample(
        frac=1, random_state=RANDOM_SEED
    ).reset_index(drop=True)

    # Log the final class counts as a quick check that both splits contain
    #  balanced examples from each configured category.
    logger.info(
        "Sampled rows by class — training: %s; testing: %s",
        training_data[y_column].map(dict_3classes).value_counts().to_dict(),
        testing_data[y_column].map(dict_3classes).value_counts().to_dict(),
    )
    return training_data, testing_data

# ==========================================
# 4. Build the Laya training profile from the sampled training rows
# ==========================================
#TODO: Parameterize classification
def train_laya_profile(training_data)->dict:
    if os.path.exists(PROFILE_CACHE_FILE):
        with open(PROFILE_CACHE_FILE, "r") as f:
            cached_data = json.load(f)
        if cached_data.get("seed") == RANDOM_SEED:
            return cached_data["profile"]

    profile = {}
    grouped_labels = training_data[y_column].map(dict_3classes)

    for class_label in grouped_labels.dropna().unique():
        class_rows = training_data.loc[grouped_labels == class_label, X_columns]
        profile[class_label] = {}

        for column in X_columns:
            values = class_rows[column].dropna()
            if values.empty:
                continue
            if column in CATEGORICAL_COLUMNS:
                mode = float(values.mode().iloc[0])
                profile[class_label][column] = (
                    int(mode) if mode.is_integer() else round(mode, 3)
                )
            else:
                profile[class_label][column] = round(float(values.mean()), 3)

    if not profile:
        raise ValueError("No usable training rows found for the Laya profile.")
    
    with open(PROFILE_CACHE_FILE, "w") as f:
        json.dump({"seed": RANDOM_SEED, "profile": profile}, f)


    return profile

# ==========================================
# 5. Classify held-out sampled rows and report evaluation metrics
# ==========================================
def evaluate_test_data(agent, max_rows=None):

    # Prep data for Laya interpretation if needed
    global training_set, testing_set, training_profile

    if training_set is None:
        logger.warning(f"Training set not found. Attempting to train profile now...")
        training_set, testing_set = load_and_split_data()
        training_profile = train_laya_profile(training_set)
        logger.info(f"Data profile to be passed to Laya: {training_profile}")
    
    
    y_true = [] # Actual value from CSV
    y_pred = [] # Laya prediction (index corresponds to y_true's)

    logger.info(f"Beginning evaluation on {len(testing_set)} held-out rows...")
    test_data = testing_set if max_rows is None else testing_set.head(max_rows)

    # Iterate through each held-out row and ask Laya to classify its features
    for _, row in tqdm(test_data.iterrows(), total=len(test_data)):
        true_label = dict_3classes[row[y_column]]
        features = {column: float(row[column]) for column in X_columns}

        # Text given to the model
        state = (
            "Feature definitions and the statistic used to summarize each "
            "feature in training data:\n"
            f"{json.dumps(FEATURE_DEFINITIONS, separators=(',', ':'))}\n\n"
            "Training profile values are grouped by attack type and feature:\n"
            f"{json.dumps(training_profile, separators=(',', ':'))}\n\n"
            "This held-out test record is being scrutinized for a potential "
            "attack. Test-record values below are raw values from one row; "
            "they are not the training aggregates:\n"
            "Test record data:\n"
            f"{json.dumps(features, separators=(',', ':'))}"
        )

        result = agent.predict_long(state, questions)
        predicted_label = result["answers"]["attack_type"]["choice"]
        y_true.append(true_label)
        y_pred.append(predicted_label)

    if not y_true:
        raise ValueError("No test records were loaded.")

    # Calculate stats to log to file
    labels = ["Benign", "DoS", "DDoS"] #TODO: Parameterize for 2dict
    c_matrix = confusion_matrix(y_true, y_pred, labels=labels)
    total = c_matrix.sum()

    tp,tn,fp,fn = 0,0,0,0 # Global counts
    metrics = {} # By-label
    for i,label in enumerate(labels):
        t_pos = c_matrix[i,i]
        f_pos = c_matrix[:,i].sum() - t_pos
        f_neg = c_matrix[i,:].sum() - t_pos
        t_neg = total - t_pos - f_pos - f_neg
        metrics[label] = {"TP":t_pos,"TN":t_neg,"FP":f_pos,"FN":f_neg}

        tp += t_pos
        tn += t_neg
        fp += f_pos
        fn += f_neg

    recall = tp / (tp + fn)
    precision = tp/(tp+fp)
    statistics = {
        "Accuracy": np.mean(np.array(y_true) == np.array(y_pred)),
        "Recall": recall,
        "Precision": precision,
        "F1-Score": 2*((precision*recall)/(precision+recall))
    }


    logger.info(
        "Confusion matrix (rows=true, columns=predicted):"
        f"{c_matrix}"
        f"Accuracy: {statistics["Accuracy"]:.3f}"
        f"Recall: {recall:.3f}"
        f"Precision: {precision:.3f}"
        f"F1-Score: {statistics['F1-Score']:.3f}"
    )    
    
    return y_true, y_pred

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Laya Classifier")
    parser.add_argument(
        "--subfolder", 
        help=("The subfolder for the Laya repository being loaded."
        "The default repo, 'convaiinnovations/laya,' has english, \
            multilingual, and typed-decisions as options."
        "Default is typed-decisions."
        )
    )
    parser.add_argument(
        "-r",
        "--maxrows",
        type=int
    )
    args = parser.parse_args()

    # Selects the model subfolder. Laya defaults to english, so writing
    #  it as a parameter will convert it to NoneType
    if args.subfolder:
        subfolder = args.subfolder if args.subfolder != "english" else None
    else:
        subfolder = "typed-decisions"

    agent = laya.load("convaiinnovations/laya", subfolder=subfolder)
    evaluate_test_data(agent, max_rows=args.maxrows)

    logger.info(f"Exiting...")