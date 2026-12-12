"""
Written by Christian Cunningham.

This file contains the specific data summarization and classification
pipeline for the Laya ML model. While integrated into the ids.py
workflow, this functions as a standalone file.
"""

import argparse
import asyncio
from collections import Counter
import csv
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

dict_nclasses = {label: label for label in dict_3classes}

multiclass_criteria = {
    "BenignTraffic": "Benign network traffic with no attack.",
    "DDoS-RSTFINFlood": "A DDoS flood using TCP RST and FIN packets.",
    "DDoS-PSHACK_Flood": "A DDoS flood using TCP PSH and ACK packets.",
    "DDoS-SYN_Flood": "A DDoS flood using TCP SYN packets.",
    "DDoS-UDP_Flood": "A DDoS flood using UDP packets.",
    "DDoS-TCP_Flood": "A DDoS flood using TCP packets.",
    "DDoS-ICMP_Flood": "A DDoS flood using ICMP packets.",
    "DDoS-SynonymousIP_Flood": "A DDoS flood in the dataset's SynonymousIP category.",
    "DDoS-ACK_Fragmentation": "A DDoS attack using fragmented ACK traffic.",
    "DDoS-UDP_Fragmentation": "A DDoS attack using fragmented UDP traffic.",
    "DDoS-ICMP_Fragmentation": "A DDoS attack using fragmented ICMP traffic.",
    "DDoS-SlowLoris": "A DDoS attack using the Slowloris technique.",
    "DDoS-HTTP_Flood": "A DDoS flood using HTTP requests.",
    "DoS-UDP_Flood": "A DoS flood using UDP packets.",
    "DoS-SYN_Flood": "A DoS flood using TCP SYN packets.",
    "DoS-TCP_Flood": "A DoS flood using TCP packets.",
    "DoS-HTTP_Flood": "A DoS flood using HTTP requests.",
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

"""
Return labels, prompt criteria, and instructions for a classifier mode.
"""
def get_classification_settings(classification):
    if classification == "2dict":
        return (
            dict_2classes,
            ["Benign", "Attack"],
            "What type of traffic is occurring? Choose 'Attack' or 'Benign'.",
            {
                "Benign": "No attack is occurring",
                "Attack": "A denial of service or distributed denial of service attack",
            },
        )
    if classification == "3dict":
        return (
            dict_3classes,
            ["Benign", "DoS", "DDoS"],
            questions["attack_type"]["instructions"],
            questions["attack_type"]["criteria"],
        )
    if classification == "multiclass":
        return (
            dict_nclasses,
            list(dict_nclasses),
            "Identify the specific traffic class. Choose exactly one listed label.",
            multiclass_criteria,
        )
    raise ValueError(
        f"Unsupported classification '{classification}'. "
        "Expected '2dict', '3dict' (grouped), or 'multiclass'."
    )


def get_classification_questions(classification):
    _, _, instructions, criteria = get_classification_settings(classification)
    return {
        "is_threat": questions["is_threat"],
        "attack_type": {
            "type": questions["attack_type"]["type"],
            "instructions": instructions,
            "criteria": criteria,
        },
    }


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
# 3. Stream chunks for a bounded sample with the pasted split semantics
# ==========================================
CHUNK_ROWS = 25_000
MAX_ROWS_PER_CLASS = 1_000
TEST_FRACTION = 0.2
RANDOM_SEED = 4
TRAINING_PRIORITY_COLUMN = "_sampling_priority"
SOURCE_FILE_COLUMN = "_source_file"
testing_set = None
loaded_data_mode = None

"""
Retrieves data from CSV dataset and shuffles the samples from the
malicious and benign files.

AI Disclosure: Generative AI was used to refactor the original code
so that the dataset would only be parsed in chunks. Original efforts
to create this function are human--GenAI merely optimized it. All GenAI
modifications have been manually reviewed and edited before being finalized.
"""
def _load_and_split_data(classification, sample_by_source_label=False):
    if not os.path.exists(DATASET_DIRECTORY):
        raise FileNotFoundError(
            f"Dataset directory '{DATASET_DIRECTORY}' does not exist. Please update"
            " DATASET_DIRECTORY."
        )

    csv_files = sorted(Path(DATASET_DIRECTORY).rglob("*.csv"))
    if not csv_files:
        raise ValueError(f"No CSV files found in '{DATASET_DIRECTORY}'.")

    # Grouped modes keep one reservoir per broad class while loading; multiclass keeps one
    # per original source label so each attack type can appear in the sample.
    expected_classes = (
        list(dict_nclasses)
        if sample_by_source_label
        else list(dict.fromkeys(dict_3classes.values()))
    )
    benign_class_label = "BenignTraffic" if sample_by_source_label else "Benign"

    # Dataset samples kept in memory
    reservoirs = {label: pd.DataFrame() for label in expected_classes}
    
    rng = np.random.default_rng(RANDOM_SEED)
    dtype = {column: np.float32 for column in X_columns}

    # Determine file's class, then parse in chunks.
    for file_path in tqdm(csv_files, desc="Sampling dataset in chunks"):
        source_label = extract_label_from_filename(
            file_path, valid_classes=dict_3classes.keys()
        )
        class_label = (
            source_label
            if sample_by_source_label
            else dict_3classes[source_label]
        )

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

            # Keep source labels intact; the selected mode determines grouping
            chunk[y_column] = source_label
            chunk[SOURCE_FILE_COLUMN] = str(file_path)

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

    output_columns = X_columns + [y_column]
    internal_columns = [TRAINING_PRIORITY_COLUMN, SOURCE_FILE_COLUMN]
    benign_training_frames = []
    benign_testing_frames = []
    benign_reservoir = reservoirs[benign_class_label]

    # Split the retained benign rows independently for each source file.
    if SOURCE_FILE_COLUMN in benign_reservoir.columns:
        for file_path in csv_files:
            if "benign" not in os.path.basename(file_path).lower():
                continue

            source_rows = benign_reservoir.loc[
                benign_reservoir[SOURCE_FILE_COLUMN] == str(file_path)
            ]
            if source_rows.empty:
                continue

            source_rows = source_rows.iloc[
                rng.permutation(len(source_rows))
            ].reset_index(drop=True)
            split_index = int(len(source_rows) * (1 - TEST_FRACTION))
            source_rows = source_rows.drop(columns=internal_columns)
            benign_training_frames.append(source_rows.iloc[:split_index])
            benign_testing_frames.append(source_rows.iloc[split_index:])

    benign_training = (
        pd.concat(benign_training_frames, ignore_index=True)
        if benign_training_frames
        else pd.DataFrame(columns=output_columns)
    )
    benign_testing = (
        pd.concat(benign_testing_frames, ignore_index=True)
        if benign_testing_frames
        else pd.DataFrame(columns=output_columns)
    )

    benign_training_rows = len(benign_training)
    attack_class_labels = [
        class_label
        for class_label in expected_classes
        if class_label != benign_class_label
        and not reservoirs[class_label].empty
    ]

    attack_frames = [
        reservoirs[class_label] for class_label in attack_class_labels
    ]
    if attack_frames:
        attack_rows = pd.concat(attack_frames, ignore_index=True)
        attack_rows = attack_rows.iloc[
            rng.permutation(len(attack_rows))
        ].reset_index(drop=True)
        attack_rows = attack_rows.drop(columns=internal_columns)
    else:
        attack_rows = pd.DataFrame(columns=output_columns)

    attack_training = attack_rows.iloc[:benign_training_rows]
    attack_testing = attack_rows.iloc[benign_training_rows:]

    # Shuffle both final splits after the benign/attack partitions are combined.
    training_data = pd.concat(
        [benign_training, attack_training], ignore_index=True
    ).sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)
    testing_data = pd.concat(
        [benign_testing, attack_testing], ignore_index=True
    ).sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)

    label_map, _, _, _ = get_classification_settings(classification)
    logger.info(
        "Split rows by class — training: %s; testing: %s",
        training_data[y_column].map(label_map).value_counts().to_dict(),
        testing_data[y_column].map(label_map).value_counts().to_dict(),
    )
    return training_data, testing_data


def load_and_split_data(classification="3dict"):
    if classification == "multiclass":
        return load_and_split_data_multiclass()
    return _load_and_split_data(classification)


"""
Organize data for multiclass specifically
"""
def load_and_split_data_multiclass():
    return _load_and_split_data("multiclass", sample_by_source_label=True)

# ==========================================
# 4. Fit Laya on training rows and evaluate test rows
# ==========================================
FIELDNAMES = ["Seed", "Accuracy", "Recall", "Precision", "F1-Score"]
def log_stats(statistics: dict, classification: str):
    log_path = os.path.join(
        "results", 
        "laya_" + classification + ".csv"
    )
    is_new = not os.path.exists(log_path)
    with open(log_path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)

        if is_new:
            writer.writeheader()

        writer.writerow(statistics)

def build_laya_state(row):
    features = {column: float(row[column]) for column in X_columns}
    return (
        "Classify this network-flow record using its observed feature values.\n"
        "Feature definitions:\n"
        f"{json.dumps(FEATURE_DESCRIPTIONS, separators=(',', ':'))}\n"
        "Observed feature values:\n"
        f"{json.dumps(features, separators=(',', ':'))}"
    )


def evaluate_test_data(
    agent,
    max_rows=None,
    classification="3dict",
):
    global testing_set, loaded_data_mode

    label_map, labels, _, _ = get_classification_settings(classification)

    requested_data_mode = (
        "multiclass" if classification == "multiclass" else "grouped"
    )
    if (
        testing_set is None
        or loaded_data_mode != requested_data_mode
    ):
        logger.info("Evaluation split not found for this mode. Loading it now...")
        if requested_data_mode == "multiclass":
            _, testing_set = load_and_split_data_multiclass()
        else:
            _, testing_set = load_and_split_data(classification)
        loaded_data_mode = requested_data_mode

    classification_questions = get_classification_questions(classification)

    y_true = [] # Actual value from CSV
    y_pred = [] # Laya prediction (index corresponds to y_true's)

    logger.info(f"Beginning evaluation on {len(testing_set)} held-out rows...")
    test_data = testing_set if max_rows is None else testing_set.head(max_rows)

    # Iterate through each held-out row and ask Laya to classify its features
    for _, row in tqdm(test_data.iterrows(), total=len(test_data)):
        true_label = label_map[row[y_column]]
        state = build_laya_state(row)
        result = agent.predict_long(state, classification_questions)
        predicted_label = result["answers"]["attack_type"]["choice"]
        y_true.append(true_label)
        y_pred.append(predicted_label)

    if not y_true:
        raise ValueError("No test records were loaded.")

    c_matrix = confusion_matrix(y_true, y_pred, labels=labels)
    total = int(c_matrix.sum())

    metrics = {}
    class_precisions = []
    class_recalls = []
    class_f1_scores = []
    for i, label in enumerate(labels):
        tp = int(c_matrix[i, i])
        fp = int(c_matrix[:, i].sum() - tp)
        fn = int(c_matrix[i, :].sum() - tp)
        tn = total - tp - fp - fn
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1_score = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )
        metrics[label] = {
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
            "Precision": precision,
            "Recall": recall,
            "F1-Score": f1_score,
        }
        class_precisions.append(precision)
        class_recalls.append(recall)
        class_f1_scores.append(f1_score)

    if classification == "2dict":
        precision = metrics["Attack"]["Precision"]
        recall = metrics["Attack"]["Recall"]
        f1_score = metrics["Attack"]["F1-Score"]
    else:
        precision = float(np.mean(class_precisions))
        recall = float(np.mean(class_recalls))
        f1_score = float(np.mean(class_f1_scores))

    statistics = {
        "Seed": RANDOM_SEED,
        "Accuracy": np.mean(np.array(y_true) == np.array(y_pred)),
        "Precision": precision,
        "Recall": recall,
        "F1-Score": f1_score,
    }

    logger.info(
        "Confusion matrix (rows=true, columns=predicted):"
        f"\n{c_matrix}\n"
        f"Per-class one-vs-rest metrics: {metrics}\n"
        f"Accuracy: {statistics['Accuracy']:.3f}\n"
        f"Precision: {statistics['Precision']:.3f}\n"
        f"Recall: {statistics['Recall']:.3f}\n"
        f"F1-Score: {statistics['F1-Score']:.3f}"
    )

    log_stats(statistics, classification)
    
    return y_true, y_pred

class LayaDetectionEngine:
    def __init__(self, window_size=100):
        self.window_size = window_size
        self.agent = laya.load("convaiinnovations/laya", subfolder="typed-decisions")

    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict): #TODO: is packet_stats needed?
        if not os.path.exists(CAPTURED_DATA):
            logger.debug("Waiting for live capture data at %s.", CAPTURED_DATA)
            return [], []

        try:
            capture = rdpcap(CAPTURED_DATA)
        except Scapy_Exception as error:
            if "No data could be read!" in str(error):
                return [], []
            raise

        questions = get_classification_questions("2dict")
        labels = get_classification_settings("2dict")[1]
        threats = []
        metadatas = []

        logger.info(f"Analyzing {len(capture)} packets...")
        for start in range(0, len(capture), WINDOW_SIZE):
            window = capture[start : start + WINDOW_SIZE]
            sample = next((packet for packet in window if IP in packet), None)
            if sample is None:
                continue

            features = traffic_analyzer.extract_features_from_window(window)
            state = build_laya_state(features)
            result = self.agent.predict_long(state, questions)
            predicted_label = result["answers"]["attack_type"]["choice"]
            if predicted_label not in labels:
                raise ValueError(
                    f"Laya returned unknown binary label: {predicted_label!r}"
                )

            if predicted_label == "Attack":
                threat = {"type": predicted_label}
                answer = result["answers"]["attack_type"]
                if "confidence" in answer:
                    threat["confidence"] = float(answer["confidence"])
                threats.append(threat)

                source_port = destination_port = "N/A"
                if TCP in sample:
                    source_port = sample[TCP].sport
                    destination_port = sample[TCP].dport
                elif UDP in sample:
                    source_port = sample[UDP].sport
                    destination_port = sample[UDP].dport

                metadatas.append(
                    {
                        "source_ip": sample[IP].src,
                        "destination_ip": sample[IP].dst,
                        "source_port": source_port,
                        "destination_port": destination_port,
                    }
                )

        return threats, metadatas

    def test_on_dataset(self):
        evaluate_test_data(self.agent, classification="2dict")
        evaluate_test_data(self.agent, classification="3dict")
        evaluate_test_data(self.agent, classification="multiclass")

if __name__ == "__main__":
    parser = argparse.ArgumentParser("Laya Classifier")
    parser.add_argument(
        "--subfolder", 
        help="Selects the Laya model subfolder to load (defaults to typed-decisions).",
    )
    parser.add_argument(
        "-r",
        "--maxrows",
        type=int
    )
    parser.add_argument(
        "--classification",
        choices=("2dict", "3dict", "multiclass"),
        default="3dict",
        help=(
            "Classification mode: 2dict is binary (Benign/Attack); "
            "3dict is grouped (Benign/DoS/DDoS); multiclass predicts "
            "BenignTraffic or a specific attack type."
        ),
    )
    parser.add_argument(
        "-s", "--seed",
        help="The seed to randomize to.",
        type=int
    )
    args = parser.parse_args()

    # Randomize seed unless specified
    RANDOM_SEED = random.randint(1, 10**9) if args.seed is None else args.seed

    subfolder = args.subfolder or "typed-decisions"
    subfolder = None if subfolder == "english" else subfolder
    agent = laya.load("convaiinnovations/laya", subfolder=subfolder)

    evaluate_test_data(
        agent,
        max_rows=args.maxrows,
        classification=args.classification,
    )

    logger.info(f"Exiting...")