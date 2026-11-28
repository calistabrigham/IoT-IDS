from trafficanalyzer import TrafficAnalyzer
from scapy.all import rdpcap, IP, TCP, UDP, Scapy_Exception
from sklearn.linear_model import LogisticRegression
import numpy as np
import SGDClassifier

class DetectionEngine:
    WINDOW_SIZE = 100
    syn_flag_key = 'syn_flag_number'

    def __init__(self, window_size=100):
        self.WINDOW_SIZE = window_size
        self.signature_rules = self.load_signature_rules()
        self.model, self.all_classes = SGDClassifier.train("Logistic Regression Training", SGDClassifier.dict_2classes)

    def load_signature_rules(self):
        return {
            'syn_flood': {
                'condition': lambda features: (
                    self.syn_flag_key in features and
                    features[self.syn_flag_key] == 1 and  # SYN flag
                    'packet_rate' in features and
                    features['packet_rate'] > 100
                )
            },
            'port_scan': {
                'condition': lambda features: (
                    'packet_size' in features and
                    features['packet_size'] < 100 and
                    'packet_rate' in features and
                    features['packet_rate'] > 50
                )
            }
        }

    """
    Runs traffic analysis against signature rules to determine the
    presence of anomalies.
    """
    def detect_threats(self, features):
        threats = []
        if not features:
            return threats
        
        for rule_name, rule in self.signature_rules.items():
            if rule['condition'](features):
                threats.append({
                    'type': 'signature',
                    'rule': rule_name,
                    'confidence': 1.0
                })

        return threats

    """
    Analyzes current network conditions (signature-based) and then
    uses ML algorithm to perform per-packet analysis with LR.
    """
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict, disable_sig=False):
        threats = []
        metadata = []
        try:

            capture = rdpcap(SGDClassifier.CAPTURED_DATA)

            features = {}

            """
            Performs anomaly detection based on the signature rules predefined.
            Has no interaction with the ML-based detection, but is part of the
            IDS model.
            """
            #TODO: Move window size to .config file (used in multiple places)
            #TODO: Skip when window size would be too small to analyze? Say <50%?
            print(f"Performing signature detection...")
            for i in range(0, len(capture) if not disable_sig else 0, self.WINDOW_SIZE):
                window = capture[i:i+self.WINDOW_SIZE]
                features = traffic_analyzer.extract_features_from_window(window)
                if features:
                    sig_threats = self.detect_threats(features)
                    if sig_threats:
                        sample = window[0] #TODO: si for sampling?
                        
                        for threat in sig_threats:
                            threats.append(threat)
                            metadata.append({
                                "detection_source": "signature",
                                "source_ip": sample[IP].src if IP in sample else "N/A",
                                "destination_ip": sample[IP].dst if IP in sample else "N/A",
                                "source_port": sample[TCP].sport if TCP in sample else (sample[UDP].sport if UDP in sample else "N/A"),
                                "destination_port": sample[TCP].dport if TCP in sample else (sample[UDP].dport if UDP in sample else "N/A"),
                            })

            """
            Performs anomaly detection using the trained ML model. Has
            no interaction with the signature-based detection.
            """
            print(f"Performing model detection...")
            lr_threats, lr_meta = SGDClassifier.evaluate(
                self.model, self.all_classes,
                "Logistic Regression Evaluation",
                SGDClassifier.dict_2classes,
                packet_stats,
                traffic_analyzer
            )
            threats += lr_threats
            metadata += lr_meta

        except Scapy_Exception as e:
            if "No data could be read!" in str(e):
                return threats, metadata
            else:
                raise # If it's an unexpected scapy error, raise it
        except Exception as e:
            print(f"An unexpected error has occured: {e}")
            raise

        return threats, metadata