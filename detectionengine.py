from sklearn.linear_model import LogisticRegression
import numpy as np
import SGDClassifier
from trafficanalyzer import TrafficAnalyzer
from scapy.all import rdpcap, IP, TCP, UDP

class DetectionEngine:
    syn_flag_key = 'syn_flag_number'

    def __init__(self):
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
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
        threats = []
        metadata = []
        try:

            capture = rdpcap(SGDClassifier.CAPTURED_DATA)

            features = {
                "packet_size": 0,
                "packet_rate": 0,
                "byte_rate": 0,
            }
            for packet in capture:
                features = traffic_analyzer.analyze_packet(packet)
                if features:
                    sig_threats = self.detect_threats(features)
                    if sig_threats:
                        for threat in sig_threats:
                            threats.append(threat)
                            metadata.append({
                                "source_ip": packet[IP].src if IP in packet else "N/A",
                                "destination_ip": packet[IP].dst if IP in packet else "N/A",
                                "source_port": packet[IP].sport if IP in packet else (packet[UDP].sport if UDP in packet else "N/A"),
                                "destination_port": packet[IP].dport if IP in packet else (packet[UDP].dport if UDP in packet else "N/A"),
                            })

            lr_threats, lr_meta = SGDClassifier.evaluate(
                self.model, self.all_classes,
                "Logistic Regression Evaluation",
                SGDClassifier.dict_2classes,
                packet_stats,
                traffic_analyzer
            )
            threats += lr_threats
            metadata += lr_meta
        except:
            raise
        #except Exception as e:
        #    print(f"An unexpected error has occured: {e}")
        
        return threats, metadata