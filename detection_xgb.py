from sklearn.linear_model import LogisticRegression
import numpy as np
import XGB
from trafficanalyzer import TrafficAnalyzer
from scapy.all import rdpcap, IP, TCP, UDP, Scapy_Exception

WINDOW_SIZE = 100

class XGBDetectionEngine:
    syn_flag_key = 'syn_flag_number'

    def __init__(self):
        self.signature_rules = self.load_signature_rules()
        self.X_train, self.y_train, self.X_test, self.y_test = XGB.load_and_split_data()
        self.scaler = XGB.fit_scaler(X_train=self.X_train)

        # Test binary classification (Benign vs. Attack)
        self.XGB_model_binary = XGB.train(
            task_name="XGB Model - Binary",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=XGB.dict_2classes
        )

        # Test grouped classification (Benign vs. DoS vs. DDoS)
        self.XGB_model_grouped = XGB.train(
            task_name="XGB Model - Grouped",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=XGB.dict_3classes,
            params={"tree_method": "hist", "objective": "multi:softmax"}
        )

        # Test multiclass classification (Benign vs. specific attack types)
        self.XGB_model_multiclass = XGB.train(
            task_name="XGB Model - Multiclass",
            X_train=self.X_train,
            y_train=self.y_train, 
            scaler=self.scaler,
            params={"tree_method": "hist", "objective": "multi:softmax"}
        )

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
    uses ML algorithm to perform per-packet analysis with XGB.
    """
    # def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
    #     threats = []
    #     metadata = []
    #     try:

    #         capture = rdpcap(SGDClassifier.CAPTURED_DATA)

    #         features = {}
    #         #TODO: Move window size to .config file (used in multiple places)
    #         #TODO: Skip when window size would be too small to analyze? Say <50%?
    #         for i in range(0, len(capture), WINDOW_SIZE):
    #             window = capture[i:i+WINDOW_SIZE]
    #             features = traffic_analyzer.analyze_packet(window)
    #             if features:
    #                 sig_threats = self.detect_threats(features)
    #                 if sig_threats:
    #                     sample = window[0] #TODO: si for sampling?
                        
    #                     for threat in sig_threats:
    #                         threats.append(threat)
    #                         metadata.append({
    #                             "source_ip": sample[IP].src if IP in sample else "N/A",
    #                             "destination_ip": sample[IP].dst if IP in sample else "N/A",
    #                             "source_port": sample[IP].sport if IP in sample else (sample[UDP].sport if UDP in sample else "N/A"),
    #                             "destination_port": sample[IP].dport if IP in sample else (sample[UDP].dport if UDP in sample else "N/A"),
    #                         })

    #         lr_threats, lr_meta = SGDClassifier.evaluate(
    #             self.model_binary, self.all_classes,
    #             "Logistic Regression Evaluation - Binary",
    #             SGDClassifier.dict_2classes,
    #             packet_stats,
    #             traffic_analyzer
    #         )
    #         threats += lr_threats
    #         metadata += lr_meta

    #     except Scapy_Exception as e:
    #         if "No data could be read!" in str(e):
    #             return threats, metadata
    #         else:
    #             raise
    #     except:
    #         raise
    #     #except Exception as e:
    #     #    print(f"An unexpected error has occured: {e}")
        
    #     return threats, metadata

    def test_on_dataset(self):
        # Test binary classification (Benign vs. Attack)
        XGB.test(
            task_name="XGB Model - Binary",
            model=self.XGB_model_binary,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=XGB.dict_2classes
        )

        # Test grouped classification (Benign vs. DoS vs. DDoS)
        XGB.test(
            task_name="XGB Model - Grouped",
            model=self.XGB_model_grouped,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=XGB.dict_3classes
        )

        # Test multiclass classification (Benign vs. specific attack types)
        XGB.test(
            task_name="XGB Model - Multiclass",
            model=self.XGB_model_multiclass,
            X_test=self.X_test,
            y_test=self.y_test, 
            scaler=self.scaler
        )
