from sklearn.linear_model import LogisticRegression
import numpy as np
import SGDClassifier

class DetectionEngine:
    def __init__(self):
        self.signature_rules = self.load_signature_rules()
        self.model, self.all_classes = SGDClassifier.train("Logistic Regression Training", SGDClassifier.dict_2classes)

    def load_signature_rules(self):
        return {
            'syn_flood': {
                'condition': lambda features: (
                    features['tcp_flags'] == 2 and  # SYN flag
                    features['packet_rate'] > 100
                )
            },
            'port_scan': {
                'condition': lambda features: (
                    features['packet_size'] < 100 and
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
        for rule_name, rule in self.signature_rules.items():
            if rule['condition'](features):
                threats.append({
                    'type': 'signature',
                    'rule': rule_name,
                    'confidence': 1.0
                })

        # Anomaly-based detection
        feature_vector = np.array([[
            features['packet_size'],
            features['packet_rate'],
            features['byte_rate']
        ]])

        anomaly_score = self.anomaly_detector.score(feature_vector)[0]
        if anomaly_score < -0.5:  # Threshold for anomaly detection
            threats.append({
                'type': 'anomaly',
                'score': anomaly_score,
                'confidence': min(1.0, abs(anomaly_score))
            })
        return threats

    """
    Analyzes current network conditions (signature-based) and then
    uses ML algorithm to perform per-packet analysis with LR.
    """
    def run_model(self):
        threats = []
        metadata = []
        try:
            lr_threats, lr_meta = SGDClassifier.evaluate(self.model, self.all_classes, "Logistic Regression Evaluation", SGDClassifier.dict_2classes)
            threats += lr_threats
            metadata += lr_meta
        
        #except Exception as e:
        #    print(f"An unexpected error has occured: {e}")
        except KeyError: #TODO: remove dummy error
            pass
        return threats, metadata