from Laya import Laya
from trafficanalyzer import TrafficAnalyzer

class LayaDetectionEngine:
    WINDOW_SIZE = 100
    syn_flag_key = 'syn_flag_number'

    def __init__(self, window_size=100):
        self.WINDOW_SIZE = window_size
        self.signature_rules = self.load_signature_rules()
        self.model = Laya()

    """
    Uses ML algorithm to perform per-packet analysis with XGBoost.
    """
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
        threats = []
        metadata = []
    
        print(f"Performing model detection...")
        laya_threats, laya_meta = Laya.run_model(traffic_analyzer, packet_stats)
        threats += laya_threats
        metadata += laya_meta
    
        return threats, metadata

    
    def test_on_dataset(self):
        # Test all three classifications
        Laya.test_on_dataset()