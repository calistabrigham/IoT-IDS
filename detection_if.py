import IF
from trafficanalyzer import TrafficAnalyzer

class IFDetectionEngine:
    def __init__(self, window_size=100):
        self.X_train, self.y_train, self.X_test, self.y_test = IF.load_and_split_data()
        self.scaler = IF.fit_scaler(X_train=self.X_train)
        
        self.model = IF.train(
            task_name="IF Model",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=IF.dict_2classes
        )

    """
    Uses ML algorithm to perform per-packet analysis with IF.
    """
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
        threats = []
        metadata = []

        print(f"Performing anomaly detection...")
        IF_threats, IF_meta = IF.evaluate(
            task_name="IF Model",
            model=self.model,
            scaler=self.scaler,
            label_map=IF.dict_2classes,
            packet_stats=packet_stats,
            traffic_analyzer=traffic_analyzer
        )
        threats += IF_threats
        metadata += IF_meta
    
        return threats, metadata

    def test_on_dataset(self):
        # Test anomaly detection
        IF.test(
            task_name="IF Model",
            model=self.model,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=IF.dict_2classes
        )