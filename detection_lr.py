import LR
from trafficanalyzer import TrafficAnalyzer

class LRDetectionEngine:
    def __init__(self, window_size=100):
        self.X_train, self.y_train, self.X_test, self.y_test = LR.load_and_split_data()
        self.scaler = LR.fit_scaler(X_train=self.X_train)
        
        self.model_binary = LR.train(
            task_name="LR Model - Binary",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=LR.dict_2classes
        )
        
        self.model_grouped = LR.train(
            task_name="LR Model - Grouped",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=LR.dict_3classes
        )
        
        self.model_multiclass = LR.train(
            task_name="LR Model - Multiclass",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler
        )

    """
    Uses ML algorithm to perform per-packet analysis with LR.
    """
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
        threats = []
        metadata = []

        print(f"Performing threat detection...")
        lr_threats, lr_meta = LR.evaluate(
            task_name="LR Model - Binary",
            model=self.model_binary,
            scaler=self.scaler,
            label_map=LR.dict_2classes,
            packet_stats=packet_stats,
            traffic_analyzer=traffic_analyzer
        )
        threats += lr_threats
        metadata += lr_meta
    
        return threats, metadata

    def test_on_dataset(self):
        # Test binary classification (Benign vs. Attack)
        LR.test(
            task_name="LR Model - Binary",
            model=self.model_binary,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=LR.dict_2classes
        )

        # Test grouped classification (Benign vs. DoS vs. DDoS)
        LR.test(
            task_name="LR Model - Grouped",
            model=self.model_grouped,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=LR.dict_3classes
        )

        # Test multiclass classification (Benign vs. specific attack types)
        LR.test(
            task_name="LR Model - Multiclass",
            model=self.model_multiclass,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler
        )