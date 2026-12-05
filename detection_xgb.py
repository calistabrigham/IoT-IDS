import XGB
from trafficanalyzer import TrafficAnalyzer

class XGBDetectionEngine:
    def __init__(self, window_size=100):
        self.X_train, self.y_train, self.X_test, self.y_test = XGB.load_and_split_data()
        self.scaler = XGB.fit_scaler(X_train=self.X_train)

        self.model_binary = XGB.train(
            task_name="XGB Model - Binary",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=XGB.dict_2classes
        )

        self.model_grouped = XGB.train(
            task_name="XGB Model - Grouped",
            X_train=self.X_train,
            y_train=self.y_train,
            scaler=self.scaler,
            label_map=XGB.dict_3classes,
            params={"tree_method": "hist", "objective": "multi:softmax"}
        )

        self.model_multiclass = XGB.train(
            task_name="XGB Model - Multiclass",
            X_train=self.X_train,
            y_train=self.y_train, 
            scaler=self.scaler,
            params={"tree_method": "hist", "objective": "multi:softmax"}
        )

    """
    Uses ML algorithm to perform per-packet analysis with XGBoost.
    """
    def run_model(self, traffic_analyzer: TrafficAnalyzer, packet_stats: dict):
        threats = []
        metadata = []
        
        print(f"Performing model detection...")
        xgb_threats, xgb_meta = XGB.evaluate(
            task_name="XGBoost Model - Binary",
            model=self.model_binary,
            scaler=self.scaler,
            label_map=XGB.dict_2classes,
            packet_stats=packet_stats,
            traffic_analyzer=traffic_analyzer
        )
        threats += xgb_threats
        metadata += xgb_meta
        
        return threats, metadata

    def test_on_dataset(self):
        # Test binary classification (Benign vs. Attack)
        XGB.test(
            task_name="XGB Model - Binary",
            model=self.model_binary,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=XGB.dict_2classes
        )

        # Test grouped classification (Benign vs. DoS vs. DDoS)
        XGB.test(
            task_name="XGB Model - Grouped",
            model=self.model_grouped,
            X_test=self.X_test,
            y_test=self.y_test,
            scaler=self.scaler,
            label_map=XGB.dict_3classes
        )

        # Test multiclass classification (Benign vs. specific attack types)
        XGB.test(
            task_name="XGB Model - Multiclass",
            model=self.model_multiclass,
            X_test=self.X_test,
            y_test=self.y_test, 
            scaler=self.scaler
        )
