from trafficanalyzer import TrafficAnalyzer
import IF
import LR
import XGB
from Laya import Laya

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

class LayaDetectionEngine:
    def __init__(self, window_size=100):
        self.model = Laya()

    """
    Uses ML algorithm to perform per-packet analysis with Laya.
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