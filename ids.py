"""
The is the primary file for running the IDS system. It takes a packet
capture, splits traffic into configurable-size windows, and then
analyzes each of them to check for the presence of a DoS anomaly.
"""

from datetime import datetime
from trafficanalyzer import TrafficAnalyzer
import argparse
import asyncio
import logging
import json
import pyshark
import threading
import time
from datetime import datetime
import detection_lr, detection_xgb, detection_if, detection_laya
from trafficanalyzer import TrafficAnalyzer

CONFIG_FILE = "ids.config"

"""
Handles continuously captured packets on a given interface using pyshark
"""
class PacketCapture:
    def __init__(self, interface="eth0", output_file="captured.pcap"):
        self.interface = interface # the network interface on which to run the packet capture
        self.output_file = output_file
        self.packets = None # the pyshark handle
        self.thread = None # the thread to handle the packet capture
        self.is_running = False

    # Initializes and starts the thread
    def start(self):
        self.is_running = True
        self.thread = threading.Thread(target=self.start_capture, daemon=True)
        self.thread.start()

    # Configures and starts the packet capture itself
    def start_capture(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            self.packets = pyshark.LiveCapture(
                interface=self.interface,
                eventloop=loop,
                output_file=self.output_file,
            )
            self.packets.sniff() # capture all packets on the interface
        finally:
            self.is_running = False

    # Stops the packet capture and the thread
    def stop(self):
        if self.packets:
            self.packets.close() # close the packet capture before joining
        if self.thread:
            self.thread.join(timeout=2)
        self.is_running = False

"""
Handles writing threat alerts to a log file
"""
class AlertSystem:
    def __init__(self, log_file="ids_alerts.log"):
        self.logger = logging.getLogger("IDS_Alerts") # create a logger
        self.logger.setLevel(logging.INFO) # set the default logging level to INFO

        # Ensure that new handlers aren't used if there is a previous handler available
        if not self.logger.handlers:
            handler = logging.FileHandler(log_file) # create a file handler for the log file
            formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
            handler.setFormatter(formatter) # set the format of the log string
            self.logger.addHandler(handler) # add the configured handler

    # Generates an alert for a threat
    def generate_alert(self, threat, packet_info):
        # Create an alert with the threat and packet information
        alert = {
            "timestamp": datetime.now().isoformat(),
            "source_ip": packet_info.get("source_ip"),
            "destination_ip": packet_info.get("destination_ip"),
            "source_port": packet_info.get("source_port"),
            "destination_port": packet_info.get("destination_port"),
            "confidence": threat.get("confidence", 0.0),
            "details": threat
        }

        # Log alert as critical if confidence > 0.8
        if alert["confidence"] > 0.8:
            self.logger.critical(json.dumps(alert))
        # Otherwise, log alert as warning
        else:
            self.logger.warning(json.dumps(alert))

"""
Handles running all the components of the IDS
"""
class IntrusionDetectionSystem:
    
    """
    Initializes the selected model for packet analysis
    """
    def _get_detection_engine(self, config: dict):
        win_size = config.get("WINDOW_SIZE")
        model = config.get("MODEL")

        if model == "laya":
            engine = detection_laya.LayaDetectionEngine
        elif model == "xgboost":
            engine = detection_xgb.XGBDetectionEngine
        elif model == "isolation-forest":
            engine = detection_if.IFDetectionEngine
        else:
            engine = detection_lr.LRDetectionEngine
        
        if win_size:
            return engine(window_size=win_size)
        else:
            return engine()

    def __init__(self, config: dict, live=True):
        if live:
            # Monitored network interface
            self.interface = config.get("INTERFACE", "eth0")

            # Packet-capture instance
            self.packet_capture = PacketCapture(
                interface=self.interface,
                output_file=config.get("CAPTURED_DATA", "captured.pcap"),
            )

        # Detection-engine instance
        self.detection_engine = self._get_detection_engine(config)

        self.alert_system = AlertSystem() # Alert-system instance
        self.traffic_analyzer = TrafficAnalyzer() # Traffic-analyzer instance

    """
    Starts the IDS on the given interface or an offline file
    """
    def start(self, test=False, live=True):
        if live:
            print(f"Starting IDS on interface {self.interface}")
            self.packet_capture.start() # start the packet capture
        else:
            print(f"Starting IDS in offline mode")

        packet_stats = {} # database of packet data TODO: flush at specific size?

        # Performs analysis on captured packets, then reports threats (if any)
        while live:
            try:
                # Analyze recent capture
                threats, metadatas = self.detection_engine.run_model(self.traffic_analyzer, packet_stats)

                if len(threats) == 0:
                    print("No threats found!")

                # Report anomalies
                for threat, metadata in zip(threats, metadatas):
                    self.alert_system.generate_alert(threat, metadata)

                time.sleep(3)
            except KeyboardInterrupt:
                print("Stopping IDS...")
                if self.packet_capture.is_running:
                    self.packet_capture.stop()
                break

        # Static dataset analysis
        if not live or test:
            self.detection_engine.test_on_dataset()

if __name__ == "__main__":
    arg_parser = argparse.ArgumentParser("IDS System")
    #TODO: Refactor to support true offline mode--current implementation
    # simply skips to dataset test.
    arg_parser.add_argument("-o", "--offline", action="store_true", help="Skip live capture and run the dataset evaluation")
    arg_parser.add_argument("-i", "--interface", action="store", help="Select the interface to monitor traffic on")
    arg_parser.add_argument("-t", "--test", action="store_true", help="Test model against dataset after running")
    arg_parser.add_argument("-m", "--model", choices=("laya", "xgboost", "logistic-regression", "isolation-forest"), default="xgboost", help="Determines the model used in the IDS")

    args = arg_parser.parse_args()

    with open(CONFIG_FILE) as f:
        config=dict(json.loads(f.read()))
    
    if args.interface:
        config["INTERFACE"] = args.interface

    config["MODEL"] = args.model

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    ids = IntrusionDetectionSystem(config, live=(not args.offline))
    
    ids.start(live=(not args.offline), test=(args.test))