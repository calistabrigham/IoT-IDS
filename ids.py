"""
The is the primary file for running the IDS system. It takes a packet
capture, splits traffic into configurable-size windows, and then
analyzes each of them to check for the presence of a DoS anomaly.
"""

import argparse
import asyncio
import json
import time
from components.packetcapture import PacketCapture
from components.alertsystem import AlertSystem
from components.trafficanalyzer import TrafficAnalyzer
from components.detectionengine import (
    LRDetectionEngine,
    XGBDetectionEngine,
    IFDetectionEngine,
    LayaDetectionEngine
)

CONFIG_FILE = "ids.config"


class IntrusionDetectionSystem:    
    """
    Initializes the selected model for packet analysis
    """
    def _get_detection_engine(self, config: dict):
        win_size = config.get("WINDOW_SIZE")
        model = config.get("MODEL")

        if model == "laya":
            engine = LayaDetectionEngine
        elif model == "xgboost":
            engine = XGBDetectionEngine
        elif model == "isolation-forest":
            engine = IFDetectionEngine
        else:
            engine = LRDetectionEngine
        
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
    async def start(self, test=False, live=True):
        if live:
            print(f"Starting IDS on interface {self.interface}")
            self.packet_capture.start() # start the packet capture
        else:
            print(f"Starting IDS in offline mode")

        packet_stats = {} # database of packet data TODO: flush at specific size?

        # Performs analysis on captured packets, then reports threats (if any)
        try:
            while live:
                # Analyze recent capture
                threats, metadatas = self.detection_engine.run_model(self.traffic_analyzer, packet_stats)

                if len(threats) == 0:
                    print("No threats found!")

                # Report anomalies
                for threat, metadata in zip(threats, metadatas):
                    self.alert_system.generate_alert(threat, metadata)

                await asyncio.sleep(3)
        except (KeyboardInterrupt, asyncio.CancelledError):
            print("Stopping IDS...")
            if self.packet_capture.is_running:
                await self.packet_capture.stop()
        finally:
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

    ids = IntrusionDetectionSystem(config, live=(not args.offline))
    
    try:
        asyncio.run(ids.start(live=(not args.offline), test=(args.test)))
    except KeyboardInterrupt:
        print("Exiting...")