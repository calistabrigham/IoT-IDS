"""
Based on the foundational IDS code found at the following link:
https://www.freecodecamp.org/news/build-a-real-time-intrusion-detection-system-with-python/

I used AI to help bebug the below code, but I ensured that suggested changes were valid and
correct before implementing them manually myself. I used AI to support my learning process as
I took open-source code and adapted it to my purposes. I did not have it write my code for me.

-- Calista Brigham
"""

import argparse
import pyshark
import asyncio
import threading
import logging
import json
import queue
import time
from datetime import datetime
import detectionengine # to be implemented with logistic-regression, XGBoost, and Laya models
from trafficanalyzer import TrafficAnalyzer

CONFIG_FILE = "ids.config"

"""
Handles continuously capture packets on a given interface using pyshark
"""
class PacketCapture:
    def __init__(self, interface="eth0"):
        self.interface = interface # the network interface on which to run the packet capture
        self.packets = None # the pyshark handle
        self.thread = None # the thread to handle the packet capture
        self.is_running = False

    # Initializes and starts the thread
    def start(self):
        self.thread = threading.Thread(target=self.start_capture, daemon=True)
        self.thread.start()

    # Configures and starts the packet capture itself
    def start_capture(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self.packets = pyshark.LiveCapture(interface=self.interface, eventloop=loop, output_file="captured.pcap")
        self.packets.sniff() # capture all packets on the interface
        self.is_running = True

    # Stops the packet capture and the thread
    def stop(self):
        if self.packets:
            self.packets.close() # close the packet capture before joining
        if self.thread:
            self.thread.join(timeout=2) # wait for the thread to join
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
            self.logger.critical(f"High confidence threat detected: {json.dumps(alert)}")
        # Otherwise, log alert as warning
        else:
            self.logger.warning(json.dumps(alert))


"""
Handles running all the components of the IDS
"""
class IntrusionDetectionSystem:
    def __init__(self, interface="eth0"):
        self.interface = interface # the network interface to monitor
        self.packet_capture = PacketCapture(interface=self.interface) # a packet-capture instance
        self.detection_engine = detectionengine.DetectionEngine() # a detection-engine instance
        self.alert_system = AlertSystem() # an alert-system instance
        self.traffic_analyzer = TrafficAnalyzer()

    # Starts the IDS on the given interface or an offline file
    def start(self, live=True, test=True):
        if live:
            print(f"Starting IDS on interface {self.interface}")
            self.packet_capture.start() #start the packet capture
        else:
            print(f"Starting IDS in offline mode")

        packet_stats = {} # database of packet data TODO: flush at specific size?

        # Run until a keyboard interrupt is received
        while True:
            try:
                # Run the ML model on the packets captured so far
                # threats, metadatas = self.detection_engine.run_model(self.traffic_analyzer, packet_stats)
                # for threat, metadata in zip(threats, metadatas):
                #     self.alert_system.generate_alert(threat, metadata) # generate an alert for each threat
                time.sleep(3)
            except KeyboardInterrupt:
                print("Stopping IDS...")
                if self.packet_capture.is_running:
                    self.packet_capture.stop() # stop the packet capture
                if test:
                    self.detection_engine.test_on_dataset()
                break


if __name__ == "__main__":
    arg_parser = argparse.ArgumentParser("IDS System")
    arg_parser.add_argument("-o", "--offline", action="store_true", help="Run model against .pcap file instead of live capture")
    arg_parser.add_argument("-i", "--interface", help="Run model on a specified network interface")
    arg_parser.add_argument("-t", "--test", action="store_true", help="Test model against dataset after running")
    args = arg_parser.parse_args()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    ids = IntrusionDetectionSystem(args.interface)
    ids.start(live=(not args.offline), test=args.test)