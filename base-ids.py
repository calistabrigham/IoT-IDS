"""
Based on the foundational IDS code found at the following link:
https://www.freecodecamp.org/news/build-a-real-time-intrusion-detection-system-with-python/

I used AI to help bebug the below code, but I ensured that suggested changes were valid and
correct before implementing them manually myself. I used AI to support my learning process as
I took open-source code and adapted it to my purposes. I did not have it write my code for me.

-- Calista Brigham
"""

import pyshark
import asyncio
import threading
import logging
import json
import queue
import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP
from datetime import datetime
import detectionengine # to be implemented with logistic-regression, XGBoost, and Laya models


"""
Handles continuously capture packets on a given interface using pyshark
"""
class PacketCapture:
    def __init__(self, interface="Wi-Fi"):
        self.interface = interface # the network interface on which to run the packet capture
        self.packets = None # the pyshark handle
        self.thread = None # the thread to handle the packet capture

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

    # Stops the packet capture and the thread
    def stop(self):
        if self.packets:
            self.packets.close() # close the packet capture before joining
        if self.thread:
            self.thread.join(timeout=2) # wait for the thread to join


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

        # Log all alerts as warnings by default
        self.logger.warning(json.dumps(alert))

        # Escalate alert if confidence > 0.8
        if alert["confidence"] > 0.8:
            self.logger.critical(f"High confidence threat detected: {json.dumps(alert)}")

class TrafficAnalyzer:
    def __init__(self):
        self.connections = defaultdict(list)
        self.flow_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'start_time': None,
            'last_time': None
        })

    def analyze_packet(self, packet):
        if IP in packet and TCP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            port_src = packet[TCP].sport
            port_dst = packet[TCP].dport

            flow_key = (ip_src, ip_dst, port_src, port_dst)

            # Update flow statistics
            stats = self.flow_stats[flow_key]
            stats['packet_count'] += 1
            stats['byte_count'] += len(packet)
            current_time = packet.time

            if not stats['start_time']:
                stats['start_time'] = current_time
            stats['last_time'] = current_time

            return self.extract_features(packet, stats)

    def extract_features(self, packet, stats):
        return {
            'packet_size': len(packet),
            'flow_duration': stats['last_time'] - stats['start_time'],
            'packet_rate': stats['packet_count'] / (stats['last_time'] - stats['start_time']),
            'byte_rate': stats['byte_count'] / (stats['last_time'] - stats['start_time']),
            'tcp_flags': packet[TCP].flags,
            'window_size': packet[TCP].window
        }

"""
Handles running all the components of the IDS
"""
class IntrusionDetectionSystem:
    def __init__(self, interface="Wi-Fi"):
        self.interface = interface # the network interface to monitor
        self.packet_capture = PacketCapture(interface=self.interface) # a packet-capture instance
        self.detection_engine = detectionengine.DetectionEngine() # a detection-engine instance
        self.alert_system = AlertSystem() # an alert-system instance
        self.traffic_analyzer = TrafficAnalyzer()

    # Starts the IDS on the given interface
    def start(self):
        print(f"Starting IDS on interface {self.interface}")
        #self.packet_capture.start() # start the packet capture

        # Run until a keyboard interrupt is received
        while True:
            try:
                # Run the ML model on the packets captured so far
                threats, metadatas = self.detection_engine.run_model()
                for threat, metadata in zip(threats, metadatas):
                    self.alert_system.generate_alert(threat, metadata) # generate an alert for each threat
                time.sleep(3)
            except KeyboardInterrupt:
                print("Stopping IDS...")
                self.packet_capture.stop() # stop the packet capture
                break


if __name__ == "__main__":        
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    ids = IntrusionDetectionSystem()
    ids.start()
    # ids.detection_engine.train_model()
    # ids.detection_engine.test_model()