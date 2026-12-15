import json
import logging
from datetime import datetime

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