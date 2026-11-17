from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP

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
        dt = stats['last_time'] - stats['start_time']
        packet_size = len(packet)
        return {
            'packet_size': packet_size,
            'flow_duration': dt,
            'packet_rate': stats['packet_count'] / dt if dt > 0 else 0,
            'byte_rate': stats['byte_count'] / dt if dt > 0 else 0,
            'tcp_flags': packet[TCP].flags,
            'window_size': packet[TCP].window,
            'syn_flag_number': packet[TCP].flags & 0x02,
            'fin_flag_number': packet[TCP].flags & 0x01,
            'rst_flag_number': packet[TCP].flags & 0x04,
            'psh_flag_number': packet[TCP].flags & 0x08,
            'ack_flag_number': packet[TCP].flags & 0x10,
            'Tot size': packet_size,
            'AVG': packet_size,
            'Min': packet_size,
            'Max': packet_size,
            "TCP": 1 if TCP in packet else 0,
            "UDP": 1 if UDP in packet else 0,
            "Header_Length": len(packet.payload) if hasattr(packet, 'payload') else 0,
        }