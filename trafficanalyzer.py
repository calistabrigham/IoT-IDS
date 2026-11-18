from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP
import math, numpy

class TrafficAnalyzer:
    def __init__(self):
        self.connections = defaultdict(list)
        self.flow_stats = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'start_time': None,
            'last_time': None
        })

    def extract_features_from_window(self, window):
        packet_sizes = [len(p) for p in window]
        total_size = sum(packet_sizes)
        min_size = min(packet_sizes)
        max_size = max(packet_sizes)
        average_size = numpy.average(packet_sizes)
        stdev_size = numpy.std(packet_sizes)
        variance_size = numpy.var(packet_sizes)
        total_packets = len(window)

        packet_times = [p.time for p in window if hasattr(p, "time")]
        window_interval = max(max(packet_times) - min(packet_times), 0.001)

        packet_rate = total_packets / window_interval

        syn_count, ack_count, fin_count, rst_count, tcp_count, udp_count, \
        icmp_count, http_count, https_count, dns_count, ssh_count = \
        0,0,0,0,0,0,0,0,0,0,0
        header_lengths = []

        for p in window:
            if IP in p:
                if hasattr(p[IP], "ihl"):
                    header_lengths.append(p[IP].ihl * 4)
                else:
                    header_lengths.append(20)

            if TCP in p:
                tcp_count += 1
                flags = p[TCP].flags
                if flags & 0x01: fin_count += 1
                if flags & 0x02: syn_count += 1
                if flags & 0x04: rst_count += 1
                if flags & 0x10: ack_count += 1
                if p[TCP].sport == 80 or p[TCP].dport == 80:
                    http_count += 1
                if p[TCP].sport == 443 or p[TCP].dport == 443:
                                    https_count += 1
                if p[TCP].sport == 22 or p[TCP].dport == 22:
                                    ssh_count += 1
            elif UDP in p:
                  udp_count += 1
                  if p[UDP].sport == 53 or p[UDP].dport == 53:
                        dns_count +=1
            elif IP in p and p[IP].proto == 1:
                  icmp_count += 1

        average_header_length = 0
        if header_lengths:
            average_header_length = numpy.average(header_lengths) \

        protocol_type = 6 if tcp_count > udp_count else 17
        
        return {
              "Header_Length": average_header_length,
              "Protocol Type": protocol_type,
              "Rate": packet_rate,
              "fin_flag_number": fin_count / total_packets,
              "syn_flag_number": syn_count / total_packets,
              "rst_flag_number": rst_count / total_packets,
              "psh_flag_number": 0,
              "ack_flag_number": ack_count / total_packets,
              "ece_flag_number": 0,
              "cwr_flag_number": 0,
              "ack_count": ack_count,
              "syn_count": syn_count,
              "fin_count": fin_count,
              "rst_count": rst_count,
              "HTTP": http_count,
              "HTTPS": https_count,
              "DNS": dns_count,
              "Telnet": 0,
              "SMTP": 0,
              "SSH": ssh_count,
              "IRC": 0,
              "TCP": tcp_count,
              "UDP": udp_count,
              "DHCP": 0,
              "ARP": 0,
              "ICMP": icmp_count,
              "IPv": total_packets,
              "LLC": 0,
              "Tot sum": total_size,
              "Min": min_size,
              "Max": max_size,
              "AVG": average_size,
              "Std": stdev_size,
              "Tot size": average_size,
              "IAT": window_interval / total_packets,
              "Number": total_packets,
              "Variance": variance_size
        }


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
        return """{
            "Header_Length": len(packet.payload) if hasattr(packet, 'payload') else 0,
            "Protocol Type": ,
            "Rate": ,
            
            'fin_flag_number': packet[TCP].flags & 0x01,
            'syn_flag_number': packet[TCP].flags & 0x02,
            'rst_flag_number': packet[TCP].flags & 0x04,
            'psh_flag_number': packet[TCP].flags & 0x08,
            'ack_flag_number': packet[TCP].flags & 0x10,
            "ece_flag_number": ,
            "cwr_flag_number": ,

            "ack_count": packet[TCP],
            "syn_count": ,
            "fin_count": ,
            "rst_count": ,

            "HTTP": ,
            "HTTPS": ,
            "DNS": ,
            "Telnet": ,
            "SMTP": ,
            "SSH": ,
            "IRC": ,
            "TCP": 1 if TCP in packet else 0,
            "UDP": 1 if UDP in packet else 0,
            "DHCP": ,
            "ARP": ,
            "ICMP": ,
            "IPv": ,
            "LLC": ,

            "Tot sum": packet_size,
            'Min': packet_size,
            'Max': packet_size,
            'AVG': packet_size,
            "Std": ,
            'Tot size': packet_size,
            "IAT": ,
            "Number": ,
            "Variance": ,

            'packet_size': packet_size,
            'flow_duration': dt,
            'packet_rate': stats['packet_count'] / dt if dt > 0 else 0,
            'byte_rate': stats['byte_count'] / dt if dt > 0 else 0,
            'tcp_flags': packet[TCP].flags,
            'window_size': packet[TCP].window,            
        }
        """