#!/usr/bin/env python3
"""
Generate Zeek logs designed to trigger EACH detector specifically.
Tests all 11 jimnettd detectors with targeted patterns.

Detectors to test:
1. beaconing - periodic outbound connections
2. scanning - port scanning attempts
3. dns_tunnel - high-entropy DNS queries
4. data_exfil - large outbound transfers
5. brute_force - rapid login attempts
6. lateral_movement - internal admin port access
7. ddos - many connections from multiple sources
8. crypto_mining - unusual protocol signatures (TBD)
9. protocol_anomaly - unexpected port/protocol combinations
10. icmp_tunneling - ICMP used for data transfer (TBD)
11. suspicious_protocol - malformed packets/protocol violations (TBD)
"""

import json
from datetime import datetime, timedelta
import random

def generate_detector_specific_logs():
    """Generate logs designed to trigger each detector."""
    
    conn_lines = []
    dns_lines = []
    base_time = datetime.utcnow()
    
    print("Generating detector-specific test patterns...")
    
    # ============================================================================
    # DETECTOR 1: BEACONING - Periodic outbound connections
    # ============================================================================
    print("  1. Beaconing (periodic outbound)")
    for i in range(50):
        ts = (base_time + timedelta(seconds=i * 30)).timestamp()
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"beaconing_{i}",
            "id.orig_h": "192.168.1.100",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "203.0.113.50",  # External C2
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "ssl",
            "duration": 2.5,
            "orig_bytes": 256,
            "resp_bytes": 512,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 5,
            "orig_ip_bytes": 300,
            "resp_pkts": 5,
            "resp_ip_bytes": 600,
        }))
    
    # ============================================================================
    # DETECTOR 2: SCANNING - Port scanning attempts
    # ============================================================================
    print("  2. Port Scanning")
    ports_to_scan = [22, 23, 80, 443, 445, 3306, 5432, 8080, 8443, 3389]
    for j, port in enumerate(ports_to_scan):
        for k in range(10):
            ts = (base_time + timedelta(seconds=j * 0.5 + k * 0.05)).timestamp()
            target_octet = k % 256
            conn_lines.append(json.dumps({
                "ts": ts,
                "uid": f"scan_{j}_{k}",
                "id.orig_h": "192.168.1.200",
                "id.orig_p": random.randint(49152, 65535),
                "id.resp_h": f"10.0.0.{target_octet}",
                "id.resp_p": port,
                "proto": "tcp",
                "service": "-",
                "duration": 0.5,
                "orig_bytes": 0,
                "resp_bytes": 0,
                "conn_state": "S0",  # Rejected
                "missed_bytes": 0,
                "history": "S",
                "orig_pkts": 1,
                "orig_ip_bytes": 40,
                "resp_pkts": 0,
                "resp_ip_bytes": 0,
            }))
    
    # ============================================================================
    # DETECTOR 3: DNS TUNNELING - High-entropy DNS queries
    # ============================================================================
    print("  3. DNS Tunneling")
    for i in range(1200):
        ts = (base_time + timedelta(milliseconds=i * 40)).timestamp()
        entropy_domain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=50))
        dns_lines.append(json.dumps({
            "ts": ts,
            "uid": f"dns_tunnel_{i}",
            "id.orig_h": "192.168.1.101",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "8.8.8.8",
            "id.resp_p": 53,
            "proto": "udp",
            "trans_id": random.randint(1000, 9999),
            "query": f"{entropy_domain}.tunnel.internal",
            "qclass": 1,
            "qtype": 1,
            "rcode": 3,  # NXDOMAIN
            "AA": False,
            "TC": False,
            "RD": True,
            "RA": True,
            "Z": False,
            "answers": [],
            "TTLs": [],
            "rejected": False,
        }))
    
    # ============================================================================
    # DETECTOR 4: DATA EXFILTRATION - Large outbound transfers
    # ============================================================================
    print("  4. Data Exfiltration")
    for i in range(5):
        ts = (base_time + timedelta(hours=i)).timestamp()
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"exfil_{i}",
            "id.orig_h": "192.168.1.150",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "1.1.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "ssl",
            "duration": 600,  # 10 minute connection
            "orig_bytes": 5000000,  # 5GB outbound
            "resp_bytes": 50000,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 5000,
            "orig_ip_bytes": 5000200,
            "resp_pkts": 200,
            "resp_ip_bytes": 100000,
        }))
    
    # ============================================================================
    # DETECTOR 5: BRUTE FORCE - Rapid authentication attempts
    # ============================================================================
    print("  5. Brute Force Attempts")
    for i in range(100):
        ts = (base_time + timedelta(seconds=i * 2)).timestamp()
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"bruteforce_{i}",
            "id.orig_h": "192.168.1.50",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "192.168.1.1",  # Likely router/server
            "id.resp_p": 22,  # SSH
            "proto": "tcp",
            "service": "ssh",
            "duration": 3.0,
            "orig_bytes": 512,
            "resp_bytes": 256,
            "conn_state": "SF",  # Some might fail
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 15,
            "orig_ip_bytes": 700,
            "resp_pkts": 10,
            "resp_ip_bytes": 500,
        }))
    
    # ============================================================================
    # DETECTOR 6: LATERAL MOVEMENT - Internal admin port access
    # ============================================================================
    print("  6. Lateral Movement")
    admin_ports = [445, 3389, 5985, 22]  # SMB, RDP, WinRM, SSH
    for i in range(40):
        ts = (base_time + timedelta(seconds=i * 5)).timestamp()
        src_octet = 100 + (i % 50)
        admin_port = random.choice(admin_ports)
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"lateral_{i}",
            "id.orig_h": "192.168.1.50",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": f"192.168.1.{src_octet}",
            "id.resp_p": admin_port,
            "proto": "tcp",
            "service": "smb" if admin_port == 445 else "ssh",
            "duration": 30,
            "orig_bytes": 2000,
            "resp_bytes": 5000,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 30,
            "orig_ip_bytes": 3000,
            "resp_pkts": 40,
            "resp_ip_bytes": 8000,
        }))
    
    # ============================================================================
    # DETECTOR 7: DDoS - Many connections from multiple sources
    # ============================================================================
    print("  7. DDoS Attack")
    for i in range(300):
        ts = (base_time + timedelta(milliseconds=i * 20)).timestamp()
        src_octet = i % 256
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"ddos_{i}",
            "id.orig_h": f"203.0.113.{src_octet}",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "10.0.0.50",  # Target
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "duration": 0.2,
            "orig_bytes": 100,
            "resp_bytes": 0,
            "conn_state": "S0",  # SYN flood
            "missed_bytes": 0,
            "history": "S",
            "orig_pkts": 1,
            "orig_ip_bytes": 40,
            "resp_pkts": 0,
            "resp_ip_bytes": 0,
        }))
    
    # ============================================================================
    # DETECTOR 8: CRYPTO MINING - Unusual outbound to mining pools
    # ============================================================================
    print("  8. Crypto Mining")
    mining_pools = ["stratum.mining.pool", "monero.miner.host"]
    for i in range(30):
        ts = (base_time + timedelta(seconds=i * 2)).timestamp()
        pool = random.choice(mining_pools)
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"crypto_{i}",
            "id.orig_h": "192.168.1.75",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "198.51.100.100",  # Mining pool IP
            "id.resp_p": 3333,  # Mining port
            "proto": "tcp",
            "service": "unknown",
            "duration": 3600,  # Long-lived connection
            "orig_bytes": 50000,
            "resp_bytes": 100000,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 1000,
            "orig_ip_bytes": 100000,
            "resp_pkts": 1000,
            "resp_ip_bytes": 200000,
        }))
    
    # ============================================================================
    # DETECTOR 9: PROTOCOL ANOMALY - Unusual port/protocol combinations
    # ============================================================================
    print("  9. Protocol Anomaly")
    anomalous = [
        (53, "tcp", "DNS over TCP suspicious"),
        (443, 8080, "HTTPS on unexpected port"),
        (80, 22, "SSH on HTTP port"),
    ]
    for i in range(20):
        ts = (base_time + timedelta(seconds=i * 10)).timestamp()
        proto = random.choice(["tcp", "udp"])
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"anomaly_{i}",
            "id.orig_h": "192.168.1.99",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": "10.0.0.75",
            "id.resp_p": 53,  # DNS port
            "proto": proto,
            "service": "anomalous",
            "duration": 5,
            "orig_bytes": 1000,
            "resp_bytes": 2000,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "ShAdDaFf",
            "orig_pkts": 20,
            "orig_ip_bytes": 1500,
            "resp_pkts": 20,
            "resp_ip_bytes": 3000,
        }))
    
    # ============================================================================
    # DETECTOR 10: ICMP TUNNELING - ICMP used for data transfer
    # ============================================================================
    print("  10. ICMP Tunneling")
    for i in range(50):
        ts = (base_time + timedelta(milliseconds=i * 100)).timestamp()
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"icmp_{i}",
            "id.orig_h": "192.168.1.88",
            "id.orig_p": 0,  # ICMP
            "id.resp_h": "8.8.8.8",
            "id.resp_p": 0,
            "proto": "icmp",
            "service": "-",
            "duration": 1,
            "orig_bytes": 1000,  # Unusual: ICMP with data
            "resp_bytes": 1000,
            "conn_state": "OTH",
            "missed_bytes": 0,
            "history": "D",
            "orig_pkts": 50,
            "orig_ip_bytes": 2000,
            "resp_pkts": 50,
            "resp_ip_bytes": 2000,
        }))
    
    # ============================================================================
    # DETECTOR 11: SUSPICIOUS PROTOCOL - Add some normal traffic as control
    # ============================================================================
    print("  11. Normal Traffic (Control)")
    for i in range(200):
        ts = (base_time + timedelta(seconds=random.randint(0, 3600))).timestamp()
        conn_lines.append(json.dumps({
            "ts": ts,
            "uid": f"normal_{i}",
            "id.orig_h": f"192.168.1.{100 + (i % 50)}",
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": random.choice(["8.8.8.8", "1.1.1.1", "208.67.222.222"]),
            "id.resp_p": 53,
            "proto": "udp",
            "service": "dns",
            "duration": 0.5,
            "orig_bytes": 64,
            "resp_bytes": 128,
            "conn_state": "SF",
            "missed_bytes": 0,
            "history": "Dd",
            "orig_pkts": 1,
            "orig_ip_bytes": 100,
            "resp_pkts": 1,
            "resp_ip_bytes": 200,
        }))
    
    return conn_lines, dns_lines

if __name__ == '__main__':
    conn_lines, dns_lines = generate_detector_specific_logs()
    
    output_dir = 'd:\\ProjectZeta11\\aegis-forge\\test_logs_all_detectors'
    
    import os
    os.makedirs(output_dir, exist_ok=True)
    
    with open(f'{output_dir}\\conn.log', 'w') as f:
        for line in conn_lines:
            f.write(line + '\n')
    
    with open(f'{output_dir}\\dns.log', 'w') as f:
        for line in dns_lines:
            f.write(line + '\n')
    
    print(f"\nGenerated {len(conn_lines)} conn.log entries")
    print(f"Generated {len(dns_lines)} dns.log entries")
    print(f"Saved to {output_dir}")
