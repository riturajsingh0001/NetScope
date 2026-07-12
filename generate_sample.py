"""
Generate a sample PCAP file with various suspicious traffic patterns
that will trigger threat detection alerts in NetScope.
"""
import struct
import time
import os
import random

# ============================================================
# PCAP File Writer
# ============================================================

class PcapWriter:
    """Writes standard PCAP files (little-endian, microsecond resolution)."""
    
    def __init__(self):
        self.packets = []
    
    def global_header(self):
        """24-byte PCAP global header."""
        return struct.pack('<IHHiIII',
            0xa1b2c3d4,  # magic number
            2,            # version major
            4,            # version minor
            0,            # timezone (GMT)
            0,            # sigfigs
            65535,        # snaplen
            1             # network (Ethernet)
        )
    
    def add_packet(self, data, ts_sec, ts_usec=0):
        """Add a raw Ethernet frame."""
        header = struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data))
        self.packets.append(header + data)
    
    def write(self, filename):
        with open(filename, 'wb') as f:
            f.write(self.global_header())
            for pkt in self.packets:
                f.write(pkt)
        print(f"Written {len(self.packets)} packets to {filename}")

# ============================================================
# Packet Builders
# ============================================================

def mac_bytes(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(':'))

def ip_bytes(ip_str):
    return bytes(int(x) for x in ip_str.split('.'))

def checksum(data):
    """Calculate IP/TCP/UDP checksum."""
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def ethernet_frame(src_mac, dst_mac, ethertype, payload):
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack('>H', ethertype) + payload

def ipv4_packet(src_ip, dst_ip, protocol, payload, ttl=64, ident=0):
    """Build IPv4 packet with correct checksum."""
    ver_ihl = 0x45
    dscp_ecn = 0
    total_len = 20 + len(payload)
    flags_frag = 0x4000  # Don't fragment
    header = struct.pack('>BBHHHBBH4s4s',
        ver_ihl, dscp_ecn, total_len,
        ident, flags_frag,
        ttl, protocol, 0,  # checksum placeholder
        ip_bytes(src_ip), ip_bytes(dst_ip)
    )
    cs = checksum(header)
    header = header[:10] + struct.pack('>H', cs) + header[12:]
    return header + payload

def tcp_packet(src_port, dst_port, flags, seq=0, ack=0, payload=b''):
    """Build TCP segment. flags: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32."""
    data_offset = 5 << 4  # 20 bytes, no options
    window = 65535
    header = struct.pack('>HHIIBBHHH',
        src_port, dst_port,
        seq, ack,
        data_offset, flags,
        window, 0, 0  # checksum placeholder, urgent
    )
    return header + payload

def udp_packet(src_port, dst_port, payload):
    length = 8 + len(payload)
    header = struct.pack('>HHHH', src_port, dst_port, length, 0)
    return header + payload

def icmp_packet(icmp_type, code, payload=b''):
    header = struct.pack('>BBH', icmp_type, code, 0)  # checksum placeholder
    data = header + b'\x00\x01\x00\x01' + payload  # id=1, seq=1
    cs = checksum(data)
    data = struct.pack('>BBH', icmp_type, code, cs) + b'\x00\x01\x00\x01' + payload
    return data

def dns_query(domain, tx_id=0x1234):
    """Build a DNS query packet."""
    # Header
    header = struct.pack('>HHHHHH', tx_id, 0x0100, 1, 0, 0, 0)  # standard query, 1 question
    # Question
    qname = b''
    for label in domain.split('.'):
        qname += bytes([len(label)]) + label.encode()
    qname += b'\x00'
    question = qname + struct.pack('>HH', 1, 1)  # Type A, Class IN
    return header + question

def arp_packet(op, sender_mac, sender_ip, target_mac, target_ip):
    """Build an ARP packet. op: 1=request, 2=reply."""
    return struct.pack('>HHBBH',
        1,      # hardware type: Ethernet
        0x0800, # protocol type: IPv4
        6,      # hardware addr length
        4,      # protocol addr length
        op
    ) + mac_bytes(sender_mac) + ip_bytes(sender_ip) + mac_bytes(target_mac) + ip_bytes(target_ip)

def http_request(method, path, host):
    return f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n".encode()

def http_basic_auth_request(path, host, creds_b64):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {creds_b64}\r\n\r\n".encode()

def ftp_command(cmd):
    return f"{cmd}\r\n".encode()

# ============================================================
# Traffic Generators
# ============================================================

SRC_MAC = 'aa:bb:cc:dd:ee:01'
DST_MAC = 'aa:bb:cc:dd:ee:02'
BROADCAST_MAC = 'ff:ff:ff:ff:ff:ff'
ATTACKER_IP = '10.0.0.50'
VICTIM_IP = '192.168.1.100'
SERVER_IP = '192.168.1.1'
EXTERNAL_IP = '203.0.113.66'
DNS_SERVER = '8.8.8.8'

def gen_normal_traffic(pcap, base_ts):
    """Generate some normal-looking traffic as baseline."""
    ts = base_ts
    
    # Normal HTTP browsing
    for i in range(15):
        payload = http_request('GET', f'/page/{i}', 'example.com')
        tcp = tcp_packet(random.randint(49152, 65535), 80, 0x18, payload=payload)  # PSH+ACK
        ip = ipv4_packet('192.168.1.10', '93.184.216.34', 6, tcp, ident=i)
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, random.randint(0, 999999))
        ts += 1
    
    # Normal DNS queries
    normal_domains = ['google.com', 'github.com', 'stackoverflow.com', 'python.org', 'wikipedia.org',
                      'youtube.com', 'reddit.com', 'amazon.com', 'twitter.com', 'linkedin.com']
    for domain in normal_domains:
        dns = dns_query(domain, tx_id=random.randint(1, 65535))
        udp = udp_packet(random.randint(49152, 65535), 53, dns)
        ip = ipv4_packet('192.168.1.10', DNS_SERVER, 17, udp, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, random.randint(0, 999999))
        ts += 1
    
    # Normal ICMP ping
    for i in range(5):
        payload = b'\x08' * 32  # 32 bytes of padding (normal ping)
        icmp = icmp_packet(8, 0, payload)
        ip = ipv4_packet('192.168.1.10', '8.8.8.8', 1, icmp, ident=i)
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, random.randint(0, 999999))
        ts += 1
    
    return ts

def gen_port_scan(pcap, base_ts):
    """Generate port scanning traffic — triggers PORT SCANNING alert."""
    ts = base_ts
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 
             1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9090]
    
    for port in ports:
        tcp = tcp_packet(random.randint(49152, 65535), port, 0x02)  # SYN only
        ip = ipv4_packet(ATTACKER_IP, VICTIM_IP, 6, tcp, ttl=128, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, random.randint(0, 999999))
        ts += 0  # rapid scanning, same second
    
    print(f"  [+] Port scan: {len(ports)} ports from {ATTACKER_IP} -> {VICTIM_IP}")
    return ts + 2

def gen_syn_flood(pcap, base_ts):
    """Generate SYN flood traffic — triggers SYN FLOOD alert."""
    ts = base_ts
    
    for i in range(80):
        src_port = random.randint(1024, 65535)
        tcp = tcp_packet(src_port, 80, 0x02, seq=random.randint(0, 0xFFFFFFFF))  # SYN
        ip = ipv4_packet(ATTACKER_IP, SERVER_IP, 6, tcp, ttl=64, ident=i)
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, i * 10000)
    
    print(f"  [+] SYN flood: 80 SYN packets from {ATTACKER_IP} -> {SERVER_IP}:80")
    return ts + 3

def gen_dns_tunneling(pcap, base_ts):
    """Generate DNS tunneling traffic — triggers DNS TUNNELING alert."""
    ts = base_ts
    
    # Long encoded subdomain queries (simulating data exfiltration via DNS)
    for i in range(30):
        # Generate a long random subdomain (base64-like encoded data)
        encoded = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=55))
        domain = f"{encoded}.data.evil-c2-server.com"
        dns = dns_query(domain, tx_id=random.randint(1, 65535))
        udp = udp_packet(random.randint(49152, 65535), 53, dns)
        ip = ipv4_packet('192.168.1.10', DNS_SERVER, 17, udp, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, i * 30000)
    
    print(f"  [+] DNS tunneling: 30 long-domain queries from 192.168.1.10")
    return ts + 2

def gen_suspicious_ports(pcap, base_ts):
    """Generate traffic on suspicious ports — triggers SUSPICIOUS PORT alert."""
    ts = base_ts
    suspicious = [4444, 5555, 1337, 31337, 6667, 12345]
    
    for port in suspicious:
        # Outbound connection to suspicious port
        payload = b'PAYLOAD_DATA_EXFIL_' + str(port).encode()
        tcp = tcp_packet(random.randint(49152, 65535), port, 0x18, payload=payload)  # PSH+ACK
        ip = ipv4_packet('192.168.1.10', EXTERNAL_IP, 6, tcp, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, random.randint(0, 999999))
        
        # Also add a reverse connection (bind shell on 4444)
        tcp2 = tcp_packet(port, random.randint(49152, 65535), 0x18, payload=b'shell> whoami\n')
        ip2 = ipv4_packet(EXTERNAL_IP, '192.168.1.10', 6, tcp2, ident=random.randint(1, 65535))
        frame2 = ethernet_frame(DST_MAC, SRC_MAC, 0x0800, ip2)
        pcap.add_packet(frame2, ts, random.randint(0, 999999))
        ts += 1
    
    print(f"  [+] Suspicious ports: traffic on {suspicious}")
    return ts + 1

def gen_arp_spoofing(pcap, base_ts):
    """Generate ARP spoofing traffic — triggers ARP SPOOFING alert."""
    ts = base_ts
    
    # Legitimate ARP: 192.168.1.1 -> aa:bb:cc:dd:ee:02
    arp1 = arp_packet(2, 'aa:bb:cc:dd:ee:02', '192.168.1.1', SRC_MAC, '192.168.1.10')
    frame1 = ethernet_frame('aa:bb:cc:dd:ee:02', SRC_MAC, 0x0806, arp1)
    pcap.add_packet(frame1, ts, 0)
    
    # Spoofed ARP: Same IP 192.168.1.1 but DIFFERENT MAC (attacker's MAC)
    arp2 = arp_packet(2, 'de:ad:be:ef:00:01', '192.168.1.1', SRC_MAC, '192.168.1.10')
    frame2 = ethernet_frame('de:ad:be:ef:00:01', SRC_MAC, 0x0806, arp2)
    pcap.add_packet(frame2, ts + 1, 0)
    
    # Another spoofed reply with yet another MAC
    arp3 = arp_packet(2, 'de:ad:be:ef:00:02', '192.168.1.1', SRC_MAC, '192.168.1.10')
    frame3 = ethernet_frame('de:ad:be:ef:00:02', SRC_MAC, 0x0806, arp3)
    pcap.add_packet(frame3, ts + 2, 0)
    
    print(f"  [+] ARP spoofing: 192.168.1.1 mapped to 3 different MACs")
    return ts + 3

def gen_brute_force(pcap, base_ts):
    """Generate brute force traffic — triggers BRUTE FORCE alert."""
    ts = base_ts
    
    # 30 rapid SSH connection attempts
    for i in range(30):
        tcp = tcp_packet(random.randint(49152, 65535), 22, 0x02)  # SYN to SSH
        ip = ipv4_packet(ATTACKER_IP, VICTIM_IP, 6, tcp, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, i * 30000)
    
    # 25 rapid RDP connection attempts
    for i in range(25):
        tcp = tcp_packet(random.randint(49152, 65535), 3389, 0x02)  # SYN to RDP
        ip = ipv4_packet(ATTACKER_IP, '192.168.1.50', 6, tcp, ident=random.randint(1, 65535))
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts + 1, i * 40000)
    
    print(f"  [+] Brute force: 30 SSH + 25 RDP attempts from {ATTACKER_IP}")
    return ts + 3

def gen_icmp_tunneling(pcap, base_ts):
    """Generate ICMP tunneling traffic — triggers ICMP TUNNELING alert."""
    ts = base_ts
    
    for i in range(60):
        # Large ICMP payload (data hidden in ping)
        hidden_data = bytes(random.getrandbits(8) for _ in range(200))  # 200 bytes (way over 64)
        icmp = icmp_packet(8, 0, hidden_data)
        ip = ipv4_packet('192.168.1.10', EXTERNAL_IP, 1, icmp, ident=i)
        frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
        pcap.add_packet(frame, ts, i * 15000)
    
    print(f"  [+] ICMP tunneling: 60 oversized ICMP packets to {EXTERNAL_IP}")
    return ts + 2

def gen_cleartext_creds(pcap, base_ts):
    """Generate cleartext credential traffic — triggers CLEARTEXT CREDENTIALS alert."""
    ts = base_ts
    
    # HTTP Basic Auth
    payload = http_basic_auth_request('/admin', 'internal-server.local', 'YWRtaW46cGFzc3dvcmQxMjM=')
    tcp = tcp_packet(random.randint(49152, 65535), 80, 0x18, payload=payload)
    ip = ipv4_packet('192.168.1.10', '192.168.1.200', 6, tcp, ident=random.randint(1, 65535))
    frame = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip)
    pcap.add_packet(frame, ts, 0)
    
    # FTP USER/PASS
    ftp_user = ftp_command('USER admin')
    tcp_ftp1 = tcp_packet(random.randint(49152, 65535), 21, 0x18, payload=ftp_user)
    ip_ftp1 = ipv4_packet('192.168.1.10', '192.168.1.200', 6, tcp_ftp1, ident=random.randint(1, 65535))
    frame_ftp1 = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip_ftp1)
    pcap.add_packet(frame_ftp1, ts + 1, 0)
    
    ftp_pass = ftp_command('PASS supersecret123')
    tcp_ftp2 = tcp_packet(random.randint(49152, 65535), 21, 0x18, payload=ftp_pass)
    ip_ftp2 = ipv4_packet('192.168.1.10', '192.168.1.200', 6, tcp_ftp2, ident=random.randint(1, 65535))
    frame_ftp2 = ethernet_frame(SRC_MAC, DST_MAC, 0x0800, ip_ftp2)
    pcap.add_packet(frame_ftp2, ts + 2, 0)
    
    print(f"  [+] Cleartext credentials: HTTP Basic Auth + FTP USER/PASS")
    return ts + 3

# ============================================================
# Main
# ============================================================

def main():
    pcap = PcapWriter()
    base_ts = int(time.time()) - 300  # Start 5 minutes ago
    
    print("Generating suspicious PCAP file...")
    print("=" * 50)
    
    ts = gen_normal_traffic(pcap, base_ts)
    ts = gen_port_scan(pcap, ts)
    ts = gen_syn_flood(pcap, ts)
    ts = gen_dns_tunneling(pcap, ts)
    ts = gen_suspicious_ports(pcap, ts)
    ts = gen_arp_spoofing(pcap, ts)
    ts = gen_brute_force(pcap, ts)
    ts = gen_icmp_tunneling(pcap, ts)
    ts = gen_cleartext_creds(pcap, ts)
    
    # Add some more normal traffic at the end
    gen_normal_traffic(pcap, ts)
    
    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sample_suspicious_traffic.pcap')
    pcap.write(output_path)
    
    print("=" * 50)
    print(f"Output: {output_path}")
    print(f"Total packets: {len(pcap.packets)}")
    print("\nExpected alerts:")
    print("  🔴 CRITICAL: SYN Flood, ARP Spoofing")
    print("  🟠 HIGH:     DNS Tunneling, Suspicious Ports, Brute Force, Cleartext Credentials")
    print("  🟡 MEDIUM:   Port Scanning, ICMP Tunneling")

if __name__ == '__main__':
    main()
