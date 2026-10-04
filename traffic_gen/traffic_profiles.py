import random

def get_random_ip(fixed_prefix=False):
    if fixed_prefix:
        return f"192.168.1.{random.randint(1, 255)}"
    return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"

def generate_window(profile, num_packets):
    records = []
    # Hard mode: overlap distributions heavily
    
    if profile == 'benign':
        num_flows = max(1, num_packets // 10)
        flows = [(get_random_ip(), "10.0.0.1") for _ in range(num_flows)]
        for _ in range(num_packets):
            src, dst = random.choice(flows)
            is_syn = random.random() < 0.1
            tcp_flags = 0x02 if is_syn else 0x10
            size = random.randint(64, 1500)
            records.append({'src_ip': src, 'dst_ip': dst, 'src_port': random.randint(1024, 65535), 'dst_port': 80, 'proto': 'TCP', 'size': size, 'tcp_flags': tcp_flags, 'timestamp': 1})
            if random.random() < 0.8:
                records.append({'src_ip': dst, 'dst_ip': src, 'src_port': 80, 'dst_port': random.randint(1024, 65535), 'proto': 'TCP', 'size': size, 'tcp_flags': 0x10, 'timestamp': 2})
                
    elif profile == 'flash_crowd':
        num_flows = max(1, num_packets // 2) 
        flows = [(get_random_ip(), "10.0.0.1") for _ in range(num_flows)]
        for _ in range(num_packets):
            src, dst = random.choice(flows)
            # High SYN ratio for flash crowd (overlaps with SYN flood)
            is_syn = random.random() < 0.5
            tcp_flags = 0x02 if is_syn else 0x10
            # Packet sizes can vary, let's keep them small to overlap with floods
            size = random.randint(64, 200)
            records.append({'src_ip': src, 'dst_ip': dst, 'src_port': random.randint(1024, 65535), 'dst_port': 80, 'proto': 'TCP', 'size': size, 'tcp_flags': tcp_flags, 'timestamp': 1})
            # High asymmetric ratio for flash crowd (server dropping packets due to load)
            if random.random() < 0.3:
                 records.append({'src_ip': dst, 'dst_ip': src, 'src_port': 80, 'dst_port': random.randint(1024, 65535), 'proto': 'TCP', 'size': size, 'tcp_flags': 0x10, 'timestamp': 2})
                 
    elif profile == 'syn_flood':
        num_flows = max(1, num_packets)
        for _ in range(num_packets):
            src = get_random_ip()
            dst = "10.0.0.1"
            # Limit SYN ratio so it's not 1.0 (some tools send mixed packets)
            is_syn = random.random() < 0.6
            tcp_flags = 0x02 if is_syn else 0x10
            size = random.randint(64, 150)
            records.append({'src_ip': src, 'dst_ip': dst, 'src_port': random.randint(1024, 65535), 'dst_port': 80, 'proto': 'TCP', 'size': size, 'tcp_flags': tcp_flags, 'timestamp': 1})
            # Add fake symmetric traffic (spoofed IP might accidentally match, or attacker intercepts)
            # To lower asymmetric flow ratio and confuse classifier
            if random.random() < 0.4:
                 records.append({'src_ip': dst, 'dst_ip': src, 'src_port': 80, 'dst_port': random.randint(1024, 65535), 'proto': 'TCP', 'size': size, 'tcp_flags': 0x12, 'timestamp': 2})
                 
    elif profile == 'udp_flood':
        for _ in range(num_packets):
            # Same IP entropy as benign/flash crowd
            src = get_random_ip()
            dst = "10.0.0.1"
            # Random size to overlap with benign byte count
            size = random.randint(64, 1500)
            records.append({'src_ip': src, 'dst_ip': dst, 'src_port': random.randint(1024, 65535), 'dst_port': 53, 'proto': 'UDP', 'size': size, 'tcp_flags': 0, 'timestamp': 1})
            # Simulate a few UDP replies so it's not 100% asymmetric
            if random.random() < 0.5:
                records.append({'src_ip': dst, 'dst_ip': src, 'src_port': 53, 'dst_port': random.randint(1024, 65535), 'proto': 'UDP', 'size': 64, 'tcp_flags': 0, 'timestamp': 2})

    elif profile == 'slowloris':
        num_flows = max(1, num_packets)
        for _ in range(num_packets):
            src = get_random_ip()
            dst = "10.0.0.1"
            records.append({'src_ip': src, 'dst_ip': dst, 'src_port': random.randint(1024, 65535), 'dst_port': 80, 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x10, 'timestamp': 1})
            if random.random() < 0.7:
                records.append({'src_ip': dst, 'dst_ip': src, 'src_port': 80, 'dst_port': random.randint(1024, 65535), 'proto': 'TCP', 'size': 100, 'tcp_flags': 0x10, 'timestamp': 2})
            
    return records
