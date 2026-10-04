# Ryu Integration Snippet

This snippet demonstrates how to seamlessly integrate the `DDoSDetector` into your Ryu OpenFlow controller application. 

```python
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.lib.packet import packet, ipv4, tcp, udp
from ml.inference.detector import DDoSDetector
import time

class MLMitigationApp(app_manager.RyuApp):
    def __init__(self, *args, **kwargs):
        super(MLMitigationApp, self).__init__(*args, **kwargs)
        # Initialize ML Detector
        self.detector = DDoSDetector(
            model_path='/path/to/ddos python/best_model.joblib', 
            meta_path='/path/to/ddos python/best_model_meta.json'
        )
        self.packet_buffer = []
        self.window_size = 100 # packets per window
        
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        pkt = packet.Packet(msg.data)
        
        # 1. Extract packet info
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if not ip_pkt:
            return
            
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        
        proto = 'TCP' if tcp_pkt else ('UDP' if udp_pkt else 'OTHER')
        tcp_flags = tcp_pkt.bits if tcp_pkt else 0
        src_port = tcp_pkt.src_port if tcp_pkt else (udp_pkt.src_port if udp_pkt else 0)
        dst_port = tcp_pkt.dst_port if tcp_pkt else (udp_pkt.dst_port if udp_pkt else 0)
        
        record = {
            'src_ip': ip_pkt.src,
            'dst_ip': ip_pkt.dst,
            'src_port': src_port,
            'dst_port': dst_port,
            'proto': proto,
            'size': len(msg.data),
            'tcp_flags': tcp_flags,
            'timestamp': time.time()
        }
        
        self.packet_buffer.append(record)
        
        # 2. Window processing
        if len(self.packet_buffer) >= self.window_size:
            is_attack = self.detector.detect(self.packet_buffer)
            self.packet_buffer = [] # Reset window
            
            if is_attack:
                self.logger.warning(f"🚨 DDoS Attack Detected targeting {ip_pkt.dst}!")
                # Insert OpenFlow rule to drop packets from this source or to this destination
```
