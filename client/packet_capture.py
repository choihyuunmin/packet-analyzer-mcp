"""tcpdump를 사용한 패킷 캡처"""
import subprocess
import json
import os
import signal
import threading
from typing import Dict, Any, List, Optional
from datetime import datetime
from scapy.all import rdpcap, IP, TCP, UDP, ICMP
from scapy.packet import Packet


class PacketCapture:
    """패킷 캡처 클래스"""
    
    def __init__(self, client_id: str):
        self.client_id = client_id
        self.process: Optional[subprocess.Popen] = None
        self.capture_thread: Optional[threading.Thread] = None
        self.is_capturing = False
        self.captured_file: Optional[str] = None
    
    def start_capture(
        self,
        interface: str = "any",
        filter_expr: str = "",
        duration: Optional[int] = None,
        packet_count: Optional[int] = None,
        output_file: Optional[str] = None
    ) -> Dict[str, Any]:
        """패킷 캡처 시작"""
        if self.is_capturing:
            return {
                "status": "error",
                "message": "이미 캡처가 진행 중입니다."
            }
        
        # 출력 파일 설정
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"capture_{self.client_id}_{timestamp}.pcap"
        
        self.captured_file = output_file
        
        # tcpdump 명령어 구성
        cmd = ["sudo", "tcpdump", "-i", interface, "-w", output_file]
        
        if filter_expr:
            cmd.extend([filter_expr])
        
        if packet_count:
            cmd.extend(["-c", str(packet_count)])
        
        try:
            # tcpdump 실행
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            self.is_capturing = True
            
            # 지정된 시간 후 자동 중지
            if duration:
                def auto_stop():
                    import time
                    time.sleep(duration)
                    self.stop_capture()
                
                self.capture_thread = threading.Thread(target=auto_stop, daemon=True)
                self.capture_thread.start()
            
            return {
                "status": "started",
                "interface": interface,
                "filter": filter_expr,
                "duration": duration,
                "output_file": output_file,
                "pid": self.process.pid
            }
        
        except Exception as e:
            self.is_capturing = False
            return {
                "status": "error",
                "message": f"캡처 시작 실패: {str(e)}"
            }
    
    def stop_capture(self) -> Dict[str, Any]:
        """패킷 캡처 중지"""
        if not self.is_capturing:
            return {
                "status": "error",
                "message": "진행 중인 캡처가 없습니다."
            }
        
        try:
            if self.process:
                # SIGINT 전송 (Ctrl+C)
                self.process.send_signal(signal.SIGINT)
                self.process.wait(timeout=5)
            
            self.is_capturing = False
            
            return {
                "status": "stopped",
                "output_file": self.captured_file
            }
        
        except Exception as e:
            return {
                "status": "error",
                "message": f"캡처 중지 실패: {str(e)}"
            }
    
    def get_status(self) -> Dict[str, Any]:
        """캡처 상태 조회"""
        return {
            "is_capturing": self.is_capturing,
            "output_file": self.captured_file,
            "pid": self.process.pid if self.process else None
        }
    
    def parse_pcap_file(self, pcap_file: str) -> List[Dict[str, Any]]:
        """pcap 파일 파싱"""
        try:
            packets = rdpcap(pcap_file)
            parsed_packets = []
            
            for pkt in packets:
                parsed_pkt = self.parse_packet(pkt)
                if parsed_pkt:
                    parsed_packets.append(parsed_pkt)
            
            return parsed_packets
        
        except Exception as e:
            print(f"pcap 파일 파싱 에러: {e}")
            return []
    
    def parse_packet(self, pkt: Packet) -> Optional[Dict[str, Any]]:
        """개별 패킷 파싱"""
        try:
            packet_data = {
                "timestamp": datetime.fromtimestamp(float(pkt.time)),
                "client_id": self.client_id,
                "packet_size": len(pkt),
                "raw_data": {}
            }
            
            # IP 계층
            if IP in pkt:
                ip_layer = pkt[IP]
                packet_data["source_ip"] = ip_layer.src
                packet_data["dest_ip"] = ip_layer.dst
                packet_data["protocol"] = ip_layer.proto
                packet_data["raw_data"]["ip"] = {
                    "version": ip_layer.version,
                    "ttl": ip_layer.ttl,
                    "id": ip_layer.id
                }
                
                # TCP
                if TCP in pkt:
                    tcp_layer = pkt[TCP]
                    packet_data["protocol"] = "TCP"
                    packet_data["source_port"] = tcp_layer.sport
                    packet_data["dest_port"] = tcp_layer.dport
                    packet_data["flags"] = self._get_tcp_flags(tcp_layer.flags)
                    packet_data["raw_data"]["tcp"] = {
                        "seq": tcp_layer.seq,
                        "ack": tcp_layer.ack,
                        "window": tcp_layer.window
                    }
                
                # UDP
                elif UDP in pkt:
                    udp_layer = pkt[UDP]
                    packet_data["protocol"] = "UDP"
                    packet_data["source_port"] = udp_layer.sport
                    packet_data["dest_port"] = udp_layer.dport
                    packet_data["raw_data"]["udp"] = {
                        "length": udp_layer.len
                    }
                
                # ICMP
                elif ICMP in pkt:
                    icmp_layer = pkt[ICMP]
                    packet_data["protocol"] = "ICMP"
                    packet_data["raw_data"]["icmp"] = {
                        "type": icmp_layer.type,
                        "code": icmp_layer.code
                    }
                
                # Payload
                if pkt.haslayer("Raw"):
                    payload = bytes(pkt["Raw"].load)
                    # 바이너리 데이터를 안전하게 처리
                    try:
                        packet_data["payload"] = payload.decode("utf-8", errors="ignore")[:500]
                    except:
                        packet_data["payload"] = payload.hex()[:500]
            
            return packet_data
        
        except Exception as e:
            print(f"패킷 파싱 에러: {e}")
            return None
    
    def _get_tcp_flags(self, flags: int) -> str:
        """TCP 플래그 문자열 변환"""
        flag_str = ""
        if flags & 0x01:  # FIN
            flag_str += "F"
        if flags & 0x02:  # SYN
            flag_str += "S"
        if flags & 0x04:  # RST
            flag_str += "R"
        if flags & 0x08:  # PSH
            flag_str += "P"
        if flags & 0x10:  # ACK
            flag_str += "A"
        if flags & 0x20:  # URG
            flag_str += "U"
        return flag_str
    
    def capture_and_parse(
        self,
        interface: str = "any",
        filter_expr: str = "",
        packet_count: int = 100
    ) -> List[Dict[str, Any]]:
        """패킷 캡처 및 즉시 파싱"""
        import tempfile
        
        # 임시 파일 생성
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
            tmp_file = tmp.name
        
        try:
            # 캡처 시작
            result = self.start_capture(
                interface=interface,
                filter_expr=filter_expr,
                packet_count=packet_count,
                output_file=tmp_file
            )
            
            if result["status"] != "started":
                return []
            
            # 캡처 완료 대기
            if self.process:
                self.process.wait()
            
            self.is_capturing = False
            
            # 파싱
            packets = self.parse_pcap_file(tmp_file)
            
            return packets
        
        finally:
            # 임시 파일 삭제
            try:
                os.remove(tmp_file)
            except:
                pass


def list_interfaces() -> List[str]:
    """사용 가능한 네트워크 인터페이스 목록"""
    try:
        result = subprocess.run(
            ["ip", "link", "show"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        interfaces = []
        for line in result.stdout.split("\n"):
            if ":" in line and not line.startswith(" "):
                parts = line.split(":")
                if len(parts) >= 2:
                    interface = parts[1].strip()
                    if interface and interface != "lo":
                        interfaces.append(interface)
        
        return interfaces
    
    except Exception as e:
        print(f"인터페이스 조회 에러: {e}")
        return ["eth0", "wlan0", "any"]

