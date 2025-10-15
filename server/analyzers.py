"""패킷 분석 로직"""
from typing import Dict, Any, List, Optional
from datetime import datetime
from .external_apis import CVEClient, MITREAttackClient, ThreatIntelligenceClient


class PacketAnalyzer:
    """패킷 분석기"""
    
    def __init__(self):
        self.cve_client = CVEClient()
        self.mitre_client = MITREAttackClient()
        self.threat_intel_client = ThreatIntelligenceClient()
    
    def analyze_packet(self, packet: Dict[str, Any]) -> List[Dict[str, Any]]:
        """패킷 분석"""
        findings = []
        
        # IP 주소 위협 분석
        source_threat = self.analyze_ip_threat(packet.get("source_ip"))
        if source_threat:
            findings.append(source_threat)
        
        dest_threat = self.analyze_ip_threat(packet.get("dest_ip"))
        if dest_threat:
            findings.append(dest_threat)
        
        # 포트 스캔 탐지
        port_scan = self.detect_port_scan(packet)
        if port_scan:
            findings.append(port_scan)
        
        # 비정상 트래픽 탐지
        anomaly = self.detect_anomaly(packet)
        if anomaly:
            findings.append(anomaly)
        
        # 프로토콜 분석
        protocol_analysis = self.analyze_protocol(packet)
        if protocol_analysis:
            findings.extend(protocol_analysis)
        
        return findings
    
    def analyze_ip_threat(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """IP 주소 위협 분석"""
        if not ip_address:
            return None
        
        # 사설 IP 제외
        if ip_address.startswith(("10.", "192.168.", "172.16.")):
            return None
        
        threat_info = self.threat_intel_client.check_ip(ip_address)
        
        if threat_info.get("is_threat") or threat_info.get("abuse_score", 0) > 50:
            severity = "HIGH" if threat_info.get("abuse_score", 0) > 80 else "MEDIUM"
            
            return {
                "threat_type": "malicious_ip",
                "severity": severity,
                "description": f"악의적 IP 주소 탐지: {ip_address} (abuse score: {threat_info.get('abuse_score')})",
                "details": threat_info,
                "recommendation": f"해당 IP 주소({ip_address})를 차단하고 관련 트래픽을 모니터링하세요.",
                "mitre_technique": "T1071"  # Application Layer Protocol
            }
        
        return None
    
    def detect_port_scan(self, packet: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """포트 스캔 탐지"""
        # TCP SYN 플래그만 있는 경우 (SYN 스캔)
        flags = packet.get("flags", "")
        if "S" in flags and "A" not in flags:
            techniques = self.mitre_client.search_technique("port scanning")
            
            return {
                "threat_type": "port_scan",
                "severity": "MEDIUM",
                "description": f"포트 스캔 시도 탐지: {packet.get('source_ip')} -> {packet.get('dest_ip')}:{packet.get('dest_port')}",
                "recommendation": "포트 스캔 활동을 모니터링하고 방화벽 규칙을 검토하세요.",
                "mitre_technique": techniques[0]["technique_id"] if techniques else "T1046"
            }
        
        return None
    
    def detect_anomaly(self, packet: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """비정상 트래픽 탐지"""
        # 비정상적으로 큰 패킷
        packet_size = packet.get("packet_size", 0)
        if packet_size > 65000:
            return {
                "threat_type": "large_packet",
                "severity": "LOW",
                "description": f"비정상적으로 큰 패킷 탐지: {packet_size} bytes",
                "recommendation": "대용량 패킷을 조사하고 DoS 공격 가능성을 확인하세요.",
                "mitre_technique": "T1499"  # Endpoint Denial of Service
            }
        
        # 일반적이지 않은 포트 사용
        dest_port = packet.get("dest_port")
        if dest_port and dest_port > 49152:  # Dynamic/Private ports
            return {
                "threat_type": "unusual_port",
                "severity": "LOW",
                "description": f"비표준 포트 사용: {dest_port}",
                "recommendation": "비표준 포트 사용을 조사하고 정상적인 활동인지 확인하세요."
            }
        
        return None
    
    def analyze_protocol(self, packet: Dict[str, Any]) -> List[Dict[str, Any]]:
        """프로토콜별 분석"""
        findings = []
        protocol = packet.get("protocol", "").upper()
        dest_port = packet.get("dest_port")
        
        # FTP 프로토콜 (평문 전송)
        if protocol == "TCP" and dest_port in [20, 21]:
            findings.append({
                "threat_type": "insecure_protocol",
                "severity": "MEDIUM",
                "description": "안전하지 않은 프로토콜 사용: FTP (평문 전송)",
                "recommendation": "SFTP 또는 FTPS 사용을 권장합니다.",
                "cve_references": self._search_protocol_cves("FTP")
            })
        
        # Telnet (평문 전송)
        if protocol == "TCP" and dest_port == 23:
            findings.append({
                "threat_type": "insecure_protocol",
                "severity": "HIGH",
                "description": "안전하지 않은 프로토콜 사용: Telnet (평문 전송)",
                "recommendation": "SSH 사용으로 전환하세요.",
                "mitre_technique": "T1021.004"  # Remote Services: SSH
            })
        
        # HTTP (암호화되지 않음)
        if protocol == "TCP" and dest_port == 80:
            findings.append({
                "threat_type": "insecure_protocol",
                "severity": "LOW",
                "description": "암호화되지 않은 HTTP 트래픽 탐지",
                "recommendation": "HTTPS 사용을 권장합니다."
            })
        
        # SMB (랜섬웨어 공격에 자주 사용)
        if protocol == "TCP" and dest_port in [139, 445]:
            findings.append({
                "threat_type": "risky_protocol",
                "severity": "MEDIUM",
                "description": "SMB 프로토콜 사용 탐지 (랜섬웨어 공격 벡터)",
                "recommendation": "SMB 트래픽을 모니터링하고 최신 패치를 적용하세요.",
                "mitre_technique": "T1021.002",  # SMB/Windows Admin Shares
                "cve_references": self._search_protocol_cves("SMB")
            })
        
        # RDP
        if protocol == "TCP" and dest_port == 3389:
            findings.append({
                "threat_type": "risky_protocol",
                "severity": "MEDIUM",
                "description": "RDP 연결 시도 탐지",
                "recommendation": "RDP 접근을 제한하고 강력한 인증을 사용하세요.",
                "mitre_technique": "T1021.001",  # Remote Desktop Protocol
                "cve_references": self._search_protocol_cves("RDP")
            })
        
        return findings
    
    def _search_protocol_cves(self, protocol: str) -> List[str]:
        """프로토콜 관련 CVE 검색"""
        try:
            cves = self.cve_client.search_cve(protocol, limit=3)
            return [cve["id"] for cve in cves if cve.get("id")]
        except Exception as e:
            print(f"CVE 검색 에러: {e}")
            return []
    
    def correlate_threats(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """위협 상관 분석"""
        if not findings:
            return {
                "overall_severity": "LOW",
                "threat_count": 0,
                "summary": "위협이 탐지되지 않았습니다."
            }
        
        # 심각도 점수 계산
        severity_scores = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        total_score = sum(severity_scores.get(f.get("severity", "LOW"), 1) for f in findings)
        avg_score = total_score / len(findings)
        
        # 전체 심각도 결정
        if avg_score >= 3:
            overall_severity = "CRITICAL"
        elif avg_score >= 2:
            overall_severity = "HIGH"
        elif avg_score >= 1.5:
            overall_severity = "MEDIUM"
        else:
            overall_severity = "LOW"
        
        # 위협 유형별 카운트
        threat_types = {}
        for finding in findings:
            threat_type = finding.get("threat_type", "unknown")
            threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
        
        return {
            "overall_severity": overall_severity,
            "threat_count": len(findings),
            "threat_types": threat_types,
            "summary": f"{len(findings)}개의 잠재적 위협이 탐지되었습니다.",
            "recommendations": self._generate_recommendations(findings)
        }
    
    def _generate_recommendations(self, findings: List[Dict[str, Any]]) -> List[str]:
        """종합 권고사항 생성"""
        recommendations = set()
        
        for finding in findings:
            if finding.get("recommendation"):
                recommendations.add(finding["recommendation"])
        
        return list(recommendations)[:5]  # 최대 5개

