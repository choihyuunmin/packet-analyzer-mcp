"""외부 보안 API 클라이언트"""
import requests
import os
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta


class CVEClient:
    """NVD CVE API 클라이언트"""
    
    def __init__(self):
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def search_cve(self, keyword: str, limit: int = 10) -> List[Dict[str, Any]]:
        """CVE 검색"""
        try:
            params = {
                "keywordSearch": keyword,
                "resultsPerPage": min(limit, 100)
            }
            
            response = requests.get(
                self.base_url,
                params=params,
                timeout=10
            )
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            
            results = []
            for vuln in vulnerabilities:
                cve = vuln.get("cve", {})
                results.append({
                    "id": cve.get("id"),
                    "description": self._get_description(cve),
                    "published": cve.get("published"),
                    "modified": cve.get("lastModified"),
                    "severity": self._get_severity(cve),
                    "score": self._get_score(cve),
                    "references": self._get_references(cve)
                })
            
            return results
        except Exception as e:
            print(f"CVE 검색 에러: {e}")
            return []
    
    def get_cve_by_id(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """특정 CVE 정보 조회"""
        try:
            url = f"{self.base_url}"
            params = {"cveId": cve_id}
            
            response = requests.get(
                url,
                headers=self.headers,
                params=params,
                timeout=10
            )
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            
            if vulnerabilities:
                cve = vulnerabilities[0].get("cve", {})
                return {
                    "id": cve.get("id"),
                    "description": self._get_description(cve),
                    "published": cve.get("published"),
                    "modified": cve.get("lastModified"),
                    "severity": self._get_severity(cve),
                    "score": self._get_score(cve),
                    "references": self._get_references(cve),
                    "weaknesses": self._get_weaknesses(cve)
                }
            
            return None
        except Exception as e:
            print(f"CVE 조회 에러: {e}")
            return None
    
    def _get_description(self, cve: Dict) -> str:
        """CVE 설명 추출"""
        descriptions = cve.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang") == "en":
                return desc.get("value", "")
        return descriptions[0].get("value", "") if descriptions else ""
    
    def _get_severity(self, cve: Dict) -> str:
        """심각도 추출"""
        metrics = cve.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
        if cvss_v3:
            return cvss_v3[0].get("cvssData", {}).get("baseSeverity", "UNKNOWN")
        return "UNKNOWN"
    
    def _get_score(self, cve: Dict) -> float:
        """CVSS 점수 추출"""
        metrics = cve.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
        if cvss_v3:
            return cvss_v3[0].get("cvssData", {}).get("baseScore", 0.0)
        return 0.0
    
    def _get_references(self, cve: Dict) -> List[str]:
        """참조 링크 추출"""
        references = cve.get("references", [])
        return [ref.get("url") for ref in references if ref.get("url")][:5]
    
    def _get_weaknesses(self, cve: Dict) -> List[str]:
        """약점 정보 추출"""
        weaknesses = cve.get("weaknesses", [])
        result = []
        for weakness in weaknesses:
            descriptions = weakness.get("description", [])
            for desc in descriptions:
                if desc.get("lang") == "en":
                    result.append(desc.get("value", ""))
        return result


class MITREAttackClient:
    """MITRE ATT&CK API 클라이언트"""
    
    def __init__(self):
        self.base_url = "https://raw.githubusercontent.com/mitre/cti/master"
    
    def search_technique(self, keyword: str) -> List[Dict[str, Any]]:
        """공격 기법 검색"""
        try:
            # 간단한 매핑 (실제로는 STIX 데이터를 파싱해야 함)
            techniques = {
                "port scanning": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
                "brute force": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
                "dos": {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact"},
                "ddos": {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
                "exploit": {"id": "T1210", "name": "Exploitation of Remote Services", "tactic": "Lateral Movement"},
                "malware": {"id": "T1204", "name": "User Execution", "tactic": "Execution"},
                "phishing": {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
                "sql injection": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
            }
            
            keyword_lower = keyword.lower()
            results = []
            
            for key, technique in techniques.items():
                if key in keyword_lower or keyword_lower in key:
                    results.append({
                        "technique_id": technique["id"],
                        "name": technique["name"],
                        "tactic": technique["tactic"],
                        "description": f"MITRE ATT&CK technique {technique['id']}: {technique['name']}",
                        "url": f"https://attack.mitre.org/techniques/{technique['id'].replace('.', '/')}"
                    })
            
            return results
        except Exception as e:
            print(f"MITRE ATT&CK 검색 에러: {e}")
            return []
    
    def get_technique_by_id(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """특정 기법 정보 조회"""
        # 실제 구현에서는 STIX 데이터를 파싱
        return {
            "technique_id": technique_id,
            "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
            "description": f"MITRE ATT&CK technique {technique_id}"
        }


class ThreatIntelligenceClient:
    """위협 인텔리전스 API 클라이언트 (AbuseIPDB)"""
    
    def __init__(self):
        self.base_url = "https://api.abuseipdb.com/api/v2"
        self.api_key = os.getenv("ABUSEIPDB_API_KEY")
        self.headers = {}
        if self.api_key:
            self.headers["Key"] = self.api_key
            self.headers["Accept"] = "application/json"
    
    def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """IP 주소 위협 정보 조회"""
        if not self.api_key:
            return {
                "ip": ip_address,
                "is_threat": False,
                "abuse_score": 0,
                "message": "AbuseIPDB API 키가 설정되지 않았습니다."
            }
        
        try:
            params = {
                "ipAddress": ip_address,
                "maxAgeInDays": "90"
            }
            
            response = requests.get(
                f"{self.base_url}/check",
                headers=self.headers,
                params=params,
                timeout=10
            )
            response.raise_for_status()
            
            data = response.json().get("data", {})
            
            return {
                "ip": ip_address,
                "is_threat": data.get("abuseConfidenceScore", 0) > 50,
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "country": data.get("countryCode"),
                "total_reports": data.get("totalReports", 0),
                "last_reported": data.get("lastReportedAt")
            }
        except Exception as e:
            print(f"IP 조회 에러: {e}")
            return {
                "ip": ip_address,
                "is_threat": False,
                "abuse_score": 0,
                "error": str(e)
            }
    
    def report_ip(self, ip_address: str, categories: List[int], comment: str) -> bool:
        """악의적 IP 신고"""
        if not self.api_key:
            return False
        
        try:
            data = {
                "ip": ip_address,
                "categories": ",".join(map(str, categories)),
                "comment": comment
            }
            
            response = requests.post(
                f"{self.base_url}/report",
                headers=self.headers,
                data=data,
                timeout=10
            )
            response.raise_for_status()
            
            return True
        except Exception as e:
            print(f"IP 신고 에러: {e}")
            return False

