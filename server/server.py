import asyncio
import json
import os
from datetime import datetime, timedelta
from typing import Any, Optional
from dotenv import load_dotenv
from mcp.server import Server
from mcp.types import Tool, TextContent
from mcp.server.stdio import stdio_server

# .env 파일 로드
load_dotenv()

from .database import PacketDatabase
from .message_queue import start_consumer_thread
from .analyzers import PacketAnalyzer
from .external_apis import CVEClient, MITREAttackClient, ThreatIntelligenceClient
from .threat_intelligence_rag import ThreatIntelligenceRAG

# 전역 인스턴스
db = PacketDatabase()
analyzer = PacketAnalyzer()
cve_client = CVEClient()
mitre_client = MITREAttackClient()
threat_intel_client = ThreatIntelligenceClient()
threat_rag = None  # 초기화 후 생성

# MCP 서버 인스턴스
app = Server("packet-analyzer-server")


@app.list_tools()
async def list_tools() -> list[Tool]:
    """사용 가능한 도구 목록"""
    return [
        Tool(
            name="analyze_packets",
            description="저장된 패킷을 분석합니다. 시간 범위, IP, 프로토콜 등으로 필터링할 수 있습니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "start_time": {
                        "type": "string",
                        "description": "시작 시간 (ISO 8601 형식, 예: 2024-01-01T00:00:00)"
                    },
                    "end_time": {
                        "type": "string",
                        "description": "종료 시간 (ISO 8601 형식)"
                    },
                    "source_ip": {
                        "type": "string",
                        "description": "출발지 IP 주소"
                    },
                    "dest_ip": {
                        "type": "string",
                        "description": "목적지 IP 주소"
                    },
                    "protocol": {
                        "type": "string",
                        "description": "프로토콜 (TCP, UDP, ICMP 등)"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "최대 결과 수 (기본값: 100)"
                    }
                }
            }
        ),
        Tool(
            name="query_threats",
            description="특정 IP 주소나 포트에 대한 위협 정보를 조회합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ip_address": {
                        "type": "string",
                        "description": "조회할 IP 주소"
                    }
                },
                "required": ["ip_address"]
            }
        ),
        Tool(
            name="get_statistics",
            description="패킷 통계를 조회합니다 (총 패킷 수, 프로토콜 분포, Top Talkers 등).",
            inputSchema={
                "type": "object",
                "properties": {
                    "start_time": {
                        "type": "string",
                        "description": "시작 시간 (ISO 8601 형식)"
                    },
                    "end_time": {
                        "type": "string",
                        "description": "종료 시간 (ISO 8601 형식)"
                    }
                }
            }
        ),
        Tool(
            name="search_cve",
            description="CVE 데이터베이스에서 취약점을 검색합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "keyword": {
                        "type": "string",
                        "description": "검색 키워드"
                    },
                    "cve_id": {
                        "type": "string",
                        "description": "특정 CVE ID (예: CVE-2024-1234)"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "최대 결과 수 (기본값: 10)"
                    }
                }
            }
        ),
        Tool(
            name="check_mitre_technique",
            description="MITRE ATT&CK 기법을 검색하거나 조회합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "keyword": {
                        "type": "string",
                        "description": "검색 키워드"
                    },
                    "technique_id": {
                        "type": "string",
                        "description": "특정 기법 ID (예: T1046)"
                    }
                }
            }
        ),
        Tool(
            name="get_recent_threats",
            description="최근 탐지된 위협 목록을 조회합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "description": "심각도 필터 (LOW, MEDIUM, HIGH, CRITICAL)"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "최대 결과 수 (기본값: 50)"
                    }
                }
            }
        ),
        Tool(
            name="check_packet_ips_in_threat_db",
            description="수신한 패킷의 IP 주소가 취약 IP 데이터베이스에 있는지 확인합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "start_time": {
                        "type": "string",
                        "description": "시작 시간 (ISO 8601 형식)"
                    },
                    "end_time": {
                        "type": "string",
                        "description": "종료 시간 (ISO 8601 형식)"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "확인할 최대 패킷 수 (기본값: 1000)"
                    }
                }
            }
        ),
        Tool(
            name="add_threat_ip",
            description="취약 IP를 데이터베이스에 추가합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "ip_address": {
                        "type": "string",
                        "description": "IP 주소"
                    },
                    "threat_type": {
                        "type": "string",
                        "description": "위협 유형 (예: malware, phishing, botnet)"
                    },
                    "severity": {
                        "type": "string",
                        "description": "심각도 (LOW, MEDIUM, HIGH, CRITICAL)"
                    },
                    "description": {
                        "type": "string",
                        "description": "설명"
                    },
                    "source": {
                        "type": "string",
                        "description": "출처"
                    }
                },
                "required": ["ip_address", "threat_type", "severity", "description"]
            }
        ),
        Tool(
            name="search_threat_ips",
            description="시맨틱 검색으로 유사한 취약 IP를 찾습니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "검색 쿼리"
                    },
                    "severity": {
                        "type": "string",
                        "description": "심각도 필터"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "최대 결과 수 (기본값: 10)"
                    }
                },
                "required": ["query"]
            }
        ),
        Tool(
            name="get_threat_ip_statistics",
            description="취약 IP 데이터베이스 통계를 조회합니다.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="import_threat_feeds",
            description="외부 위협 피드에서 취약 IP 정보를 가져옵니다.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        )
    ]


@app.call_tool()
async def call_tool(name: str, arguments: Any) -> list[TextContent]:
    """도구 실행"""
    try:
        if name == "analyze_packets":
            result = await analyze_packets_tool(arguments)
        elif name == "query_threats":
            result = await query_threats_tool(arguments)
        elif name == "get_statistics":
            result = await get_statistics_tool(arguments)
        elif name == "search_cve":
            result = await search_cve_tool(arguments)
        elif name == "check_mitre_technique":
            result = await check_mitre_technique_tool(arguments)
        elif name == "get_recent_threats":
            result = await get_recent_threats_tool(arguments)
        elif name == "check_packet_ips_in_threat_db":
            result = await check_packet_ips_in_threat_db_tool(arguments)
        elif name == "add_threat_ip":
            result = await add_threat_ip_tool(arguments)
        elif name == "search_threat_ips":
            result = await search_threat_ips_tool(arguments)
        elif name == "get_threat_ip_statistics":
            result = await get_threat_ip_statistics_tool(arguments)
        elif name == "import_threat_feeds":
            result = await import_threat_feeds_tool(arguments)
        else:
            result = {"error": f"알 수 없는 도구: {name}"}
        
        return [TextContent(
            type="text",
            text=json.dumps(result, ensure_ascii=False, indent=2, default=str)
        )]
    
    except Exception as e:
        return [TextContent(
            type="text",
            text=json.dumps({"error": str(e)}, ensure_ascii=False)
        )]


async def analyze_packets_tool(args: dict) -> dict:
    """패킷 분석 도구"""
    # 시간 파싱
    start_time = None
    end_time = None
    
    if args.get("start_time"):
        start_time = datetime.fromisoformat(args["start_time"])
    if args.get("end_time"):
        end_time = datetime.fromisoformat(args["end_time"])
    
    # 패킷 조회
    packets = await db.query_packets(
        start_time=start_time,
        end_time=end_time,
        source_ip=args.get("source_ip"),
        dest_ip=args.get("dest_ip"),
        protocol=args.get("protocol"),
        limit=args.get("limit", 100)
    )
    
    # 패킷 분석
    all_findings = []
    for packet in packets:
        findings = analyzer.analyze_packet(packet)
        for finding in findings:
            finding["packet_id"] = packet["id"]
            # 데이터베이스에 저장
            await db.insert_analysis_result({
                "packet_id": packet["id"],
                "threat_type": finding.get("threat_type"),
                "severity": finding.get("severity"),
                "cve_id": finding.get("cve_id"),
                "mitre_technique": finding.get("mitre_technique"),
                "description": finding.get("description"),
                "recommendation": finding.get("recommendation")
            })
        all_findings.extend(findings)
    
    # 상관 분석
    correlation = analyzer.correlate_threats(all_findings)
    
    return {
        "analyzed_packets": len(packets),
        "findings": all_findings,
        "correlation": correlation
    }


async def query_threats_tool(args: dict) -> dict:
    """위협 조회 도구"""
    ip_address = args.get("ip_address")
    
    # IP 위협 정보 조회
    threat_info = threat_intel_client.check_ip(ip_address)
    
    # 해당 IP와 관련된 패킷 조회
    packets_as_source = await db.query_packets(source_ip=ip_address, limit=50)
    packets_as_dest = await db.query_packets(dest_ip=ip_address, limit=50)
    
    # 해당 IP와 관련된 분석 결과 조회
    analysis_results = []
    for packet in packets_as_source + packets_as_dest:
        results = await db.get_analysis_results(packet_id=packet["id"])
        analysis_results.extend(results)
    
    return {
        "ip_address": ip_address,
        "threat_intelligence": threat_info,
        "packet_count": {
            "as_source": len(packets_as_source),
            "as_destination": len(packets_as_dest)
        },
        "related_threats": analysis_results
    }


async def get_statistics_tool(args: dict) -> dict:
    """통계 조회 도구"""
    start_time = None
    end_time = None
    
    if args.get("start_time"):
        start_time = datetime.fromisoformat(args["start_time"])
    if args.get("end_time"):
        end_time = datetime.fromisoformat(args["end_time"])
    
    stats = await db.get_statistics(start_time=start_time, end_time=end_time)
    
    return stats


async def search_cve_tool(args: dict) -> dict:
    """CVE 검색 도구"""
    cve_id = args.get("cve_id")
    keyword = args.get("keyword")
    limit = args.get("limit", 10)
    
    if cve_id:
        # 특정 CVE 조회
        cve_info = cve_client.get_cve_by_id(cve_id)
        return {"cve": cve_info}
    elif keyword:
        # 키워드로 검색
        cves = cve_client.search_cve(keyword, limit=limit)
        return {"cves": cves, "count": len(cves)}
    else:
        return {"error": "keyword 또는 cve_id를 제공해야 합니다."}


async def check_mitre_technique_tool(args: dict) -> dict:
    """MITRE ATT&CK 조회 도구"""
    technique_id = args.get("technique_id")
    keyword = args.get("keyword")
    
    if technique_id:
        # 특정 기법 조회
        technique = mitre_client.get_technique_by_id(technique_id)
        return {"technique": technique}
    elif keyword:
        # 키워드로 검색
        techniques = mitre_client.search_technique(keyword)
        return {"techniques": techniques, "count": len(techniques)}
    else:
        return {"error": "keyword 또는 technique_id를 제공해야 합니다."}


async def get_recent_threats_tool(args: dict) -> dict:
    """최근 위협 조회 도구"""
    severity = args.get("severity")
    limit = args.get("limit", 50)
    
    results = await db.get_analysis_results(severity=severity, limit=limit)
    
    return {
        "threats": results,
        "count": len(results)
    }


async def check_packet_ips_in_threat_db_tool(args: dict) -> dict:
    """패킷 IP가 취약 IP DB에 있는지 확인"""
    if not threat_rag:
        return {"error": "RAG 시스템이 초기화되지 않았습니다."}
    
    start_time = None
    end_time = None
    
    if args.get("start_time"):
        start_time = datetime.fromisoformat(args["start_time"])
    if args.get("end_time"):
        end_time = datetime.fromisoformat(args["end_time"])
    
    # 패킷 조회
    packets = await db.query_packets(
        start_time=start_time,
        end_time=end_time,
        limit=args.get("limit", 1000)
    )
    
    # 모든 IP 주소 수집
    all_ips = set()
    for packet in packets:
        if packet.get("source_ip"):
            all_ips.add(packet["source_ip"])
        if packet.get("dest_ip"):
            all_ips.add(packet["dest_ip"])
    
    # 취약 IP 확인
    threat_ips = await threat_rag.check_ips_in_threats(list(all_ips))
    
    # 매칭된 패킷 찾기
    matched_packets = []
    for packet in packets:
        source_match = None
        dest_match = None
        
        for threat_ip in threat_ips:
            if packet.get("source_ip") == threat_ip["ip_address"]:
                source_match = threat_ip
            if packet.get("dest_ip") == threat_ip["ip_address"]:
                dest_match = threat_ip
        
        if source_match or dest_match:
            matched_packets.append({
                "packet_id": packet["id"],
                "timestamp": packet["timestamp"],
                "source_ip": packet["source_ip"],
                "dest_ip": packet["dest_ip"],
                "protocol": packet["protocol"],
                "source_threat": source_match,
                "dest_threat": dest_match
            })
    
    return {
        "total_packets_checked": len(packets),
        "unique_ips_checked": len(all_ips),
        "threat_ips_found": len(threat_ips),
        "matched_packets": matched_packets,
        "summary": f"{len(matched_packets)}개 패킷에서 {len(threat_ips)}개의 취약 IP 발견"
    }


async def add_threat_ip_tool(args: dict) -> dict:
    """취약 IP 추가"""
    if not threat_rag:
        return {"error": "RAG 시스템이 초기화되지 않았습니다."}
    
    try:
        threat_id = await threat_rag.add_threat_ip(
            ip_address=args["ip_address"],
            threat_type=args["threat_type"],
            severity=args["severity"],
            description=args["description"],
            source=args.get("source", "manual")
        )
        
        return {
            "success": True,
            "threat_id": threat_id,
            "message": f"취약 IP {args['ip_address']}가 추가되었습니다."
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }


async def search_threat_ips_tool(args: dict) -> dict:
    """시맨틱 검색으로 취약 IP 찾기"""
    if not threat_rag:
        return {"error": "RAG 시스템이 초기화되지 않았습니다."}
    
    query = args["query"]
    severity = args.get("severity")
    limit = args.get("limit", 10)
    
    results = await threat_rag.semantic_search_threats(
        query=query,
        limit=limit,
        severity_filter=severity
    )
    
    return {
        "query": query,
        "results": results,
        "count": len(results)
    }


async def get_threat_ip_statistics_tool(args: dict) -> dict:
    """취약 IP 통계"""
    if not threat_rag:
        return {"error": "RAG 시스템이 초기화되지 않았습니다."}
    
    stats = await threat_rag.get_threat_statistics()
    return stats


async def import_threat_feeds_tool(args: dict) -> dict:
    """외부 위협 피드 가져오기"""
    if not threat_rag:
        return {"error": "RAG 시스템이 초기화되지 않았습니다."}
    
    result = await threat_rag.import_from_external_feeds()
    return result


async def main():
    """메인 함수"""
    global threat_rag
    
    # 데이터베이스 연결
    await db.connect()
    
    # RAG 시스템 초기화
    threat_rag = ThreatIntelligenceRAG(db.pool)
    await threat_rag.initialize_vector_extension()
    await threat_rag.create_threat_ip_table()
    print("RAG 시스템 초기화 완료")
    
    # Kafka 컨슈머 시작
    consumer_thread = start_consumer_thread(db)
    print("Kafka 컨슈머 시작됨")
    
    # MCP 서버 시작
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())

