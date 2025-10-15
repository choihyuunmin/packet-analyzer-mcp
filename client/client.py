import asyncio
import json
import os
import socket
from typing import Any
from dotenv import load_dotenv
from mcp.server import Server
from mcp.types import Tool, TextContent
from mcp.server.stdio import stdio_server

# .env 파일 로드
load_dotenv()

from client.packet_capture import PacketCapture, list_interfaces
from client.message_queue import PacketProducerContext

# 클라이언트 ID (호스트명 기반)
CLIENT_ID = os.getenv("CLIENT_ID", socket.gethostname())

# 패킷 캡처 인스턴스
capturer = PacketCapture(CLIENT_ID)

# MCP 서버 인스턴스
app = Server("packet-analyzer-client")


@app.list_tools()
async def list_tools() -> list[Tool]:
    """사용 가능한 도구 목록"""
    return [
        Tool(
            name="start_capture",
            description="네트워크 패킷 캡처를 시작합니다. tcpdump를 사용하여 실시간으로 패킷을 캡처합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "interface": {
                        "type": "string",
                        "description": "네트워크 인터페이스 (예: eth0, wlan0, any). 기본값: any"
                    },
                    "filter": {
                        "type": "string",
                        "description": "BPF 필터 표현식 (예: 'tcp port 80', 'host 192.168.1.1')"
                    },
                    "duration": {
                        "type": "integer",
                        "description": "캡처 기간 (초)"
                    },
                    "packet_count": {
                        "type": "integer",
                        "description": "캡처할 패킷 수"
                    },
                    "output_file": {
                        "type": "string",
                        "description": "출력 파일명 (.pcap)"
                    }
                }
            }
        ),
        Tool(
            name="stop_capture",
            description="진행 중인 패킷 캡처를 중지합니다.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="capture_status",
            description="현재 캡처 상태를 확인합니다.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="capture_and_send",
            description="패킷을 캡처하고 즉시 서버로 전송합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "interface": {
                        "type": "string",
                        "description": "네트워크 인터페이스. 기본값: any"
                    },
                    "filter": {
                        "type": "string",
                        "description": "BPF 필터 표현식"
                    },
                    "packet_count": {
                        "type": "integer",
                        "description": "캡처할 패킷 수. 기본값: 100"
                    }
                }
            }
        ),
        Tool(
            name="send_pcap_file",
            description="기존 pcap 파일을 파싱하여 서버로 전송합니다.",
            inputSchema={
                "type": "object",
                "properties": {
                    "pcap_file": {
                        "type": "string",
                        "description": "pcap 파일 경로"
                    }
                },
                "required": ["pcap_file"]
            }
        ),
        Tool(
            name="list_interfaces",
            description="사용 가능한 네트워크 인터페이스 목록을 조회합니다.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="test_connection",
            description="RabbitMQ 서버 연결을 테스트합니다.",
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
        if name == "start_capture":
            result = await start_capture_tool(arguments)
        elif name == "stop_capture":
            result = await stop_capture_tool(arguments)
        elif name == "capture_status":
            result = await capture_status_tool(arguments)
        elif name == "capture_and_send":
            result = await capture_and_send_tool(arguments)
        elif name == "send_pcap_file":
            result = await send_pcap_file_tool(arguments)
        elif name == "list_interfaces":
            result = await list_interfaces_tool(arguments)
        elif name == "test_connection":
            result = await test_connection_tool(arguments)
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


async def start_capture_tool(args: dict) -> dict:
    """패킷 캡처 시작 도구"""
    result = capturer.start_capture(
        interface=args.get("interface", "any"),
        filter_expr=args.get("filter", ""),
        duration=args.get("duration"),
        packet_count=args.get("packet_count"),
        output_file=args.get("output_file")
    )
    
    return {
        "client_id": CLIENT_ID,
        **result
    }


async def stop_capture_tool(args: dict) -> dict:
    """패킷 캡처 중지 도구"""
    result = capturer.stop_capture()
    
    return {
        "client_id": CLIENT_ID,
        **result
    }


async def capture_status_tool(args: dict) -> dict:
    """캡처 상태 조회 도구"""
    status = capturer.get_status()
    
    return {
        "client_id": CLIENT_ID,
        **status
    }


async def capture_and_send_tool(args: dict) -> dict:
    """패킷 캡처 및 전송 도구"""
    interface = args.get("interface", "any")
    filter_expr = args.get("filter", "")
    packet_count = args.get("packet_count", 100)
    
    # 패킷 캡처
    packets = capturer.capture_and_parse(
        interface=interface,
        filter_expr=filter_expr,
        packet_count=packet_count
    )
    
    if not packets:
        return {
            "status": "error",
            "message": "캡처된 패킷이 없습니다. sudo 권한을 확인하세요."
        }
    
    # RabbitMQ로 전송
    try:
        with PacketProducerContext() as producer:
            send_result = producer.send_packets_batch(packets)
        
        return {
            "client_id": CLIENT_ID,
            "status": "success",
            "captured": len(packets),
            "sent": send_result
        }
    
    except Exception as e:
        return {
            "status": "error",
            "message": f"패킷 전송 실패: {str(e)}",
            "captured": len(packets)
        }


async def send_pcap_file_tool(args: dict) -> dict:
    """pcap 파일 전송 도구"""
    pcap_file = args.get("pcap_file")
    
    if not os.path.exists(pcap_file):
        return {
            "status": "error",
            "message": f"파일을 찾을 수 없습니다: {pcap_file}"
        }
    
    # pcap 파일 파싱
    packets = capturer.parse_pcap_file(pcap_file)
    
    if not packets:
        return {
            "status": "error",
            "message": "파싱된 패킷이 없습니다."
        }
    
    # RabbitMQ로 전송
    try:
        with PacketProducerContext() as producer:
            send_result = producer.send_packets_batch(packets)
        
        return {
            "client_id": CLIENT_ID,
            "status": "success",
            "pcap_file": pcap_file,
            "parsed": len(packets),
            "sent": send_result
        }
    
    except Exception as e:
        return {
            "status": "error",
            "message": f"패킷 전송 실패: {str(e)}",
            "parsed": len(packets)
        }


async def list_interfaces_tool(args: dict) -> dict:
    """인터페이스 목록 조회 도구"""
    interfaces = list_interfaces()
    
    return {
        "interfaces": interfaces,
        "count": len(interfaces)
    }


async def test_connection_tool(args: dict) -> dict:
    """연결 테스트 도구"""
    try:
        with PacketProducerContext() as producer:
            # 테스트 메시지 전송
            test_packet = {
                "timestamp": "2024-01-01T00:00:00",
                "client_id": CLIENT_ID,
                "source_ip": "test",
                "dest_ip": "test",
                "protocol": "TEST",
                "packet_size": 0
            }
            
            success = producer.send_packet(test_packet)
            
            if success:
                return {
                    "status": "success",
                    "message": "RabbitMQ 연결 성공",
                    "rabbitmq_host": producer.rabbitmq_host,
                    "queue": producer.queue_name
                }
            else:
                return {
                    "status": "error",
                    "message": "메시지 전송 실패"
                }
    
    except Exception as e:
        return {
            "status": "error",
            "message": f"연결 실패: {str(e)}"
        }


async def main():
    """메인 함수"""
    print(f"클라이언트 ID: {CLIENT_ID}")
    
    # MCP 서버 시작
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())

