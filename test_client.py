#!/usr/bin/env python3
"""
간단한 MCP 서버 테스트 버전
"""
import asyncio
import json
import os
import socket
from typing import Any
from mcp.server import Server
from mcp.types import Tool, TextContent
from mcp.server.stdio import stdio_server

# 클라이언트 ID
CLIENT_ID = os.getenv("CLIENT_ID", socket.gethostname())

# MCP 서버 인스턴스
app = Server("packet-analyzer-client")

@app.list_tools()
async def list_tools() -> list[Tool]:
    """사용 가능한 도구 목록"""
    return [
        Tool(
            name="test_connection",
            description="연결 테스트 도구",
            inputSchema={
                "type": "object",
                "properties": {
                    "message": {
                        "type": "string",
                        "description": "테스트 메시지"
                    }
                }
            }
        )
    ]

@app.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    """도구 실행"""
    if name == "test_connection":
        message = arguments.get("message", "Hello from MCP!")
        return [TextContent(
            type="text",
            text=f"✅ 연결 성공! 클라이언트 ID: {CLIENT_ID}\n메시지: {message}"
        )]
    
    return [TextContent(type="text", text=f"알 수 없는 도구: {name}")]

async def main():
    """메인 함수"""
    print(f"클라이언트 ID: {CLIENT_ID}", file=sys.stderr)
    print("MCP 서버 시작 중...", file=sys.stderr)
    
    # MCP 서버 시작
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )

if __name__ == "__main__":
    import sys
    asyncio.run(main())
