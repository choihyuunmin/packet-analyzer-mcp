"""PostgreSQL 데이터베이스 연결 및 스키마 관리"""
import asyncpg
import os
from typing import Optional, List, Dict, Any
from datetime import datetime
import json


class PacketDatabase:
    """패킷 데이터베이스 관리 클래스"""
    
    def __init__(self):
        self.pool: Optional[asyncpg.Pool] = None
        self.db_host = os.getenv("POSTGRES_HOST", "localhost")
        self.db_port = os.getenv("POSTGRES_PORT", "5432")
        self.db_name = os.getenv("POSTGRES_DB", "packet_analyzer")
        self.db_user = os.getenv("POSTGRES_USER", "packet_user")
        self.db_password = os.getenv("POSTGRES_PASSWORD", "packet_password")
    
    async def connect(self):
        """데이터베이스 연결 풀 생성"""
        self.pool = await asyncpg.create_pool(
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
            user=self.db_user,
            password=self.db_password,
            min_size=5,
            max_size=20
        )
        await self.create_tables()
    
    async def disconnect(self):
        """데이터베이스 연결 종료"""
        if self.pool:
            await self.pool.close()
    
    async def create_tables(self):
        """테이블 스키마 생성"""
        async with self.pool.acquire() as conn:
            # 패킷 테이블
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS packets (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP NOT NULL,
                    client_id VARCHAR(255) NOT NULL,
                    source_ip VARCHAR(45) NOT NULL,
                    dest_ip VARCHAR(45) NOT NULL,
                    source_port INTEGER,
                    dest_port INTEGER,
                    protocol VARCHAR(20) NOT NULL,
                    packet_size INTEGER,
                    payload TEXT,
                    flags VARCHAR(100),
                    raw_data JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # 인덱스 생성
            await conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);
                CREATE INDEX IF NOT EXISTS idx_packets_source_ip ON packets(source_ip);
                CREATE INDEX IF NOT EXISTS idx_packets_dest_ip ON packets(dest_ip);
                CREATE INDEX IF NOT EXISTS idx_packets_client_id ON packets(client_id);
                CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol);
            """)
            
            # 분석 결과 테이블
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS analysis_results (
                    id SERIAL PRIMARY KEY,
                    packet_id INTEGER REFERENCES packets(id),
                    threat_type VARCHAR(100),
                    severity VARCHAR(20),
                    cve_id VARCHAR(50),
                    mitre_technique VARCHAR(50),
                    description TEXT,
                    recommendation TEXT,
                    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            await conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_analysis_packet_id ON analysis_results(packet_id);
                CREATE INDEX IF NOT EXISTS idx_analysis_severity ON analysis_results(severity);
            """)
    
    async def insert_packet(self, packet_data: Dict[str, Any]) -> int:
        """패킷 데이터 삽입"""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("""
                INSERT INTO packets (
                    timestamp, client_id, source_ip, dest_ip, 
                    source_port, dest_port, protocol, packet_size,
                    payload, flags, raw_data
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                RETURNING id
            """, 
                packet_data.get('timestamp'),
                packet_data.get('client_id'),
                packet_data.get('source_ip'),
                packet_data.get('dest_ip'),
                packet_data.get('source_port'),
                packet_data.get('dest_port'),
                packet_data.get('protocol'),
                packet_data.get('packet_size'),
                packet_data.get('payload'),
                packet_data.get('flags'),
                json.dumps(packet_data.get('raw_data', {}))
            )
            return row['id']
    
    async def insert_analysis_result(self, result_data: Dict[str, Any]) -> int:
        """분석 결과 삽입"""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("""
                INSERT INTO analysis_results (
                    packet_id, threat_type, severity, cve_id,
                    mitre_technique, description, recommendation
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                RETURNING id
            """,
                result_data.get('packet_id'),
                result_data.get('threat_type'),
                result_data.get('severity'),
                result_data.get('cve_id'),
                result_data.get('mitre_technique'),
                result_data.get('description'),
                result_data.get('recommendation')
            )
            return row['id']
    
    async def query_packets(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        source_ip: Optional[str] = None,
        dest_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        client_id: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """패킷 조회"""
        query = "SELECT * FROM packets WHERE 1=1"
        params = []
        param_count = 1
        
        if start_time:
            query += f" AND timestamp >= ${param_count}"
            params.append(start_time)
            param_count += 1
        
        if end_time:
            query += f" AND timestamp <= ${param_count}"
            params.append(end_time)
            param_count += 1
        
        if source_ip:
            query += f" AND source_ip = ${param_count}"
            params.append(source_ip)
            param_count += 1
        
        if dest_ip:
            query += f" AND dest_ip = ${param_count}"
            params.append(dest_ip)
            param_count += 1
        
        if protocol:
            query += f" AND protocol = ${param_count}"
            params.append(protocol)
            param_count += 1
        
        if client_id:
            query += f" AND client_id = ${param_count}"
            params.append(client_id)
            param_count += 1
        
        query += f" ORDER BY timestamp DESC LIMIT ${param_count}"
        params.append(limit)
        
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_statistics(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """패킷 통계 조회"""
        query_base = "FROM packets WHERE 1=1"
        params = []
        param_count = 1
        
        if start_time:
            query_base += f" AND timestamp >= ${param_count}"
            params.append(start_time)
            param_count += 1
        
        if end_time:
            query_base += f" AND timestamp <= ${param_count}"
            params.append(end_time)
            param_count += 1
        
        async with self.pool.acquire() as conn:
            # 총 패킷 수
            total_packets = await conn.fetchval(
                f"SELECT COUNT(*) {query_base}", *params
            )
            
            # 프로토콜별 분포
            protocol_dist = await conn.fetch(
                f"SELECT protocol, COUNT(*) as count {query_base} GROUP BY protocol ORDER BY count DESC",
                *params
            )
            
            # Top talkers (source IP)
            top_sources = await conn.fetch(
                f"SELECT source_ip, COUNT(*) as count {query_base} GROUP BY source_ip ORDER BY count DESC LIMIT 10",
                *params
            )
            
            # Top destinations
            top_dests = await conn.fetch(
                f"SELECT dest_ip, COUNT(*) as count {query_base} GROUP BY dest_ip ORDER BY count DESC LIMIT 10",
                *params
            )
            
            return {
                "total_packets": total_packets,
                "protocol_distribution": [dict(row) for row in protocol_dist],
                "top_sources": [dict(row) for row in top_sources],
                "top_destinations": [dict(row) for row in top_dests]
            }
    
    async def get_analysis_results(
        self,
        packet_id: Optional[int] = None,
        severity: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """분석 결과 조회"""
        query = "SELECT * FROM analysis_results WHERE 1=1"
        params = []
        param_count = 1
        
        if packet_id:
            query += f" AND packet_id = ${param_count}"
            params.append(packet_id)
            param_count += 1
        
        if severity:
            query += f" AND severity = ${param_count}"
            params.append(severity)
            param_count += 1
        
        query += f" ORDER BY analyzed_at DESC LIMIT ${param_count}"
        params.append(limit)
        
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]

