import asyncpg
import os
import numpy as np
from typing import List, Dict, Any, Optional
from datetime import datetime
from sentence_transformers import SentenceTransformer


class ThreatIntelligenceRAG:
    """취약 IP 정보 RAG 시스템"""
    
    def __init__(self, db_pool: asyncpg.Pool):
        self.pool = db_pool
        self.model = None
        self.embedding_dim = 384  # all-MiniLM-L6-v2 모델 차원
    
    def load_model(self):
        """임베딩 모델 로드"""
        if self.model is None:
            print("임베딩 모델 로드 중...")
            self.model = SentenceTransformer('all-MiniLM-L6-v2')
            print("임베딩 모델 로드 완료")
    
    async def initialize_vector_extension(self):
        """pgvector 확장 설치"""
        async with self.pool.acquire() as conn:
            try:
                await conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
                print("pgvector 확장 활성화 완료")
            except Exception as e:
                print(f"pgvector 확장 활성화 실패: {e}")
                print("PostgreSQL에 pgvector를 설치해야 합니다.")
    
    async def create_threat_ip_table(self):
        """취약 IP 테이블 생성"""
        async with self.pool.acquire() as conn:
            # 취약 IP 테이블
            await conn.execute(f"""
                CREATE TABLE IF NOT EXISTS threat_ips (
                    id SERIAL PRIMARY KEY,
                    ip_address VARCHAR(45) NOT NULL UNIQUE,
                    threat_type VARCHAR(100),
                    severity VARCHAR(20),
                    description TEXT,
                    source VARCHAR(100),
                    metadata JSONB,
                    embedding vector({self.embedding_dim}),
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_active BOOLEAN DEFAULT TRUE
                )
            """)
            
            # 인덱스 생성
            await conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_threat_ips_ip ON threat_ips(ip_address);
                CREATE INDEX IF NOT EXISTS idx_threat_ips_severity ON threat_ips(severity);
                CREATE INDEX IF NOT EXISTS idx_threat_ips_active ON threat_ips(is_active);
            """)
            
            # 벡터 검색 인덱스 (IVFFlat)
            try:
                await conn.execute(f"""
                    CREATE INDEX IF NOT EXISTS idx_threat_ips_embedding 
                    ON threat_ips USING ivfflat (embedding vector_cosine_ops)
                    WITH (lists = 100)
                """)
            except Exception as e:
                print(f"벡터 인덱스 생성 실패 (데이터가 충분하지 않을 수 있음): {e}")
            
            print("취약 IP 테이블 생성 완료")
    
    def generate_embedding(self, text: str) -> List[float]:
        """텍스트 임베딩 생성"""
        if self.model is None:
            self.load_model()
        
        embedding = self.model.encode(text, normalize_embeddings=True)
        return embedding.tolist()
    
    async def add_threat_ip(
        self,
        ip_address: str,
        threat_type: str,
        severity: str,
        description: str,
        source: str = "manual",
    ) -> int:
        """취약 IP 추가"""
        # 설명 기반 임베딩 생성
        embedding_text = f"{threat_type} {severity} {description} {ip_address}"
        embedding = self.generate_embedding(embedding_text)
        
        # 벡터를 pgvector 형식으로 변환
        embedding_vector = f"[{','.join(map(str, embedding))}]"
        
        async with self.pool.acquire() as conn:
            # 중복 체크 및 업데이트
            existing = await conn.fetchrow(
                "SELECT id FROM threat_ips WHERE ip_address = $1",
                ip_address
            )
            
            if existing:
                # 기존 레코드 업데이트
                await conn.execute("""
                    UPDATE threat_ips 
                    SET threat_type = $2, severity = $3, description = $4,
                        source = $5, embedding = $6::vector,
                        last_updated = CURRENT_TIMESTAMP, is_active = TRUE
                    WHERE ip_address = $1
                """, ip_address, threat_type, severity, description, 
                    source, embedding_vector)
                return existing['id']
            else:
                # 새 레코드 삽입
                row = await conn.fetchrow("""
                    INSERT INTO threat_ips 
                    (ip_address, threat_type, severity, description, source, embedding)
                    VALUES ($1, $2, $3, $4, $5, $6::vector)
                    RETURNING id
                """, ip_address, threat_type, severity, description, 
                    source, embedding_vector)
                return row['id']
    
    async def batch_add_threat_ips(self, threat_ips: List[Dict[str, Any]]) -> Dict[str, int]:
        """여러 취약 IP 일괄 추가"""
        added = 0
        updated = 0
        failed = 0
        
        for ip_data in threat_ips:
            try:
                await self.add_threat_ip(
                    ip_address=ip_data['ip_address'],
                    threat_type=ip_data.get('threat_type', 'Unknown'),
                    severity=ip_data.get('severity', 'MEDIUM'),
                    description=ip_data.get('description', ''),
                    source=ip_data.get('source', 'batch_import'),
                )
                added += 1
            except Exception as e:
                print(f"IP 추가 실패 ({ip_data.get('ip_address')}): {e}")
                failed += 1
        
        return {
            "added": added,
            "updated": updated,
            "failed": failed,
            "total": len(threat_ips)
        }
    
    async def check_ip_in_threats(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """IP가 취약 IP 데이터베이스에 있는지 확인"""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT id, ip_address, threat_type, severity, description, 
                       source, first_seen, last_updated
                FROM threat_ips
                WHERE ip_address = $1 AND is_active = TRUE
            """, ip_address)
            
            if row:
                return dict(row)
            return None
    
    async def check_ips_in_threats(self, ip_addresses: List[str]) -> List[Dict[str, Any]]:
        """여러 IP를 한 번에 확인"""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT id, ip_address, threat_type, severity, description, 
                       source, first_seen, last_updated
                FROM threat_ips
                WHERE ip_address = ANY($1) AND is_active = TRUE
            """, ip_addresses)
            
            return [dict(row) for row in rows]
    
    async def semantic_search_threats(
        self,
        query: str,
        limit: int = 10,
        severity_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """시맨틱 검색으로 유사한 위협 찾기"""
        # 쿼리 임베딩 생성
        query_embedding = self.generate_embedding(query)
        
        # 벡터를 pgvector 형식으로 변환
        query_vector = f"[{','.join(map(str, query_embedding))}]"
        
        async with self.pool.acquire() as conn:
            # 기본 쿼리
            sql = """
                SELECT id, ip_address, threat_type, severity, description, 
                       source, first_seen, last_updated,
                       1 - (embedding <=> $1::vector) as similarity
                FROM threat_ips
                WHERE is_active = TRUE
            """
            params = [query_vector]
            param_count = 2
            
            # 심각도 필터
            if severity_filter:
                sql += f" AND severity = ${param_count}"
                params.append(severity_filter)
                param_count += 1
            
            sql += f" ORDER BY embedding <=> $1::vector LIMIT ${param_count}"
            params.append(limit)
            
            rows = await conn.fetch(sql, *params)
            
            return [dict(row) for row in rows]
    
    async def get_threat_statistics(self) -> Dict[str, Any]:
        """취약 IP 통계"""
        async with self.pool.acquire() as conn:
            # 총 개수
            total = await conn.fetchval(
                "SELECT COUNT(*) FROM threat_ips WHERE is_active = TRUE"
            )
            
            # 심각도별 분포
            severity_dist = await conn.fetch("""
                SELECT severity, COUNT(*) as count
                FROM threat_ips
                WHERE is_active = TRUE
                GROUP BY severity
                ORDER BY count DESC
            """)
            
            # 위협 유형별 분포
            type_dist = await conn.fetch("""
                SELECT threat_type, COUNT(*) as count
                FROM threat_ips
                WHERE is_active = TRUE
                GROUP BY threat_type
                ORDER BY count DESC
                LIMIT 10
            """)
            
            # 최근 추가된 IP
            recent = await conn.fetch("""
                SELECT ip_address, threat_type, severity, first_seen
                FROM threat_ips
                WHERE is_active = TRUE
                ORDER BY first_seen DESC
                LIMIT 5
            """)
            
            return {
                "total_ips": total,
                "severity_distribution": [dict(row) for row in severity_dist],
                "type_distribution": [dict(row) for row in type_dist],
                "recent_additions": [dict(row) for row in recent]
            }
    
    async def import_from_external_feeds(self) -> Dict[str, int]:
        """외부 피드에서 취약 IP 가져오기"""
        # 예시: AbuseIPDB, AlienVault OTX 등에서 데이터 가져오기
        # 여기서는 샘플 데이터로 대체
        
        sample_threats = [
            {
                "ip_address": "192.0.2.1",
                "threat_type": "malware_distribution",
                "severity": "HIGH",
                "description": "Known malware distribution server",
                "source": "sample_feed"
            },
            {
                "ip_address": "198.51.100.1",
                "threat_type": "phishing",
                "severity": "MEDIUM",
                "description": "Phishing campaign source",
                "source": "sample_feed"
            },
            {
                "ip_address": "203.0.113.1",
                "threat_type": "botnet_c2",
                "severity": "CRITICAL",
                "description": "Botnet command and control server",
                "source": "sample_feed"
            }
        ]
        
        result = await self.batch_add_threat_ips(sample_threats)
        print(f"외부 피드 가져오기 완료: {result}")
        
        return result
    
    async def deactivate_threat_ip(self, ip_address: str) -> bool:
        """취약 IP 비활성화"""
        async with self.pool.acquire() as conn:
            result = await conn.execute("""
                UPDATE threat_ips 
                SET is_active = FALSE, last_updated = CURRENT_TIMESTAMP
                WHERE ip_address = $1
            """, ip_address)
            
            return result != "UPDATE 0"

