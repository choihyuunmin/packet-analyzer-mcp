# Packet Analyzer Server

네트워크 패킷 분석 서버 MCP입니다. RabbitMQ를 통해 클라이언트로부터 패킷 데이터를 수집하고, PostgreSQL에 저장한 후 외부 보안 컨텍스트(CVE, MITRE ATT&CK, 위협 인텔리전스)를 활용하여 분석합니다.

## 기능

- RabbitMQ를 통한 패킷 데이터 수집
- PostgreSQL 데이터베이스에 패킷 저장
- 외부 보안 API를 활용한 패킷 분석
  - NVD CVE 데이터베이스
  - MITRE ATT&CK 프레임워크
  - AbuseIPDB 위협 인텔리전스
- MCP 도구를 통한 패킷 조회 및 분석

## 요구사항

### 시스템 요구사항

- Python 3.11 이상
- PostgreSQL 12 이상
- RabbitMQ 3.8 이상

### Python 패키지

```bash
pip install mcp asyncpg pika requests python-dotenv
```

또는 프로젝트 루트에서:

```bash
uv sync
```

## 설치 및 설정

### 1. PostgreSQL 설정

PostgreSQL을 설치하고 데이터베이스를 생성합니다:

```sql
CREATE DATABASE packet_analyzer;
CREATE USER packet_user WITH PASSWORD 'your_password';
GRANT ALL PRIVILEGES ON DATABASE packet_analyzer TO packet_user;
```

### 2. Kafka 설정

Docker Compose를 사용하여 Kafka를 실행합니다:

```bash
# 프로젝트 루트에서 실행
docker-compose up -d kafka zookeeper

# 또는 개별 설치
# Ubuntu/Debian
sudo apt-get install kafka zookeeper

# macOS
brew install kafka
brew services start zookeeper
brew services start kafka
```

Kafka UI로 관리 콘솔에 접근할 수 있습니다:
- http://localhost:8080

### 3. 환경 변수 설정

서버 디렉토리에 `.env` 파일을 생성합니다:

```bash
# PostgreSQL 설정
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=packet_analyzer
POSTGRES_USER=packet_user
POSTGRES_PASSWORD=your_password

# Kafka 설정
KAFKA_BROKERS=localhost:9092
KAFKA_TOPIC=packet_topic
KAFKA_GROUP_ID=packet_analyzer_group

# 외부 API 키 (선택사항)
NVD_API_KEY=your_nvd_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
```

### 4. 외부 API 키 발급 (선택사항)

더 나은 성능과 높은 API 호출 제한을 위해 API 키를 발급받을 수 있습니다:

- **NVD API**: https://nvd.nist.gov/developers/request-an-api-key
- **AbuseIPDB API**: https://www.abuseipdb.com/api

API 키가 없어도 서버는 작동하지만 제한된 기능으로 동작합니다.

## 실행

### MCP 서버로 실행

```bash
python -m server.server
```

또는 설치된 명령어 사용:

```bash
packet-analyzer-server
```

### Claude Desktop에서 사용

Claude Desktop의 설정 파일에 추가:

**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "packet-analyzer-server": {
      "command": "python",
      "args": ["-m", "server.server"],
      "cwd": "/path/to/packet-analyzer-mcp",
      "env": {
        "POSTGRES_HOST": "localhost",
        "POSTGRES_DB": "packet_analyzer",
        "POSTGRES_USER": "packet_user",
        "POSTGRES_PASSWORD": "your_password",
        "RABBITMQ_HOST": "localhost",
        "RABBITMQ_USER": "guest",
        "RABBITMQ_PASSWORD": "guest"
      }
    }
  }
}
```

## MCP 도구

### analyze_packets

저장된 패킷을 분석합니다.

**매개변수:**
- `start_time` (선택): 시작 시간 (ISO 8601 형식)
- `end_time` (선택): 종료 시간
- `source_ip` (선택): 출발지 IP 주소
- `dest_ip` (선택): 목적지 IP 주소
- `protocol` (선택): 프로토콜 (TCP, UDP, ICMP)
- `limit` (선택): 최대 결과 수 (기본값: 100)

**사용 예:**
```
최근 1시간 동안의 패킷을 분석해줘
```

### query_threats

특정 IP 주소에 대한 위협 정보를 조회합니다.

**매개변수:**
- `ip_address` (필수): 조회할 IP 주소

**사용 예:**
```
192.168.1.100 IP 주소의 위협 정보를 알려줘
```

### get_statistics

패킷 통계를 조회합니다.

**매개변수:**
- `start_time` (선택): 시작 시간
- `end_time` (선택): 종료 시간

**사용 예:**
```
오늘 패킷 통계를 보여줘
```

### search_cve

CVE 데이터베이스에서 취약점을 검색합니다.

**매개변수:**
- `keyword` (선택): 검색 키워드
- `cve_id` (선택): 특정 CVE ID
- `limit` (선택): 최대 결과 수

**사용 예:**
```
SMB 관련 CVE를 검색해줘
CVE-2021-44228에 대해 알려줘
```

### check_mitre_technique

MITRE ATT&CK 기법을 검색합니다.

**매개변수:**
- `keyword` (선택): 검색 키워드
- `technique_id` (선택): 특정 기법 ID

**사용 예:**
```
port scanning 관련 MITRE ATT&CK 기법을 알려줘
```

### get_recent_threats

최근 탐지된 위협을 조회합니다.

**매개변수:**
- `severity` (선택): 심각도 (LOW, MEDIUM, HIGH, CRITICAL)
- `limit` (선택): 최대 결과 수

**사용 예:**
```
최근 HIGH 심각도 위협을 보여줘
```

### check_packet_ips_in_threat_db

수신한 패킷의 IP 주소가 취약 IP 데이터베이스에 있는지 확인합니다.

**매개변수:**
- `start_time` (선택): 시작 시간
- `end_time` (선택): 종료 시간
- `limit` (선택): 확인할 최대 패킷 수

**사용 예:**
```
최근 1시간 동안의 패킷에서 취약 IP가 있는지 확인해줘
```

### add_threat_ip

취약 IP를 데이터베이스에 추가합니다.

**매개변수:**
- `ip_address` (필수): IP 주소
- `threat_type` (필수): 위협 유형
- `severity` (필수): 심각도
- `description` (필수): 설명
- `source` (선택): 출처

**사용 예:**
```
192.168.1.100 IP를 malware 위협으로 HIGH 심각도로 추가해줘
```

### search_threat_ips

시맨틱 검색으로 유사한 취약 IP를 찾습니다.

**매개변수:**
- `query` (필수): 검색 쿼리
- `severity` (선택): 심각도 필터
- `limit` (선택): 최대 결과 수

**사용 예:**
```
botnet 관련 취약 IP를 검색해줘
```

### get_threat_ip_statistics

취약 IP 데이터베이스 통계를 조회합니다.

**사용 예:**
```
취약 IP 통계를 보여줘
```

### import_threat_feeds

외부 위협 피드에서 취약 IP 정보를 가져옵니다.

**사용 예:**
```
외부 위협 피드를 가져와줘
```

## 데이터베이스 스키마

### packets 테이블

패킷 원본 데이터를 저장합니다.

| 컬럼 | 타입 | 설명 |
|------|------|------|
| id | SERIAL | 기본 키 |
| timestamp | TIMESTAMP | 패킷 타임스탬프 |
| client_id | VARCHAR(255) | 클라이언트 ID |
| source_ip | VARCHAR(45) | 출발지 IP |
| dest_ip | VARCHAR(45) | 목적지 IP |
| source_port | INTEGER | 출발지 포트 |
| dest_port | INTEGER | 목적지 포트 |
| protocol | VARCHAR(20) | 프로토콜 |
| packet_size | INTEGER | 패킷 크기 |
| payload | TEXT | 페이로드 |
| flags | VARCHAR(100) | TCP 플래그 |
| raw_data | JSONB | 원본 데이터 |

### analysis_results 테이블

패킷 분석 결과를 저장합니다.

| 컬럼 | 타입 | 설명 |
|------|------|------|
| id | SERIAL | 기본 키 |
| packet_id | INTEGER | 패킷 ID (외래 키) |
| threat_type | VARCHAR(100) | 위협 유형 |
| severity | VARCHAR(20) | 심각도 |
| cve_id | VARCHAR(50) | 관련 CVE ID |
| mitre_technique | VARCHAR(50) | MITRE ATT&CK 기법 |
| description | TEXT | 설명 |
| recommendation | TEXT | 권고사항 |
| analyzed_at | TIMESTAMP | 분석 시간 |

### threat_ips 테이블 (RAG 시스템)

취약 IP 정보를 저장합니다.

| 컬럼 | 타입 | 설명 |
|------|------|------|
| id | SERIAL | 기본 키 |
| ip_address | VARCHAR(45) | IP 주소 (UNIQUE) |
| threat_type | VARCHAR(100) | 위협 유형 |
| severity | VARCHAR(20) | 심각도 |
| description | TEXT | 설명 |
| source | VARCHAR(100) | 출처 |
| metadata | JSONB | 추가 메타데이터 |
| embedding | vector(384) | 임베딩 벡터 |
| first_seen | TIMESTAMP | 최초 발견 시간 |
| last_updated | TIMESTAMP | 마지막 업데이트 |
| is_active | BOOLEAN | 활성 상태 |

## 아키텍처

```
클라이언트들 → Kafka → 서버 (컨슈머) → PostgreSQL
                              ↓
                        패킷 분석기
                              ↓
                    외부 보안 API
                    (CVE, MITRE, AbuseIPDB)
                              ↓
                        분석 결과 저장
                              ↓
                    RAG 시스템 (취약 IP DB)
                    (벡터 검색, 시맨틱 매칭)
```

## 문제 해결

### Kafka 연결 실패

- Kafka 서비스가 실행 중인지 확인
- 포트 9092가 열려 있는지 확인
- 토픽이 자동 생성되도록 설정 확인

### PostgreSQL 연결 실패

- PostgreSQL 서비스가 실행 중인지 확인
- 데이터베이스와 사용자가 생성되었는지 확인
- 연결 정보가 올바른지 확인

### API 요청 제한

- NVD API는 무료 사용 시 요청 제한이 있습니다
- API 키를 발급받아 제한을 늘릴 수 있습니다

## 라이선스

MIT License

