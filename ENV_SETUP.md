# 환경 변수 설정 가이드

## 빠른 설정

### 1. 자동 설정 스크립트 실행
```bash
./setup-env.sh
```

### 2. 수동 설정

#### 서버 환경 변수 (`server/.env`)
```bash
# PostgreSQL 설정
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=packet_analyzer
POSTGRES_USER=packet_user
POSTGRES_PASSWORD=packet_password

# Kafka 설정
KAFKA_BROKERS=localhost:9092
KAFKA_TOPIC=packet_topic
KAFKA_GROUP_ID=packet_analyzer_group

# 외부 API 키 (선택사항)
NVD_API_KEY=
ABUSEIPDB_API_KEY=
```

#### 클라이언트 환경 변수 (`client/.env`)
```bash
# Kafka 설정 (서버 주소)
KAFKA_BROKERS=localhost:9092
KAFKA_TOPIC=packet_topic

# 클라이언트 ID (선택사항, 기본값은 호스트명)
CLIENT_ID=
```

## 설정 옵션

### PostgreSQL 설정
- `POSTGRES_HOST`: PostgreSQL 서버 주소 (기본값: localhost)
- `POSTGRES_PORT`: PostgreSQL 포트 (기본값: 5432)
- `POSTGRES_DB`: 데이터베이스 이름 (기본값: packet_analyzer)
- `POSTGRES_USER`: 사용자 이름 (기본값: packet_user)
- `POSTGRES_PASSWORD`: 비밀번호 (기본값: packet_password)

### Kafka 설정
- `KAFKA_BROKERS`: Kafka 브로커 주소 (기본값: localhost:9092)
- `KAFKA_TOPIC`: 토픽 이름 (기본값: packet_topic)
- `KAFKA_GROUP_ID`: 컨슈머 그룹 ID (기본값: packet_analyzer_group)

### 외부 API 키 (선택사항)
- `NVD_API_KEY`: NVD CVE API 키
- `ABUSEIPDB_API_KEY`: AbuseIPDB API 키

### 클라이언트 설정
- `CLIENT_ID`: 클라이언트 식별자 (기본값: 호스트명)

## 원격 서버 사용

### 서버가 다른 머신에 있는 경우
```bash
# server/.env
POSTGRES_HOST=192.168.1.100
KAFKA_BROKERS=192.168.1.100:9092

# client/.env
KAFKA_BROKERS=192.168.1.100:9092
CLIENT_ID=laptop-01
```

### Docker Compose 사용
```bash
# docker-compose.yml의 서비스 이름 사용
POSTGRES_HOST=postgres
KAFKA_BROKERS=kafka:29092
```

## 보안 고려사항

1. **프로덕션 환경에서는 강력한 비밀번호 사용**
2. **API 키는 환경 변수로만 관리**
3. **`.env` 파일은 버전 관리에 포함하지 않음**
4. **방화벽 설정으로 불필요한 포트 차단**

## 문제 해결

### 환경 변수가 로드되지 않는 경우
```bash
# 파일 존재 확인
ls -la server/.env client/.env

# 권한 확인
chmod 600 server/.env client/.env

# 내용 확인
cat server/.env
```

### 연결 실패 시
```bash
# 포트 확인
telnet localhost 5432  # PostgreSQL
telnet localhost 9092  # Kafka

# 서비스 상태 확인
docker-compose ps
```

