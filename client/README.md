# Packet Analyzer Client

네트워크 패킷 캡처 클라이언트 MCP입니다. 각 호스트에서 tcpdump를 사용하여 패킷을 캡처하고, Scapy로 파싱한 후 RabbitMQ를 통해 서버로 전송합니다.

## 기능

- tcpdump를 사용한 실시간 패킷 캡처
- Scapy를 사용한 패킷 파싱
- RabbitMQ를 통한 서버로 패킷 전송
- pcap 파일 파싱 및 전송
- MCP 도구를 통한 캡처 제어

## 요구사항

### 시스템 요구사항

- Python 3.11 이상
- tcpdump (대부분의 Linux/macOS에 기본 설치됨)
- sudo 권한 (패킷 캡처에 필요)
- RabbitMQ 서버 접근 권한

### Python 패키지

```bash
pip install mcp pika scapy python-dotenv
```

또는 프로젝트 루트에서:

```bash
uv sync
```

## 설치 및 설정

### 1. tcpdump 설치 확인

```bash
# Linux
sudo apt-get install tcpdump

# macOS (기본 설치되어 있음)
which tcpdump
```

### 2. sudo 권한 설정 (선택사항)

매번 비밀번호를 입력하지 않으려면 sudoers 파일을 수정할 수 있습니다:

```bash
sudo visudo
```

다음 줄을 추가 (주의: 보안 위험이 있을 수 있습니다):

```
your_username ALL=(ALL) NOPASSWD: /usr/sbin/tcpdump
```

또는 더 안전한 방법으로 tcpdump에 권한을 부여:

```bash
# Linux
sudo setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

# 이 방법을 사용하면 sudo 없이 tcpdump 실행 가능
```

### 3. 환경 변수 설정

클라이언트 디렉토리에 `.env` 파일을 생성합니다:

```bash
# Kafka 설정 (서버 주소)
KAFKA_BROKERS=your_server_ip:9092
KAFKA_TOPIC=packet_topic

# 클라이언트 ID (선택사항, 기본값은 호스트명)
CLIENT_ID=laptop-client-01
```

### 4. Kafka 서버 연결 확인

서버에 Kafka가 실행 중이고 클라이언트에서 접근 가능한지 확인합니다:

```bash
# 포트 확인
telnet your_server_ip 9092

# 또는
nc -zv your_server_ip 9092
```

## 실행

### MCP 서버로 실행

```bash
python -m client.client
```

또는 설치된 명령어 사용:

```bash
packet-analyzer-client
```

### 자동 패킷 캡처 (권장 - VMware 가상환경용)

패킷을 자동으로 캡처하고 서버로 전송하려면:

```bash
# 기본 실행 (60초마다 100개 패킷)
sudo python3 -m client.auto_capture

# 옵션 지정
sudo python3 -m client.auto_capture --interval 30 --count 50 --filter "tcp port 80"

# 백그라운드 실행
sudo nohup python3 -m client.auto_capture > auto_capture.log 2>&1 &
```

**더 많은 옵션은 [AUTO_CAPTURE.md](AUTO_CAPTURE.md)를 참조하세요.**

### Claude Desktop에서 사용

Claude Desktop의 설정 파일에 추가:

**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "packet-analyzer-client": {
      "command": "python",
      "args": ["-m", "client.client"],
      "cwd": "/path/to/packet-analyzer-mcp",
      "env": {
        "RABBITMQ_HOST": "your_server_ip",
        "RABBITMQ_USER": "guest",
        "RABBITMQ_PASSWORD": "guest",
        "CLIENT_ID": "my-laptop"
      }
    }
  }
}
```

## MCP 도구

### start_capture

네트워크 패킷 캡처를 시작합니다.

**매개변수:**
- `interface` (선택): 네트워크 인터페이스 (기본값: any)
- `filter` (선택): BPF 필터 표현식
- `duration` (선택): 캡처 기간 (초)
- `packet_count` (선택): 캡처할 패킷 수
- `output_file` (선택): 출력 파일명

**사용 예:**
```
eth0 인터페이스에서 TCP 포트 80 패킷을 100개 캡처해줘
모든 인터페이스에서 30초 동안 패킷을 캡처해줘
```

### stop_capture

진행 중인 패킷 캡처를 중지합니다.

**사용 예:**
```
패킷 캡처를 중지해줘
```

### capture_status

현재 캡처 상태를 확인합니다.

**사용 예:**
```
현재 캡처 상태를 알려줘
```

### capture_and_send

패킷을 캡처하고 즉시 서버로 전송합니다.

**매개변수:**
- `interface` (선택): 네트워크 인터페이스
- `filter` (선택): BPF 필터 표현식
- `packet_count` (선택): 캡처할 패킷 수 (기본값: 100)

**사용 예:**
```
패킷 100개를 캡처해서 서버로 전송해줘
HTTP 트래픽을 50개 캡처해서 전송해줘 (filter: tcp port 80)
```

### send_pcap_file

기존 pcap 파일을 파싱하여 서버로 전송합니다.

**매개변수:**
- `pcap_file` (필수): pcap 파일 경로

**사용 예:**
```
/home/user/capture.pcap 파일을 서버로 전송해줘
```

### list_interfaces

사용 가능한 네트워크 인터페이스 목록을 조회합니다.

**사용 예:**
```
사용 가능한 네트워크 인터페이스를 보여줘
```

### test_connection

Kafka 서버 연결을 테스트합니다.

**사용 예:**
```
서버 연결을 테스트해줘
```

## BPF 필터 표현식 예제

BPF (Berkeley Packet Filter)는 패킷을 필터링하는 강력한 언어입니다.

### 기본 예제

```bash
# 특정 호스트
host 192.168.1.1

# 특정 네트워크
net 192.168.1.0/24

# 특정 포트
port 80
port 443

# 프로토콜
tcp
udp
icmp

# 조합
tcp port 80
tcp and host 192.168.1.1
tcp and (port 80 or port 443)
not arp
```

### 고급 예제

```bash
# HTTP 트래픽
tcp port 80 or tcp port 8080

# SSH 트래픽
tcp port 22

# DNS 쿼리
udp port 53

# 특정 IP로/부터
src host 192.168.1.100
dst host 192.168.1.100

# 포트 범위
portrange 1000-2000

# ICMP ping
icmp[icmptype] == icmp-echo

# SYN 패킷 (포트 스캔)
tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0
```

## 일반적인 사용 시나리오

### 1. 웹 트래픽 분석

```
capture_and_send를 사용해서 tcp port 80 필터로 100개 패킷을 캡처하고 전송해줘
```

### 2. 의심스러운 포트 스캔 탐지

```
tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0 필터로 패킷을 캡처해줘
```

### 3. 특정 호스트 모니터링

```
host 192.168.1.100 필터로 300개 패킷을 캡처해서 전송해줘
```

### 4. 기존 캡처 파일 분석

```
/var/log/capture.pcap 파일을 서버로 전송해줘
```

## 문제 해결

### Permission Denied 에러

패킷 캡처는 관리자 권한이 필요합니다:

1. sudo 권한 확인
2. tcpdump에 권한 부여 (setcap)
3. 사용자를 관련 그룹에 추가

### No suitable device found

- 네트워크 인터페이스 이름 확인
- `list_interfaces` 도구 사용
- `any` 인터페이스 시도

### RabbitMQ 연결 실패

1. 서버 IP와 포트 확인
2. 방화벽 설정 확인
3. RabbitMQ 사용자 권한 확인
4. `test_connection` 도구로 테스트

### 패킷이 캡처되지 않음

1. 필터 표현식 확인
2. 네트워크 트래픽 존재 확인
3. 인터페이스가 활성화되어 있는지 확인
4. 무선 인터페이스의 경우 모니터 모드 확인

## 보안 고려사항

- 패킷 캡처는 네트워크의 모든 트래픽을 볼 수 있으므로 신중하게 사용해야 합니다
- 민감한 정보(비밀번호, 개인정보 등)가 포함될 수 있습니다
- 조직의 보안 정책을 준수하세요
- 캡처한 데이터는 안전하게 보관하세요
- 불필요한 데이터는 즉시 삭제하세요

## 성능 최적화

### 필터 사용

관심 있는 트래픽만 캡처하면 성능이 향상됩니다:

```bash
# 나쁜 예: 모든 트래픽 캡처
# 좋은 예: 필요한 트래픽만 캡처
tcp port 80 or tcp port 443
```

### 패킷 수 제한

불필요하게 많은 패킷을 캡처하지 마세요:

```python
packet_count=100  # 테스트에 충분
packet_count=1000  # 자세한 분석
```

### 배치 전송

개별 전송보다 배치 전송이 효율적입니다:

```python
# capture_and_send는 자동으로 배치 전송 사용
```

## 라이선스

MIT License

