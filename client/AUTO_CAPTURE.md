# 자동 패킷 캡처 및 전송 가이드

VMware 가상환경이나 서버에서 패킷을 자동으로 캡처하고 서버로 전송하는 방법입니다.

## 방법 1: Python 스크립트 직접 실행 (권장)

### 기본 사용법

```bash
# 기본 실행 (60초마다 100개 패킷 캡처)
sudo python3 -m client.auto_capture

# 또는
cd /path/to/packet-analyzer-mcp/client
sudo python3 auto_capture.py
```

### 옵션 설정

```bash
# 30초마다 50개 패킷 캡처
sudo python3 auto_capture.py --interval 30 --count 50

# HTTP 트래픽만 캡처
sudo python3 auto_capture.py --filter "tcp port 80"

# 특정 인터페이스에서 캡처
sudo python3 auto_capture.py --interface eth0

# 클라이언트 ID 지정
sudo python3 auto_capture.py --client-id vm-web-server-01

# 한 번만 실행하고 종료
sudo python3 auto_capture.py --once
```

### 백그라운드 실행

```bash
# 백그라운드로 실행
sudo nohup python3 auto_capture.py > auto_capture.log 2>&1 &

# 실행 확인
ps aux | grep auto_capture

# 로그 확인
tail -f auto_capture.log

# 종료
sudo pkill -f auto_capture.py
```

## 방법 2: Shell 스크립트 사용

### 설정

먼저 환경 변수를 설정합니다:

```bash
# 클라이언트 설정 파일 생성
cat > /path/to/packet-analyzer-mcp/client/.env << EOF
CLIENT_ID=vm-client-01
KAFKA_BROKERS=your_server_ip:9092
KAFKA_TOPIC=packet_topic
INTERFACE=any
PACKET_COUNT=100
INTERVAL=60
EOF
```

### 실행

```bash
# 스크립트 실행 권한 부여
cd /path/to/packet-analyzer-mcp/client
chmod +x start_auto_capture.sh stop_auto_capture.sh

# 시작
sudo ./start_auto_capture.sh

# 상태 확인
tail -f auto_capture.log

# 중지
sudo ./stop_auto_capture.sh
```

### 환경 변수로 설정 변경

```bash
# 환경 변수 설정하고 실행
export CLIENT_ID=vm-web-01
export INTERFACE=eth0
export PACKET_COUNT=200
export INTERVAL=30
sudo ./start_auto_capture.sh
```

## 방법 3: systemd 서비스 (Linux)

시스템 부팅 시 자동으로 시작되도록 설정합니다.

### 설치

```bash
# 1. 서비스 파일 편집
cd /path/to/packet-analyzer-mcp/client
nano packet_daemon.service

# 다음 항목들을 수정:
# - WorkingDirectory=/path/to/packet-analyzer-mcp/client
# - Environment="CLIENT_ID=vm-client-01"
# - Environment="KAFKA_BROKERS=your_server_ip:9092"

# 2. 서비스 파일 복사
sudo cp packet_daemon.service /etc/systemd/system/

# 3. systemd 재로드
sudo systemctl daemon-reload

# 4. 서비스 활성화 (부팅 시 자동 시작)
sudo systemctl enable packet_daemon

# 5. 서비스 시작
sudo systemctl start packet_daemon
```

### 관리

```bash
# 상태 확인
sudo systemctl status packet_daemon

# 로그 확인 (실시간)
sudo journalctl -u packet_daemon -f

# 로그 확인 (최근 50줄)
sudo journalctl -u packet_daemon -n 50

# 서비스 중지
sudo systemctl stop packet_daemon

# 서비스 재시작
sudo systemctl restart packet_daemon

# 부팅 시 자동 시작 비활성화
sudo systemctl disable packet_daemon
```

## 방법 4: cron 작업 (주기적 실행)

systemd 대신 cron을 사용할 수도 있습니다.

```bash
# crontab 편집
sudo crontab -e

# 5분마다 실행 (한 번만 캡처)
*/5 * * * * cd /path/to/packet-analyzer-mcp/client && python3 auto_capture.py --once >> auto_capture.log 2>&1

# 매시간 정각에 실행
0 * * * * cd /path/to/packet-analyzer-mcp/client && python3 auto_capture.py --once --count 500

# 매일 오전 2시에 실행
0 2 * * * cd /path/to/packet-analyzer-mcp/client && python3 auto_capture.py --once --count 1000
```

## VMware 가상환경 자동 시작 설정

### Ubuntu/Debian

```bash
# 1. systemd 서비스 설치 (위 방법 3 참조)
sudo systemctl enable packet_daemon

# 2. 또는 rc.local 사용
sudo nano /etc/rc.local

# 다음 내용 추가:
#!/bin/bash
cd /path/to/packet-analyzer-mcp/client
sudo -u your_user ./start_auto_capture.sh &
exit 0

# 실행 권한 부여
sudo chmod +x /etc/rc.local
```

### CentOS/RHEL

```bash
# systemd 서비스 사용 (위 방법 3 참조)
sudo systemctl enable packet_daemon
```

## 환경 변수 설정

자동 캡처 스크립트는 다음 환경 변수를 사용합니다:

```bash
# 클라이언트 설정
CLIENT_ID=vm-client-01              # 클라이언트 ID (기본값: 호스트명)

# Kafka 설정
KAFKA_BROKERS=server_ip:9092        # Kafka 브로커 주소
KAFKA_TOPIC=packet_topic            # Kafka 토픽 이름

# 캡처 설정 (선택사항)
INTERFACE=any                       # 네트워크 인터페이스
PACKET_COUNT=100                    # 한 번에 캡처할 패킷 수
INTERVAL=60                         # 캡처 간격 (초)
```

`.env` 파일이나 시스템 환경 변수로 설정할 수 있습니다.

## 문제 해결

### Permission Denied

```bash
# sudo로 실행
sudo python3 auto_capture.py

# 또는 tcpdump에 권한 부여
sudo setcap cap_net_raw,cap_net_admin=eip $(which tcpdump)
```

### 캡처된 패킷이 없음

```bash
# 1. 네트워크 인터페이스 확인
ip link show

# 2. 트래픽 생성하여 테스트
ping 8.8.8.8 &
sudo python3 auto_capture.py --once --count 10

# 3. 필터 없이 테스트
sudo python3 auto_capture.py --once --filter ""
```

### Kafka 연결 실패

```bash
# 1. Kafka 서버 연결 확인
telnet your_server_ip 9092

# 2. 방화벽 확인
sudo ufw status
sudo firewall-cmd --list-all

# 3. 환경 변수 확인
echo $KAFKA_BROKERS
```

### 프로세스가 멈추지 않음

```bash
# 모든 관련 프로세스 종료
sudo pkill -f auto_capture.py
sudo pkill -f tcpdump
```

## 모니터링

### 로그 확인

```bash
# 자동 캡처 로그
tail -f /path/to/packet-analyzer-mcp/client/auto_capture.log

# systemd 로그
sudo journalctl -u packet_daemon -f

# 로그 파일 크기 제한
# logrotate 설정 예시
sudo nano /etc/logrotate.d/packet-capture

/path/to/packet-analyzer-mcp/client/auto_capture.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
}
```

### 성능 모니터링

```bash
# CPU/메모리 사용량 확인
top -p $(pgrep -f auto_capture)

# 네트워크 사용량 확인
iftop
nethogs
```

## 권장 설정

### 일반 네트워크 모니터링

```bash
sudo python3 auto_capture.py \
    --interval 60 \
    --count 100
```

### 웹 서버 모니터링

```bash
sudo python3 auto_capture.py \
    --filter "tcp port 80 or tcp port 443" \
    --interval 30 \
    --count 200
```

### 보안 모니터링 (포트 스캔 탐지)

```bash
sudo python3 auto_capture.py \
    --filter "tcp[tcpflags] & (tcp-syn) != 0" \
    --interval 10 \
    --count 500
```

### 특정 호스트 모니터링

```bash
sudo python3 auto_capture.py \
    --filter "host 192.168.1.100" \
    --interval 30 \
    --count 300
```

## 성능 최적화

### 패킷 수 조정

- **낮은 트래픽 환경**: `--count 50 --interval 120`
- **보통 트래픽 환경**: `--count 100 --interval 60`
- **높은 트래픽 환경**: `--count 200 --interval 30`

### 필터 사용

불필요한 트래픽을 제외하여 성능 향상:

```bash
# 로컬 트래픽 제외
--filter "not host 127.0.0.1"

# ARP, DHCP 제외
--filter "not arp and not port 67 and not port 68"

# 관심 트래픽만 캡처
--filter "tcp or udp"
```

## 보안 고려사항

1. **sudo 권한 제한**: sudoers 파일에서 tcpdump만 허용
2. **로그 보안**: 로그 파일에 민감한 정보가 포함될 수 있음
3. **네트워크 격리**: 신뢰할 수 없는 네트워크에서 주의
4. **데이터 보관**: 정기적으로 로그 삭제 또는 아카이브

