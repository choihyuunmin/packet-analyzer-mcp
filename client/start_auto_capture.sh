#!/bin/bash
# 자동 패킷 캡처 시작 스크립트
# VMware 가상환경에서 부팅 시 자동 실행하도록 설정할 수 있습니다.

# 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${SCRIPT_DIR}/auto_capture.log"
PID_FILE="${SCRIPT_DIR}/auto_capture.pid"

# 환경 변수 설정
export CLIENT_ID="${CLIENT_ID:-vm-client-01}"
export KAFKA_BROKERS="${KAFKA_BROKERS:-localhost:9092}"
export KAFKA_TOPIC="${KAFKA_TOPIC:-packet_topic}"

# 기본 설정
INTERFACE="${INTERFACE:-any}"
FILTER="${FILTER:-}"
PACKET_COUNT="${PACKET_COUNT:-100}"
INTERVAL="${INTERVAL:-60}"

echo "=== 자동 패킷 캡처 시작 ==="
echo "클라이언트 ID: ${CLIENT_ID}"
echo "인터페이스: ${INTERFACE}"
echo "패킷 수: ${PACKET_COUNT}"
echo "간격: ${INTERVAL}초"
echo "로그 파일: ${LOG_FILE}"

# 이미 실행 중인지 확인
if [ -f "${PID_FILE}" ]; then
    OLD_PID=$(cat "${PID_FILE}")
    if ps -p "${OLD_PID}" > /dev/null 2>&1; then
        echo "이미 실행 중입니다 (PID: ${OLD_PID})"
        exit 1
    else
        echo "기존 PID 파일 삭제"
        rm -f "${PID_FILE}"
    fi
fi

# Python 가상환경 활성화 (있는 경우)
if [ -f "${SCRIPT_DIR}/../.venv/bin/activate" ]; then
    source "${SCRIPT_DIR}/../.venv/bin/activate"
fi

# 자동 캡처 시작 (백그라운드)
cd "${SCRIPT_DIR}"
nohup python3 auto_capture.py \
    --interface "${INTERFACE}" \
    --filter "${FILTER}" \
    --count "${PACKET_COUNT}" \
    --interval "${INTERVAL}" \
    > "${LOG_FILE}" 2>&1 &

PID=$!
echo ${PID} > "${PID_FILE}"

echo "시작됨 (PID: ${PID})"
echo "로그 확인: tail -f ${LOG_FILE}"
echo "중지: ${SCRIPT_DIR}/stop_auto_capture.sh"

