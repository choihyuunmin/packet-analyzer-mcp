#!/bin/bash
# 자동 패킷 캡처 중지 스크립트

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="${SCRIPT_DIR}/auto_capture.pid"

echo "=== 자동 패킷 캡처 중지 ==="

if [ ! -f "${PID_FILE}" ]; then
    echo "실행 중인 프로세스가 없습니다."
    exit 1
fi

PID=$(cat "${PID_FILE}")

if ps -p "${PID}" > /dev/null 2>&1; then
    echo "프로세스 종료 중 (PID: ${PID})..."
    kill -TERM "${PID}"
    
    # 종료 대기
    for i in {1..10}; do
        if ! ps -p "${PID}" > /dev/null 2>&1; then
            echo "정상 종료됨"
            rm -f "${PID_FILE}"
            exit 0
        fi
        sleep 1
    done
    
    # 강제 종료
    echo "강제 종료 중..."
    kill -KILL "${PID}"
    rm -f "${PID_FILE}"
    echo "종료됨"
else
    echo "프로세스가 이미 종료되었습니다."
    rm -f "${PID_FILE}"
fi

