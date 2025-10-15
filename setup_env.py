#!/usr/bin/env python3
"""
환경 변수 설정 도구
.env 파일을 생성하고 설정을 도와주는 스크립트
"""

import os
import sys
from pathlib import Path


def create_env_file(file_path: str, content: str):
    """환경 변수 파일 생성"""
    try:
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        print(f"{file_path} 파일 생성 완료")
        return True
    except Exception as e:
        print(f"{file_path} 파일 생성 실패: {e}")
        return False


def get_user_input(prompt: str, default: str = "") -> str:
    """사용자 입력 받기"""
    if default:
        user_input = input(f"{prompt} (기본값: {default}): ").strip()
        return user_input if user_input else default
    else:
        return input(f"{prompt}: ").strip()


def setup_server_env():
    """서버 환경 변수 설정"""
    print("\n서버 환경 변수 설정")
    print("=" * 40)
    
    # PostgreSQL 설정
    postgres_host = get_user_input("PostgreSQL 호스트", "localhost")
    postgres_port = get_user_input("PostgreSQL 포트", "5432")
    postgres_db = get_user_input("데이터베이스 이름", "packet_analyzer")
    postgres_user = get_user_input("사용자 이름", "packet_user")
    postgres_password = get_user_input("비밀번호", "packet_password")
    
    # Kafka 설정
    kafka_brokers = get_user_input("Kafka 브로커", "localhost:9092")
    kafka_topic = get_user_input("Kafka 토픽", "packet_topic")
    kafka_group_id = get_user_input("컨슈머 그룹 ID", "packet_analyzer_group")
    
    # 외부 API 키
    print("\n외부 API 키 설정 (선택사항)")
    nvd_api_key = get_user_input("NVD API 키", "")
    abuseipdb_api_key = get_user_input("AbuseIPDB API 키", "")
    
    # 환경 변수 파일 내용
    content = f"""# PostgreSQL 설정
POSTGRES_HOST={postgres_host}
POSTGRES_PORT={postgres_port}
POSTGRES_DB={postgres_db}
POSTGRES_USER={postgres_user}
POSTGRES_PASSWORD={postgres_password}

# Kafka 설정
KAFKA_BROKERS={kafka_brokers}
KAFKA_TOPIC={kafka_topic}
KAFKA_GROUP_ID={kafka_group_id}

# 외부 API 키 (선택사항)
NVD_API_KEY={nvd_api_key}
ABUSEIPDB_API_KEY={abuseipdb_api_key}
"""
    
    return create_env_file("server/.env", content)


def setup_client_env():
    """클라이언트 환경 변수 설정"""
    print("\n클라이언트 환경 변수 설정")
    print("=" * 40)
    
    # Kafka 설정
    kafka_brokers = get_user_input("Kafka 브로커 (서버 주소)", "localhost:9092")
    kafka_topic = get_user_input("Kafka 토픽", "packet_topic")
    
    # 클라이언트 ID
    client_id = get_user_input("클라이언트 ID", "")
    
    # 환경 변수 파일 내용
    content = f"""# Kafka 설정 (서버 주소)
KAFKA_BROKERS={kafka_brokers}
KAFKA_TOPIC={kafka_topic}

# 클라이언트 ID (선택사항, 기본값은 호스트명)
CLIENT_ID={client_id}
"""
    
    return create_env_file("client/.env", content)


def setup_default_env():
    """기본값으로 환경 변수 파일 생성"""
    print("\n기본값으로 환경 변수 파일 생성")
    print("=" * 40)
    
    # 서버 환경 변수
    server_content = """# PostgreSQL 설정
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
"""
    
    # 클라이언트 환경 변수
    client_content = """# Kafka 설정 (서버 주소)
KAFKA_BROKERS=localhost:9092
KAFKA_TOPIC=packet_topic

# 클라이언트 ID (선택사항, 기본값은 호스트명)
CLIENT_ID=
"""
    
    success = True
    success &= create_env_file("server/.env", server_content)
    success &= create_env_file("client/.env", client_content)
    
    return success


def main():
    """메인 함수"""
    print("Packet Analyzer MCP 환경 변수 설정 도구")
    print("=" * 50)
    
    # 디렉토리 확인
    if not Path("server").exists() or not Path("client").exists():
        print("server/ 또는 client/ 디렉토리를 찾을 수 없습니다.")
        print("프로젝트 루트 디렉토리에서 실행하세요.")
        sys.exit(1)
    
    print("\n설정 방법을 선택하세요:")
    print("1. 대화형 설정 (권장)")
    print("2. 기본값으로 설정")
    print("3. 종료")
    
    while True:
        choice = input("\n선택 (1-3): ").strip()
        
        if choice == "1":
            success = True
            success &= setup_server_env()
            success &= setup_client_env()
            break
        elif choice == "2":
            success = setup_default_env()
            break
        elif choice == "3":
            print("설정을 취소했습니다.")
            sys.exit(0)
        else:
            print("잘못된 선택입니다. 1, 2, 또는 3을 입력하세요.")
    
    if success:
        print("\n환경 변수 설정 완료!")
        print("\n다음 단계:")
        print("1. docker-compose up -d  # 인프라 시작")
        print("2. python -m server.server  # 서버 시작")
        print("3. python -m client.client  # 클라이언트 시작")
        print("\nAPI 키가 필요한 경우:")
        print("- NVD API: https://nvd.nist.gov/developers/request-an-api-key")
        print("- AbuseIPDB API: https://www.abuseipdb.com/api")
    else:
        print("\n환경 변수 설정 중 오류가 발생했습니다.")
        sys.exit(1)


if __name__ == "__main__":
    main()
