"""자동 패킷 캡처 및 전송 스크립트

이 스크립트는 주기적으로 패킷을 캡처하고 서버로 자동 전송합니다.
VMware 가상환경이나 독립 실행 환경에서 사용할 수 있습니다.
"""
import os
import time
import signal
import sys
import logging
from datetime import datetime
from typing import Optional
from packet_capture import PacketCapture
from message_queue import PacketProducerContext

# 로깅 설정
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('auto_capture.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class AutoPacketCapture:
    """자동 패킷 캡처 및 전송"""
    
    def __init__(
        self,
        client_id: Optional[str] = None,
        interface: str = "any",
        filter_expr: str = "",
        packet_count: int = 100,
        interval: int = 60,
        continuous: bool = True
    ):
        """
        초기화
        
        Args:
            client_id: 클라이언트 ID (기본값: 호스트명)
            interface: 네트워크 인터페이스 (기본값: any)
            filter_expr: BPF 필터 표현식
            packet_count: 한 번에 캡처할 패킷 수 (기본값: 100)
            interval: 캡처 간격 (초, 기본값: 60)
            continuous: 연속 실행 여부 (기본값: True)
        """
        import socket
        self.client_id = client_id or os.getenv("CLIENT_ID", socket.gethostname())
        self.interface = interface
        self.filter_expr = filter_expr
        self.packet_count = packet_count
        self.interval = interval
        self.continuous = continuous
        self.running = False
        
        # 패킷 캡처 인스턴스
        self.capturer = PacketCapture(self.client_id)
        
        # 시그널 핸들러 등록
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """시그널 핸들러 (Ctrl+C, kill 등)"""
        logger.info(f"시그널 {signum} 수신. 종료 중...")
        self.running = False
        sys.exit(0)
    
    def capture_and_send_once(self) -> dict:
        """한 번 캡처하고 전송"""
        try:
            logger.info(f"패킷 캡처 시작 (interface={self.interface}, filter={self.filter_expr}, count={self.packet_count})")
            
            # 패킷 캡처
            packets = self.capturer.capture_and_parse(
                interface=self.interface,
                filter_expr=self.filter_expr,
                packet_count=self.packet_count
            )
            
            if not packets:
                logger.warning("캡처된 패킷이 없습니다. sudo 권한을 확인하세요.")
                return {
                    "status": "error",
                    "message": "캡처된 패킷 없음"
                }
            
            logger.info(f"패킷 {len(packets)}개 캡처 완료")
            
            # 서버로 전송
            with PacketProducerContext() as producer:
                result = producer.send_packets_batch(packets)
            
            logger.info(f"전송 완료: {result['success']}/{result['total']} 성공")
            
            return {
                "status": "success",
                "captured": len(packets),
                "sent": result
            }
        
        except Exception as e:
            logger.error(f"캡처/전송 실패: {e}", exc_info=True)
            return {
                "status": "error",
                "message": str(e)
            }
    
    def run_once(self):
        """한 번만 실행"""
        logger.info(f"클라이언트 ID: {self.client_id}")
        logger.info("단일 실행 모드")
        
        result = self.capture_and_send_once()
        logger.info(f"실행 결과: {result}")
    
    def run_continuous(self):
        """연속 실행 (주기적)"""
        logger.info(f"클라이언트 ID: {self.client_id}")
        logger.info(f"연속 실행 모드 (간격: {self.interval}초)")
        
        self.running = True
        iteration = 0
        
        while self.running:
            iteration += 1
            logger.info(f"=== 반복 {iteration} 시작 ===")
            
            result = self.capture_and_send_once()
            logger.info(f"실행 결과: {result}")
            
            if self.running and self.continuous:
                logger.info(f"{self.interval}초 대기 중...")
                time.sleep(self.interval)
            else:
                break
        
        logger.info("자동 캡처 종료")
    
    def run(self):
        """실행"""
        if self.continuous:
            self.run_continuous()
        else:
            self.run_once()


def main():
    """메인 함수"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="자동 패킷 캡처 및 전송 스크립트",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
사용 예:
  # 기본 실행 (60초마다 100개 패킷 캡처)
  python auto_capture.py
  
  # 30초마다 50개 패킷 캡처
  python auto_capture.py --interval 30 --count 50
  
  # HTTP 트래픽만 캡처
  python auto_capture.py --filter "tcp port 80"
  
  # 특정 인터페이스에서 캡처
  python auto_capture.py --interface eth0
  
  # 한 번만 실행
  python auto_capture.py --once
  
  # 데몬으로 실행 (백그라운드)
  python auto_capture.py &
  nohup python auto_capture.py > /dev/null 2>&1 &
        """
    )
    
    parser.add_argument(
        "--client-id",
        help="클라이언트 ID (기본값: 호스트명)"
    )
    parser.add_argument(
        "--interface", "-i",
        default="any",
        help="네트워크 인터페이스 (기본값: any)"
    )
    parser.add_argument(
        "--filter", "-f",
        default="",
        help="BPF 필터 표현식 (예: 'tcp port 80')"
    )
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=100,
        help="한 번에 캡처할 패킷 수 (기본값: 100)"
    )
    parser.add_argument(
        "--interval", "-t",
        type=int,
        default=60,
        help="캡처 간격 (초, 기본값: 60)"
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="한 번만 실행하고 종료"
    )
    
    args = parser.parse_args()
    
    # 자동 캡처 실행
    auto_capture = AutoPacketCapture(
        client_id=args.client_id,
        interface=args.interface,
        filter_expr=args.filter,
        packet_count=args.count,
        interval=args.interval,
        continuous=not args.once
    )
    
    auto_capture.run()


if __name__ == "__main__":
    main()

