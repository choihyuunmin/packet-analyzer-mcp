"""Kafka 메시지 큐 프로듀서"""
from kafka import KafkaProducer
import json
import os
from typing import Dict, Any, List
from datetime import datetime


class PacketProducer:
    """Kafka 패킷 데이터 프로듀서"""
    
    def __init__(self):
        self.producer = None
        
        self.kafka_brokers = os.getenv("KAFKA_BROKERS", "localhost:9092").split(",")
        self.topic_name = os.getenv("KAFKA_TOPIC", "packet_topic")
    
    def connect(self):
        """Kafka 연결"""
        self.producer = KafkaProducer(
            bootstrap_servers=self.kafka_brokers,
            value_serializer=lambda v: json.dumps(v, default=str).encode('utf-8'),
            acks='all',  # 모든 레플리카 확인
            retries=3,
            max_in_flight_requests_per_connection=5,
            compression_type='snappy'
        )
    
    def disconnect(self):
        """Kafka 연결 종료"""
        if self.producer:
            self.producer.flush()  # 남은 메시지 전송
            self.producer.close()
    
    def send_packet(self, packet_data: Dict[str, Any]) -> bool:
        """단일 패킷 전송"""
        try:
            # datetime 객체를 문자열로 변환
            if isinstance(packet_data.get("timestamp"), datetime):
                packet_data["timestamp"] = packet_data["timestamp"].isoformat()
            
            # Kafka로 메시지 전송
            future = self.producer.send(self.topic_name, value=packet_data)
            
            # 전송 확인 (타임아웃 5초)
            future.get(timeout=5)
            
            return True
        
        except Exception as e:
            print(f"패킷 전송 에러: {e}")
            return False
    
    def send_packets(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """여러 패킷 전송"""
        success_count = 0
        failed_count = 0
        
        for packet in packets:
            if self.send_packet(packet):
                success_count += 1
            else:
                failed_count += 1
        
        return {
            "total": len(packets),
            "success": success_count,
            "failed": failed_count
        }
    
    def send_packets_batch(self, packets: List[Dict[str, Any]]) -> Dict[str, Any]:
        """배치로 패킷 전송 (성능 향상)"""
        try:
            success_count = 0
            failed_count = 0
            futures = []
            
            for packet in packets:
                try:
                    # datetime 객체를 문자열로 변환
                    if isinstance(packet.get("timestamp"), datetime):
                        packet["timestamp"] = packet["timestamp"].isoformat()
                    
                    # Kafka로 비동기 전송
                    future = self.producer.send(self.topic_name, value=packet)
                    futures.append(future)
                    
                except Exception as e:
                    print(f"패킷 전송 에러: {e}")
                    failed_count += 1
            
            # 모든 전송 완료 대기
            for future in futures:
                try:
                    future.get(timeout=10)
                    success_count += 1
                except Exception as e:
                    print(f"전송 확인 에러: {e}")
                    failed_count += 1
            
            # 남은 메시지 플러시
            self.producer.flush()
            
            return {
                "total": len(packets),
                "success": success_count,
                "failed": failed_count
            }
        
        except Exception as e:
            print(f"배치 전송 에러: {e}")
            return {
                "total": len(packets),
                "success": 0,
                "failed": len(packets),
                "error": str(e)
            }


class PacketProducerContext:
    """컨텍스트 매니저를 사용한 프로듀서"""
    
    def __init__(self):
        self.producer = PacketProducer()
    
    def __enter__(self):
        self.producer.connect()
        return self.producer
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.producer.disconnect()
        return False

