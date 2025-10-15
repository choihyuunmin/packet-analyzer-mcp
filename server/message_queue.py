"""Kafka 메시지 큐 컨슈머"""
from kafka import KafkaConsumer
import json
import asyncio
import os
from typing import Callable, Optional
from datetime import datetime


class PacketConsumer:
    """Kafka 패킷 데이터 컨슈머"""
    
    def __init__(self, database, callback: Optional[Callable] = None):
        self.database = database
        self.callback = callback
        self.consumer = None
        self.running = False
        
        self.kafka_brokers = os.getenv("KAFKA_BROKERS", "localhost:9092").split(",")
        self.topic_name = os.getenv("KAFKA_TOPIC", "packet_topic")
        self.group_id = os.getenv("KAFKA_GROUP_ID", "packet_analyzer_group")
    
    def connect(self):
        """Kafka 연결"""
        self.consumer = KafkaConsumer(
            self.topic_name,
            bootstrap_servers=self.kafka_brokers,
            group_id=self.group_id,
            auto_offset_reset='earliest',  # 처음부터 읽기
            enable_auto_commit=True,
            auto_commit_interval_ms=1000,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            max_poll_records=10,  # 한 번에 최대 10개 메시지 처리
            session_timeout_ms=30000,
            heartbeat_interval_ms=10000
        )
    
    def process_message(self, message):
        """메시지 처리"""
        try:
            packet_data = message.value
            
            # 타임스탬프 변환
            if 'timestamp' in packet_data and isinstance(packet_data['timestamp'], str):
                packet_data['timestamp'] = datetime.fromisoformat(packet_data['timestamp'])
            
            # 비동기 데이터베이스 삽입을 동기 방식으로 실행
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                packet_id = loop.run_until_complete(
                    self.database.insert_packet(packet_data)
                )
                print(f"패킷 저장 완료: ID {packet_id}, Client: {packet_data.get('client_id')}, "
                      f"Source: {packet_data.get('source_ip')} -> Dest: {packet_data.get('dest_ip')}")
                
                # 콜백 함수가 있으면 실행
                if self.callback:
                    self.callback(packet_id, packet_data)
                    
            finally:
                loop.close()
                
        except Exception as e:
            print(f"메시지 처리 에러: {e}")
            import traceback
            traceback.print_exc()
    
    def start_consuming(self):
        """메시지 수신 시작"""
        print(f"Kafka 컨슈머 시작 - 토픽: {self.topic_name}, 그룹: {self.group_id}")
        print(f"브로커: {', '.join(self.kafka_brokers)}")
        
        self.running = True
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                    
                self.process_message(message)
                
        except KeyboardInterrupt:
            self.stop_consuming()
        except Exception as e:
            print(f"컨슈머 에러: {e}")
            import traceback
            traceback.print_exc()
            self.stop_consuming()
    
    def stop_consuming(self):
        """메시지 수신 중지"""
        print("Kafka 컨슈머 중지 중...")
        self.running = False
        
        if self.consumer:
            self.consumer.close()
        
        print("Kafka 컨슈머 중지 완료")


def start_consumer_thread(database, callback=None):
    """별도 스레드에서 컨슈머 시작"""
    import threading
    
    def run_consumer():
        consumer = PacketConsumer(database, callback)
        try:
            consumer.connect()
            consumer.start_consuming()
        except Exception as e:
            print(f"컨슈머 에러: {e}")
    
    thread = threading.Thread(target=run_consumer, daemon=True)
    thread.start()
    return thread

