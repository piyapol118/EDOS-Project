import random
import urllib3
from locust import HttpUser, task, constant_pacing, LoadTestShape, events

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# กำหนดเป้าหมายการทดลอง
TARGET_TOTAL_REQUESTS = 20000  # โควตาคำขอรวม 15,000 requests
BURST_USERS = 150             # จำนวน Users ช่วง Burst (150 users x 1 req/s = 150 req/s จะครบใน ~100s)
SPAWN_RATE = 50               # อัตราการ Spawn ขึ้น/ลง
TOTAL_DURATION = 300          # เวลาสังเกตการณ์รวม 5 นาทีเต็ม (300 วินาที)

# ตัวนับคำขอที่ส่งจริง
current_request_count = 0
has_logged_complete = False


class BurstFloodAttacker(HttpUser):
    # กำหนด 1 req/s ต่อ 1 user (นิ่ง เสถียร ไม่กิน CPU เครื่องทดสอบ)
    wait_time = constant_pacing(1)

    def _random_ip(self):
        """Generate a random public IP address for spoofing."""
        return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

    @task
    def attack_heavy_endpoint(self):
        # ถ้าครบเป้า 15,000 requests แล้ว ไม่ต้องยิงเพิ่มอีก
        if current_request_count >= TARGET_TOTAL_REQUESTS:
            return

        spoofed_ip = self._random_ip()
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "X-Forwarded-For": spoofed_ip,
            "X-Real-IP": spoofed_ip,
            "Connection": "close"
        }
        with self.client.get(
            "/heavy-logic", headers=headers, verify=False, catch_response=True
        ) as response:
            if response.status_code == 200:
                response.success()
            elif response.status_code == 429:
                response.failure("Blocked by Envoy (429 Too Many Requests)")
            else:
                response.failure(f"Unexpected status code: {response.status_code}")


# 🎯 ปรับ Shape: ยิงจนครบ 15,000 reqs แล้วลดเหลือ 0 Users รันต่อจนครบ 5 นาทีเต็ม
class BurstFloodShape(LoadTestShape):
    def tick(self):
        run_time = self.get_run_time()

        # 1. ถ้ายังยิงไม่ครบ 15,000 requests และยังไม่ถึง 5 นาที -> ยิงต่อ 150 users
        if current_request_count < TARGET_TOTAL_REQUESTS and run_time < TOTAL_DURATION:
            return (BURST_USERS, SPAWN_RATE)

        # 2. ถ้ายิงครบ 15,000 requests แล้วแต่ยังไม่ถึง 5 นาที (300s) -> ลดเหลือ 0 users (ไม่ยิงอะไรเลย รอนิ่งๆ ดู HPA Scale Down)
        elif run_time < TOTAL_DURATION:
            return (0, SPAWN_RATE)

        # 3. ครบ 5 นาทีเต็ม (300s) -> จบการทดสอบอัตโนมัติ
        else:
            return None


# 🛑 ตัวนับ Request แบบ Real-time (ไม่สั่ง runner.quit เพื่อให้โปรแกรมรันต่อจนครบ 5 นาที)
@events.init.add_listener
def on_locust_init(environment, **kwargs):
    @events.request.add_listener
    def track_request_count(**kw):
        global current_request_count, has_logged_complete
        current_request_count += 1
        if current_request_count >= TARGET_TOTAL_REQUESTS and not has_logged_complete:
            has_logged_complete = True
            print(f"\n[INFO] ยิงครบโควตา {TARGET_TOTAL_REQUESTS} Requests แล้ว!")
            print(f"[INFO] ลด Users เหลือ 0 เรียบร้อย - สคริปต์จะรันต่อแบบไม่ยิง เพื่อดู HPA คูลดาวน์จนครบ 5 นาที (300 วินาที)...")

    current_request_count = 0
    has_logged_complete = False
