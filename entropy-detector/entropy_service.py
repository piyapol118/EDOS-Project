"""
Entropy-Based DDoS/EDoS Detection Service

อ้างอิงจาก Paper: "An entropy and machine learning based approach for DDoS attacks
detection in software defined networks" (PMC11300888)

การทำงาน:
1. อ่าน access log จาก Envoy sidecar ผ่าน kubectl logs
2. แบ่ง traffic เป็น time interval (T = 30 วินาที)
3. คำนวณ Shannon Entropy ของ source IP distribution
4. ถ้า Entropy < β_lower threshold → ตรวจพบการโจมตี
5. ใช้ K-means clustering แบ่ง users เป็น 3 กลุ่ม
6. อัพเดท blocked IP list
"""

import json
import math
import time
import os
import sys
import csv
import queue
import argparse
import subprocess
import logging
import threading
import http.server
from collections import Counter, defaultdict
from datetime import datetime, timezone

import numpy as np
from sklearn.cluster import KMeans

# Windows console UTF-8 support
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# ─── Configuration ────────────────────────────────────────────
INTERVAL_SECONDS = int(os.environ.get("INTERVAL_SECONDS", "30"))
ENTROPY_LOWER_THRESHOLD = float(os.environ.get("ENTROPY_LOWER_THRESHOLD", "0"))  # 0 = auto-calculate
BLOCKED_IPS_FILE = os.environ.get("BLOCKED_IPS_FILE", "/data/blocked_ips.json")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

# K8s label selector for envoy sidecar pods
ENVOY_POD_LABEL = os.environ.get("ENVOY_POD_LABEL", "app=nginx-sidecar-target")
ENVOY_CONTAINER = os.environ.get("ENVOY_CONTAINER", "envoy-sidecar")
NAMESPACE = os.environ.get("NAMESPACE", "default")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))

# Threshold & History Parameters
STD_MULTIPLIER = float(os.environ.get("STD_MULTIPLIER", "2.0"))
MIN_IPS_FOR_HISTORY = int(os.environ.get("MIN_IPS_FOR_HISTORY", "5"))
MIN_REQUESTS_FOR_HISTORY = int(os.environ.get("MIN_REQUESTS_FOR_HISTORY", "30"))
HISTORY_WINDOW_SIZE = int(os.environ.get("HISTORY_WINDOW_SIZE", "20"))

# Warmup / Baseline Training
WARMUP_INTERVALS = int(os.environ.get("WARMUP_INTERVALS", "3"))

# Volume-Weighted Entropy
ENABLE_VOLUME_WEIGHTING = os.environ.get("ENABLE_VOLUME_WEIGHTING", "true").lower() in ("true", "1", "yes")
VOLUME_TOLERANCE = float(os.environ.get("VOLUME_TOLERANCE", "3.0"))

# Entropy Ratio Verification Parameters (Algorithm 3.1 from Paper)
DELTA_ATTACK = float(os.environ.get("DELTA_ATTACK", "0.9"))
DELTA_SUSPICIOUS = float(os.environ.get("DELTA_SUSPICIOUS", "0.9"))

# Replay & Ingestion Options
REPLAY_FILE = os.environ.get("REPLAY_FILE", "")
REPLAY_DELAY = float(os.environ.get("REPLAY_DELAY", "1.0"))
REPLAY_LOOP = os.environ.get("REPLAY_LOOP", "false").lower() in ("true", "1", "yes")

# ─── Logging Setup ────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("entropy-detector")


# ─── Core Functions ───────────────────────────────────────────

def calculate_shannon_entropy(ip_counts: dict) -> float:
    """
    คำนวณ Shannon Entropy จาก IP request counts

    สูตร: H(X) = -Σ p_i * log2(p_i)

    โดย p_i = จำนวน request ของ IP_i / จำนวน request ทั้งหมด

    Parameters:
        ip_counts: dict ของ {ip: request_count}

    Returns:
        ค่า entropy (float) ยิ่งสูง = traffic กระจายสม่ำเสมอ (ปกติ)
                                 ยิ่งต่ำ = traffic ถูกครอบงำโดย IP น้อยตัว (โจมตี)
    """
    total_requests = sum(ip_counts.values())
    if total_requests == 0:
        return 0.0

    entropy = 0.0
    for count in ip_counts.values():
        if count > 0:
            p_i = count / total_requests
            entropy -= p_i * math.log2(p_i)

    return entropy


def calculate_max_entropy(n_unique_ips: int) -> float:
    """
    คำนวณค่า Entropy สูงสุดที่เป็นไปได้ 

    H_max = log2(n)

    Parameters:
        n_unique_ips: จำนวน unique IPs

    Returns:
        ค่า max entropy
    """
    if n_unique_ips <= 1:
        return 0.0
    return math.log2(n_unique_ips)


def normalize_entropy(entropy: float, n_unique_ips: int) -> float:
    """
    Normalize entropy เป็นค่า 0-1

    H_normalized = H(X) / H_max = H(X) / log2(n)

    Parameters:
        entropy: ค่า entropy ที่คำนวณได้
        n_unique_ips: จำนวน unique IPs

    Returns:
        ค่า normalized entropy (0-1)
        1.0 = กระจายสม่ำเสมอสมบูรณ์
        0.0 = IP เดียวครอบงำทั้งหมด
    """
    max_ent = calculate_max_entropy(n_unique_ips)
    if max_ent == 0:
        return 0.0
    return entropy / max_ent


def calculate_dynamic_threshold(history: list, std_multiplier: float = 2.0) -> float:
    """
    คำนวณ β_lower threshold แบบ dynamic จาก entropy history

    β_lower = mean(H) - (std_multiplier * std(H))
    พร้อม floor / ceiling clamping ป้องกันค่าแกว่งสุดโต่ง

    Parameters:
        history: list ของค่า H_score ย้อนหลัง
        std_multiplier: จำนวนเท่าของ standard deviation

    Returns:
        ค่า threshold (β_lower)
    """
    if len(history) < 3:
        return 0.5000  # default threshold ก่อนมีข้อมูลเพียงพอ

    window = history[-HISTORY_WINDOW_SIZE:]
    mean_h = float(np.mean(window))
    std_h = max(float(np.std(window)), 0.05)  # min std floor ป้องกัน std เล็กเกินไป

    threshold = mean_h - (std_multiplier * std_h)
    return min(max(threshold, 0.1), 0.70)  # clamp ระหว่าง 0.10 ถึง 0.70


def cluster_users_kmeans(ip_counts: dict) -> dict:
    """
    ใช้ K-means clustering แบ่ง users เป็น 3 กลุ่ม ตาม paper:
    - Cluster 0: Normal users (request rate ต่ำ)
    - Cluster 1: Suspicious users (request rate กลาง)
    - Cluster 2: Attackers (request rate สูง)

    Parameters:
        ip_counts: dict ของ {ip: request_count}

    Returns:
        dict ของ {ip: cluster_label}
        พร้อม metadata ของแต่ละ cluster (attackers, suspicious, normal, centroids)
    """
    ips = list(ip_counts.keys())

    # กรณีมี IP น้อยกว่า 3 ตัว (เช่น โดน IP เดียวถล่ม 30,000 requests)
    if len(ips) < 3:
        return {
            "clusters": {ip: "attacker" for ip in ips},
            "labels": {},
            "attackers": ips,
            "suspicious": [],
            "normal": [],
            "centroids": {"attacker": sum(ip_counts.values()) / max(len(ips), 1)},
        }

    counts = np.array(list(ip_counts.values())).reshape(-1, 1)

    # Normalize counts (Min-Max normalization ตาม paper)
    count_min = counts.min()
    count_max = counts.max()
    if count_max == count_min:
        # ทุก IP ส่งเท่ากัน
        return {
            "clusters": {ip: "normal" for ip in ips},
            "labels": {},
            "attackers": [],
            "suspicious": [],
            "normal": ips,
            "centroids": {"normal": float(count_min)},
        }

    counts_normalized = (counts - count_min) / (count_max - count_min)

    # K-means with k=3
    kmeans = KMeans(n_clusters=3, random_state=42, n_init=10)
    labels = kmeans.fit_predict(counts_normalized)

    # จัดกลุ่มตาม centroid: cluster ที่ centroid สูงสุด = attackers
    centroids = kmeans.cluster_centers_.flatten()
    sorted_indices = np.argsort(centroids)  # ascending: 0=normal, 1=suspicious, 2=attacker

    cluster_map = {}
    cluster_map[sorted_indices[0]] = "normal"
    cluster_map[sorted_indices[1]] = "suspicious"
    cluster_map[sorted_indices[2]] = "attacker"

    result = {
        "clusters": {},
        "attackers": [],
        "suspicious": [],
        "normal": [],
        "centroids": {cluster_map[i]: float(centroids[i]) for i in range(3)},
    }

    for ip, label in zip(ips, labels):
        role = cluster_map[label]
        result["clusters"][ip] = role
        if role == "attacker":
            result["attackers"].append(ip)
        elif role == "suspicious":
            result["suspicious"].append(ip)
        else:
            result["normal"].append(ip)

    return result


def verify_entropy_ratio(normal_ip_counts: dict, suspect_ip: str, suspect_count: int) -> float:
    """
    Entropy Ratio Verification (Algorithm 3.1 from Paper)
    ratio = H(X_normal U u_j) / H(X_normal)

    - ถ้า suspect เป็น Attacker (ส่ง request สูงผิดปกติ): เมื่อรวมเข้ากับ normal cluster
      จะดึง distribution ให้เอียง ทำให้ H(X_normal U u_j) ลดลงอย่างมาก -> ratio < delta
    - ถ้า suspect เป็นผู้ใช้ปกติ: ratio >= delta

    Parameters:
        normal_ip_counts: dict ของ {ip: request_count} ในกลุ่ม normal
        suspect_ip: IP ของผู้ต้องสงสัย
        suspect_count: จำนวน request ของผู้ต้องสงสัย

    Returns:
        ค่า entropy ratio (float)
    """
    h_normal = calculate_shannon_entropy(normal_ip_counts)
    if h_normal == 0:
        return 0.0

    merged = dict(normal_ip_counts)
    merged[suspect_ip] = merged.get(suspect_ip, 0) + suspect_count
    h_merged = calculate_shannon_entropy(merged)

    return h_merged / h_normal


def collect_envoy_logs(since_seconds: int) -> list:
    """
    เก็บ access log จาก Envoy sidecar pods ผ่าน kubectl

    Parameters:
        since_seconds: ดึง log ย้อนหลังกี่วินาที

    Returns:
        list ของ parsed log entries
    """
    logs = []

    try:
        # ดึง pod names
        cmd_pods = [
            "kubectl", "get", "pods",
            "-n", NAMESPACE,
            "-l", ENVOY_POD_LABEL,
            "-o", "jsonpath={.items[*].metadata.name}",
        ]
        result = subprocess.run(cmd_pods, capture_output=True, text=True, timeout=10)
        pod_names = result.stdout.strip().split()

        if not pod_names:
            logger.warning("No envoy pods found with label: %s", ENVOY_POD_LABEL)
            return logs

        logger.info("Found %d envoy pods", len(pod_names))

        for pod in pod_names:
            try:
                cmd_logs = [
                    "kubectl", "logs", pod,
                    "-n", NAMESPACE,
                    "-c", ENVOY_CONTAINER,
                    f"--since={since_seconds}s",
                ]
                result = subprocess.run(
                    cmd_logs, capture_output=True, text=True, timeout=30
                )

                for line in result.stdout.strip().split("\n"):
                    if not line.strip():
                        continue
                    try:
                        entry = json.loads(line)
                        if "downstream_remote_address_no_port" in entry:
                            logs.append(entry)
                    except json.JSONDecodeError:
                        continue

            except subprocess.TimeoutExpired:
                logger.warning("Timeout collecting logs from pod: %s", pod)
            except Exception as e:
                logger.error("Error collecting logs from pod %s: %s", pod, e)

    except Exception as e:
        logger.error("Error listing pods: %s", e)

    return logs


def extract_ip_counts(log_entries: list) -> dict:
    """
    นับจำนวน request ต่อ source IP จาก log entries

    Parameters:
        log_entries: list ของ parsed JSON log entries

    Returns:
        dict ของ {source_ip: request_count}
    """
    ip_counts = Counter()
    for entry in log_entries:
        # ใช้ downstream_remote_address_no_port เป็น source IP
        src_ip = entry.get("downstream_remote_address_no_port", "")
        if src_ip and src_ip != "-":
            ip_counts[src_ip] += 1
    return dict(ip_counts)


def save_blocked_ips(blocked_ips: list):
    """บันทึก blocked IPs ลงไฟล์ JSON"""
    os.makedirs(os.path.dirname(BLOCKED_IPS_FILE), exist_ok=True)
    data = {
        "blocked_ips": blocked_ips,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(BLOCKED_IPS_FILE, "w") as f:
        json.dump(data, f, indent=2)
    logger.info("Saved %d blocked IPs to %s", len(blocked_ips), BLOCKED_IPS_FILE)


def load_blocked_ips() -> list:
    """โหลด blocked IPs จากไฟล์"""
    if os.path.exists(BLOCKED_IPS_FILE):
        with open(BLOCKED_IPS_FILE, "r") as f:
            data = json.load(f)
            return data.get("blocked_ips", [])
    return []


# ─── HTTP API Server (สำหรับ Envoy Lua httpCall) ─────────────
# Envoy Lua filter จะเรียก GET /api/blocked-ips ทุก 10 วินาที
# เพื่อดึงรายชื่อ IP ที่ต้องบล็อก → ไม่ต้อง restart pod อีกต่อไป

HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))

# Thread-safe blocked IPs store and Ingestion Queue
_blocked_ips_lock = threading.Lock()
_blocked_ips_set = set()
_feed_queue = queue.Queue()


def update_blocked_ips(ips: set):
    """อัปเดต blocked IPs ที่ HTTP API จะตอบกลับให้ Envoy Lua"""
    global _blocked_ips_set
    with _blocked_ips_lock:
        _blocked_ips_set = set(ips)
    logger.info("🔄 Updated HTTP API blocked IPs: %d IPs", len(ips))


def get_blocked_ips_for_api() -> list:
    """ดึง blocked IPs ปัจจุบัน (thread-safe)"""
    with _blocked_ips_lock:
        return sorted(list(_blocked_ips_set))


class BlockedIPsHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler สำหรับ Envoy Lua httpCall และ Log Ingestion API"""

    def do_GET(self):
        if self.path == "/api/blocked-ips":
            ips = get_blocked_ips_for_api()
            data = {
                "blocked_ips": ips,
                "count": len(ips),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        elif self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        elif self.path == "/api/queue-status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"queue_size": _feed_queue.qsize()}).encode())

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        """รองรับการ Push ข้อมูล Traffic / Log เข้ามาทดสอบแบบสด"""
        if self.path == "/api/feed-interval":
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length == 0:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Empty body"}')
                return

            try:
                post_data = self.rfile.read(content_length)
                payload = json.loads(post_data.decode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": f"Invalid JSON: {str(e)}"}).encode())
                return

            if "ip_counts" in payload and isinstance(payload["ip_counts"], dict):
                _feed_queue.put({"type": "counts", "data": payload["ip_counts"]})
            elif "log_entries" in payload and isinstance(payload["log_entries"], list):
                _feed_queue.put({"type": "logs", "data": payload["log_entries"]})
            elif "logs" in payload and isinstance(payload["logs"], list):
                _feed_queue.put({"type": "logs", "data": payload["logs"]})
            else:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "Payload must contain \'ip_counts\' (dict) or \'log_entries\'/\'logs\' (list)"}')
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "status": "queued",
                "queue_size": _feed_queue.qsize(),
                "message": "Interval data queued for detection pipeline"
            }
            self.wfile.write(json.dumps(resp).encode())

        elif self.path == "/api/reset":
            with _blocked_ips_lock:
                _blocked_ips_set.clear()
            if os.path.exists(BLOCKED_IPS_FILE):
                try:
                    os.remove(BLOCKED_IPS_FILE)
                except Exception:
                    pass
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "reset_success", "blocked_ips_count": 0}')

        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        """ปิด default access log เพื่อลด noise ใน stdout"""
        pass


def start_http_server():
    """เปิด HTTP API server ใน daemon thread"""
    server = http.server.HTTPServer(("0.0.0.0", HTTP_PORT), BlockedIPsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logger.info("🌐 HTTP API server started on port %d (Endpoints: GET /api/blocked-ips, POST /api/feed-interval)", HTTP_PORT)


# ─── Log Replay Reader ───────────────────────────────────────

class LogReplayReader:
    """
    อ่านข้อมูลผลการยิงหรือไฟล์ Log ย้อนหลังเพื่อจำลอง Feed เข้าสู่ระบบตรวจจับทีละ Interval
    รองรับ 3 รูปแบบไฟล์:
    1. Interval-Grouped JSON:
       [ {"interval": 1, "ip_counts": {"10.42.0.1": 150}}, ... ] หรือ {"intervals": [...]}
    2. JSON Lines (JSONL) จาก Envoy Access Logs:
       แต่ละบรรทัดคือ JSON ที่มี downstream_remote_address_no_port (และอาจมี start_time)
    3. CSV Dataset (เช่น Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv):
       อ่าน Source IP และ Timestamp แล้วจัดกลุ่มเป็น Interval ตาม interval_seconds
    """
    def __init__(self, file_path: str, interval_seconds: int = 30):
        self.file_path = file_path
        self.interval_seconds = interval_seconds
        self.intervals = []  # List ของ dict: [ {ip: count}, ... ]
        self.current_idx = 0
        self._load()

    def _load(self):
        if not os.path.exists(self.file_path):
            raise FileNotFoundError(f"Replay file not found: {self.file_path}")

        logger.info("📂 Loading replay file: %s ...", self.file_path)

        ext = os.path.splitext(self.file_path)[1].lower()
        if ext in (".json", ".jsonl"):
            self._load_json()
        elif ext == ".csv":
            self._load_csv()
        elif ext in (".txt", ".log"):
            try:
                self._load_json()
            except Exception:
                self._load_csv()
        else:
            raise ValueError(f"Unsupported file format: {ext} (supported: .json, .jsonl, .csv, .log, .txt)")

        logger.info("✅ Replay file loaded successfully: %d intervals found", len(self.intervals))

    def _load_json(self):
        with open(self.file_path, "r", encoding="utf-8", errors="ignore") as f:
            first_char = ""
            for line in f:
                stripped = line.strip()
                if stripped:
                    first_char = stripped[0]
                    break
            f.seek(0)

            # Case A: Standard JSON structure (starts with '[' or '{')
            if first_char in ("[", "{"):
                try:
                    data = json.load(f)
                    if isinstance(data, list):
                        if len(data) > 0 and isinstance(data[0], dict) and "ip_counts" in data[0]:
                            for item in data:
                                self.intervals.append(dict(item.get("ip_counts", {})))
                            return
                        elif len(data) > 0 and isinstance(data[0], dict) and ("downstream_remote_address_no_port" in data[0] or "ip" in data[0]):
                            self._bucket_log_entries(data)
                            return
                    elif isinstance(data, dict):
                        if "intervals" in data and isinstance(data["intervals"], list):
                            for item in data["intervals"]:
                                self.intervals.append(dict(item.get("ip_counts", item if isinstance(item, dict) else {})))
                            return
                except json.JSONDecodeError:
                    f.seek(0)

            # Case B: Line-Delimited JSON (JSONL)
            log_entries = []
            f.seek(0)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        if "ip_counts" in entry:
                            self.intervals.append(dict(entry["ip_counts"]))
                        else:
                            log_entries.append(entry)
                except json.JSONDecodeError:
                    continue

            if log_entries:
                self._bucket_log_entries(log_entries)

    def _bucket_log_entries(self, entries: list):
        has_time = any("start_time" in e or "timestamp" in e or "time" in e for e in entries[:20])
        if has_time:
            buckets = defaultdict(Counter)
            base_time = None
            for e in entries:
                t_str = e.get("start_time") or e.get("timestamp") or e.get("time")
                ip = e.get("downstream_remote_address_no_port") or e.get("ip") or e.get("src_ip", "")
                if not ip or ip == "-":
                    continue
                t_val = self._parse_timestamp(str(t_str))
                if t_val is not None:
                    if base_time is None:
                        base_time = t_val
                    bucket_id = int((t_val - base_time) // self.interval_seconds)
                    buckets[bucket_id][ip] += 1
                else:
                    buckets[0][ip] += 1

            for bucket_id in sorted(buckets.keys()):
                self.intervals.append(dict(buckets[bucket_id]))
        else:
            counts = Counter()
            for e in entries:
                ip = e.get("downstream_remote_address_no_port") or e.get("ip") or e.get("src_ip", "")
                if ip and ip != "-":
                    counts[ip] += 1
            if counts:
                self.intervals.append(dict(counts))

    def _load_csv(self):
        with open(self.file_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if not header:
                return

            header_lower = [col.strip().lower() for col in header]

            ip_col_idx = None
            for candidate in ("source ip", "src_ip", "src ip", "source_ip", "ip", "client_ip", "downstream_remote_address_no_port"):
                if candidate in header_lower:
                    ip_col_idx = header_lower.index(candidate)
                    break
            if ip_col_idx is None:
                ip_col_idx = 0

            interval_col_idx = None
            for candidate in ("interval", "interval_num", "window"):
                if candidate in header_lower:
                    interval_col_idx = header_lower.index(candidate)
                    break

            timestamp_col_idx = None
            if interval_col_idx is None:
                for candidate in ("timestamp", "time", "date_time", "datetime"):
                    if candidate in header_lower:
                        timestamp_col_idx = header_lower.index(candidate)
                        break

            count_col_idx = None
            for candidate in ("count", "requests", "reqs", "total_reqs", "request_count"):
                if candidate in header_lower:
                    count_col_idx = header_lower.index(candidate)
                    break

            buckets = defaultdict(Counter)
            base_time = None
            row_count = 0

            for row in reader:
                if len(row) <= ip_col_idx:
                    continue
                ip = row[ip_col_idx].strip()
                if not ip or ip == "-":
                    continue

                cnt = 1
                if count_col_idx is not None and len(row) > count_col_idx:
                    try:
                        cnt = int(float(row[count_col_idx]))
                    except ValueError:
                        cnt = 1

                if interval_col_idx is not None and len(row) > interval_col_idx:
                    try:
                        b_id = int(row[interval_col_idx])
                    except ValueError:
                        b_id = 0
                    buckets[b_id][ip] += cnt
                elif timestamp_col_idx is not None and len(row) > timestamp_col_idx:
                    t_val = self._parse_timestamp(row[timestamp_col_idx].strip())
                    if t_val is not None:
                        if base_time is None:
                            base_time = t_val
                        b_id = int((t_val - base_time) // self.interval_seconds)
                        buckets[b_id][ip] += cnt
                    else:
                        buckets[0][ip] += cnt
                else:
                    b_id = row_count // 500
                    buckets[b_id][ip] += cnt
                    row_count += 1

            for b_id in sorted(buckets.keys()):
                self.intervals.append(dict(buckets[b_id]))

    def _parse_timestamp(self, t_str: str):
        if not t_str:
            return None
        try:
            return float(t_str)
        except ValueError:
            pass
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%d/%m/%Y %H:%M",
            "%m/%d/%Y %I:%M:%S %p",
        ):
            try:
                dt = datetime.strptime(t_str, fmt)
                return dt.timestamp()
            except ValueError:
                continue
        return None

    def has_next(self) -> bool:
        return self.current_idx < len(self.intervals)

    def next_interval(self) -> dict:
        if not self.has_next():
            return {}
        data = self.intervals[self.current_idx]
        self.current_idx += 1
        return data

    def reset(self):
        self.current_idx = 0

    def total_intervals(self) -> int:
        return len(self.intervals)


# ─── Main Detection Loop ─────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Entropy Detection Service")
    parser.add_argument("--replay", type=str, default=REPLAY_FILE, help="Path to replay file (.json, .jsonl, .csv)")
    parser.add_argument("--replay-delay", type=float, default=REPLAY_DELAY, help="Delay (seconds) between intervals in replay mode")
    parser.add_argument("--loop", action="store_true", default=REPLAY_LOOP, help="Loop replay file when reaching end")
    args, _ = parser.parse_known_args()

    logger.info("=" * 60)
    logger.info("Entropy-Based DDoS/EDoS Detection Service")
    logger.info("=" * 60)
    logger.info("Interval: %d seconds", INTERVAL_SECONDS)
    logger.info("Pod label: %s", ENVOY_POD_LABEL)
    logger.info("Container: %s", ENVOY_CONTAINER)
    logger.info("Namespace: %s", NAMESPACE)
    logger.info("HTTP API port: %d", HTTP_PORT)
    logger.info("STD multiplier: %.2f", STD_MULTIPLIER)
    logger.info("History window: %d intervals", HISTORY_WINDOW_SIZE)
    logger.info("Warmup intervals: %d", WARMUP_INTERVALS)
    logger.info("Volume weighting: %s (tolerance=%.1fx)", ENABLE_VOLUME_WEIGHTING, VOLUME_TOLERANCE)
    logger.info("Ratio verification thresholds: Delta_attack=%.2f, Delta_sus=%.2f", DELTA_ATTACK, DELTA_SUSPICIOUS)
    if args.replay:
        logger.info("Replay File: %s (delay=%.1fs, loop=%s)", args.replay, args.replay_delay, args.loop)
    logger.info("=" * 60)

    # โหลด IP ที่เคยบล็อกไว้จากไฟล์ (persistence ข้าม restart)
    previously_blocked = load_blocked_ips()
    all_blocked_ips = set(previously_blocked)
    if all_blocked_ips:
        update_blocked_ips(all_blocked_ips)
        logger.info("Pre-loaded %d blocked IPs from file: %s",
                    len(all_blocked_ips), list(all_blocked_ips))

    # เปิด HTTP API server สำหรับ Envoy Lua httpCall และ Ingestion
    start_http_server()

    # ตรวจสอบ Replay Reader
    replay_reader = None
    if args.replay:
        try:
            replay_reader = LogReplayReader(args.replay, interval_seconds=INTERVAL_SECONDS)
            logger.info("🎬 Replay Reader ready: %d intervals loaded from %s",
                        replay_reader.total_intervals(), args.replay)
        except Exception as e:
            logger.error("❌ Failed to initialize replay reader: %s", e)
            sys.exit(1)

    entropy_history = []      # เก็บ H_score ย้อนหลัง
    request_history = []      # เก็บ total_requests ย้อนหลัง
    interval_count = 0

    while True:
        interval_count += 1
        logger.info("-" * 40)
        logger.info("Interval #%d - Collecting logs...", interval_count)

        source_desc = "Live Envoy (kubectl)"
        ip_counts = {}

        # 1. ลำดับความสำคัญที่ 1: ตรวจสอบ Ingestion Queue (Push API จากภายนอก)
        if not _feed_queue.empty():
            feed_item = _feed_queue.get()
            source_desc = f"API Feed ({feed_item['type']})"
            if feed_item["type"] == "counts":
                ip_counts = feed_item["data"]
            elif feed_item["type"] == "logs":
                ip_counts = extract_ip_counts(feed_item["data"])
            logger.info("📥 Processing interval from Ingestion Queue (%s, %d left)",
                        source_desc, _feed_queue.qsize())

        # 2. ลำดับความสำคัญที่ 2: ดึงจาก Replay Reader
        elif replay_reader is not None:
            if not replay_reader.has_next():
                if args.loop:
                    logger.info("🔄 Replay finished all intervals, looping back to start...")
                    replay_reader.reset()
                else:
                    logger.info("🏁 Replay finished all %d intervals! Service remaining alive for HTTP API inquiries...",
                                replay_reader.total_intervals())
                    while _feed_queue.empty():
                        time.sleep(2)
                    continue

            curr_step = replay_reader.current_idx + 1
            tot_steps = replay_reader.total_intervals()
            source_desc = f"Replay ({curr_step}/{tot_steps})"
            ip_counts = replay_reader.next_interval()

        # 3. ลำดับความสำคัญที่ 3: ดึง Live Logs จาก Envoy sidecar pods
        else:
            log_entries = collect_envoy_logs(since_seconds=INTERVAL_SECONDS)
            logger.info("Collected %d log entries", len(log_entries))

            if len(log_entries) == 0:
                logger.info("No traffic in this interval, sleeping...")
                time.sleep(INTERVAL_SECONDS)
                continue

            ip_counts = extract_ip_counts(log_entries)

        n_unique_ips = len(ip_counts)
        total_requests = sum(ip_counts.values())

        logger.info("[%s] Unique IPs: %d, Total requests: %d", source_desc, n_unique_ips, total_requests)

        # แสดง top 10 IPs
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
        logger.info("Top 10 IPs:")
        for ip, count in sorted_ips[:10]:
            logger.info("  %s: %d requests (%.1f%%)", ip, count, (count / total_requests * 100) if total_requests > 0 else 0.0)

        # 3. คำนวณ Shannon Entropy
        entropy = calculate_shannon_entropy(ip_counts)
        max_entropy = calculate_max_entropy(n_unique_ips)
        norm_entropy = normalize_entropy(entropy, n_unique_ips)

        # Volume-Weighted Entropy
        if ENABLE_VOLUME_WEIGHTING and len(request_history) >= 3:
            baseline_reqs = float(np.mean(request_history[-HISTORY_WINDOW_SIZE:]))
            volume_factor = min(1.0, (baseline_reqs * VOLUME_TOLERANCE) / max(total_requests, 1))
            h_score = norm_entropy * volume_factor
        else:
            volume_factor = 1.0
            h_score = norm_entropy

        logger.info("Shannon Entropy: %.4f", entropy)
        logger.info("Max possible Entropy: %.4f", max_entropy)
        logger.info("Normalized Entropy (H_norm): %.4f (0=concentrated, 1=uniform)", norm_entropy)
        logger.info("Volume Factor: %.4f, Final H_score: %.4f", volume_factor, h_score)

        # 4. คำนวณ dynamic threshold จากประวัติที่มีอยู่ก่อนหน้า
        if ENTROPY_LOWER_THRESHOLD > 0:
            beta_lower = ENTROPY_LOWER_THRESHOLD
            logger.info("Using fixed β_lower: %.4f", beta_lower)
        else:
            beta_lower = calculate_dynamic_threshold(entropy_history, STD_MULTIPLIER)
            logger.info("Dynamic β_lower: %.4f (from %d historical intervals)",
                        beta_lower, len(entropy_history))

        # 5. ตรวจสอบว่าเป็นการโจมตีหรือไม่ (คำนึงถึง Warmup Phase)
        is_warmup = interval_count <= WARMUP_INTERVALS

        if is_warmup:
            is_attack = False
            logger.info("🟡 [WARMUP %d/%d] Baseline training phase - skipping attack detection",
                        interval_count, WARMUP_INTERVALS)
            if n_unique_ips >= MIN_IPS_FOR_HISTORY and total_requests >= MIN_REQUESTS_FOR_HISTORY:
                entropy_history.append(h_score)
                request_history.append(total_requests)
                if len(entropy_history) > HISTORY_WINDOW_SIZE:
                    entropy_history = entropy_history[-HISTORY_WINDOW_SIZE:]
                if len(request_history) > HISTORY_WINDOW_SIZE:
                    request_history = request_history[-HISTORY_WINDOW_SIZE:]
                logger.info("Added to warmup history (H_score=%.4f, reqs=%d). History size: %d",
                            h_score, total_requests, len(entropy_history))
        else:
            is_attack = h_score < beta_lower

            # 6. อัปเดต history เฉพาะช่วง Normal Traffic เท่านั้น (ไม่ปนเปื้อนช่วง attack)
            if not is_attack and n_unique_ips >= MIN_IPS_FOR_HISTORY and total_requests >= MIN_REQUESTS_FOR_HISTORY:
                entropy_history.append(h_score)
                request_history.append(total_requests)
                if len(entropy_history) > HISTORY_WINDOW_SIZE:
                    entropy_history = entropy_history[-HISTORY_WINDOW_SIZE:]
                if len(request_history) > HISTORY_WINDOW_SIZE:
                    request_history = request_history[-HISTORY_WINDOW_SIZE:]
                logger.info("Added to normal history (H_score=%.4f, reqs=%d). History size: %d",
                            h_score, total_requests, len(entropy_history))
            else:
                if is_attack:
                    logger.warning("Skipped history update: ATTACK DETECTED (h_score=%.4f < beta_lower=%.4f)",
                                   h_score, beta_lower)
                else:
                    logger.warning("Skipped history update: insufficient traffic (IPs=%d < %d or reqs=%d < %d)",
                                   n_unique_ips, MIN_IPS_FOR_HISTORY, total_requests, MIN_REQUESTS_FOR_HISTORY)

        if is_attack:
            logger.warning("⚠️  ATTACK DETECTED! H_score %.4f (H_norm=%.4f, vol_factor=%.4f) < β_lower %.4f",
                           h_score, norm_entropy, volume_factor, beta_lower)

            # 7. K-means clustering + Entropy Ratio Verification
            if n_unique_ips >= 3:
                cluster_result = cluster_users_kmeans(ip_counts)
                logger.info("K-Means result: %d attackers, %d suspicious, %d normal",
                            len(cluster_result["attackers"]),
                            len(cluster_result["suspicious"]),
                            len(cluster_result.get("normal", [])))

                normal_ip_counts = {
                    ip: ip_counts[ip]
                    for ip in cluster_result.get("normal", [])
                    if ip in ip_counts
                }

                suspects = []
                for ip in cluster_result["attackers"]:
                    suspects.append((ip, ip_counts[ip], "attacker", DELTA_ATTACK))
                for ip in cluster_result["suspicious"]:
                    suspects.append((ip, ip_counts[ip], "suspicious", DELTA_SUSPICIOUS))

                ratio_confirmed = 0
                ratio_cleared = 0
                newly_blocked = 0

                logger.info("Running Entropy Ratio Verification on %d suspects...", len(suspects))
                for suspect_ip, suspect_count, cluster_name, delta in suspects:
                    if len(normal_ip_counts) > 0:
                        ratio = verify_entropy_ratio(normal_ip_counts, suspect_ip, suspect_count)
                    else:
                        ratio = 0.0  # ไม่มี normal cluster -> ถือเป็น attacker

                    if ratio < delta:
                        ratio_confirmed += 1
                        if suspect_ip not in all_blocked_ips:
                            all_blocked_ips.add(suspect_ip)
                            newly_blocked += 1
                        logger.warning("  🔴 [%s] %s (%d reqs) -> Ratio=%.4f < %.2f [BLOCKED]",
                                       cluster_name.upper(), suspect_ip, suspect_count, ratio, delta)
                    else:
                        ratio_cleared += 1
                        logger.info("  🟢 [%s] %s (%d reqs) -> Ratio=%.4f >= %.2f [CLEARED]",
                                    cluster_name.upper(), suspect_ip, suspect_count, ratio, delta)

                logger.warning("Ratio verification: %d confirmed, %d cleared, %d newly blocked",
                               ratio_confirmed, ratio_cleared, newly_blocked)

                # บันทึก blocked IPs ลงไฟล์ (persistence) และอัปเดต API เฉพาะเมื่อมี IP ใหม่
                if newly_blocked > 0:
                    save_blocked_ips(list(all_blocked_ips))
                    update_blocked_ips(all_blocked_ips)
                    logger.warning("Total blocked IPs: %d (served via HTTP API, zero downtime)", len(all_blocked_ips))
            else:
                # กรณี IP น้อยกว่า 3 ตัว (เช่น IP เดียวถล่ม)
                for ip in ip_counts:
                    all_blocked_ips.add(ip)
                save_blocked_ips(list(all_blocked_ips))
                update_blocked_ips(all_blocked_ips)
                logger.warning("Few unique IPs (<3). Blocked all %d IPs directly.", len(ip_counts))

        else:
            if not is_warmup:
                logger.info("✅ Traffic normal. H_score %.4f >= β_lower %.4f",
                            h_score, beta_lower)

        # 8. คำนวณแบบจำลอง HPA Pod Scaling & Mitigation Impact
        base_cap = (float(np.mean(request_history[-HISTORY_WINDOW_SIZE:])) * 1.2) if len(request_history) >= 3 else 800.0
        blocked_reqs_in_interval = sum(ip_counts[ip] for ip in all_blocked_ips if ip in ip_counts)
        passed_reqs = max(0, total_requests - blocked_reqs_in_interval)

        est_cpu_unprot = (total_requests / max(base_cap, 1)) * 30.0
        est_pods_unprot = min(10, max(1, math.ceil(total_requests / max(base_cap, 1))))

        est_cpu_prot = (passed_reqs / max(base_cap, 1)) * 30.0
        est_pods_prot = min(10, max(1, math.ceil(passed_reqs / max(base_cap, 1))))

        logger.info("📊 HPA Impact: Unprotected=%dp (CPU: %.1f%%) ➔ Protected=%dp (CPU: %.1f%%) | Blocked at Envoy: %d reqs",
                    est_pods_unprot, est_cpu_unprot, est_pods_prot, est_cpu_prot, blocked_reqs_in_interval)

        # Summary
        logger.info("Interval #%d Summary: H=%.4f, H_norm=%.4f, H_score=%.4f, β=%.4f, attack=%s, blocked=%d",
                    interval_count, entropy, norm_entropy, h_score, beta_lower,
                    is_attack, len(all_blocked_ips))

        # รอ interval ถัดไป
        if replay_reader is not None and source_desc.startswith("Replay"):
            sleep_delay = args.replay_delay
        else:
            sleep_delay = INTERVAL_SECONDS

        if sleep_delay > 0:
            logger.info("Sleeping %.1f seconds until next interval...", sleep_delay)
            time.sleep(sleep_delay)


if __name__ == "__main__":
    main()