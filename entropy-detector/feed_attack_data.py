#!/usr/bin/env python3
"""
Attack Data Feeder & Converter Tool
====================================
เครื่องมือสำหรับ Feed ข้อมูลผลการยิง/Dataset เข้าสู่ entropy_service.py
รองรับ 4 ความสามารถหลัก:
1. Push: ทยอยส่งข้อมูลจากไฟล์ (JSON / CSV) เข้าสู่ HTTP API (/api/feed-interval) แบบ real-time หรือเร่งความเร็ว
2. Convert: แปลงไฟล์ Log/CSV ใดๆ ให้เป็น Standard Replay JSON Format
3. Generate: สังเคราะห์ EDoS Yo-Yo Traffic (จำลองจาก locust-heavy-yoyo) แล้ว stream หรือ save
4. Manage: ตรวจสอบสถานะ (/api/blocked-ips, /api/queue-status) และ Reset สถานะ (/api/reset)

Usage Examples:
    # 1. ตรวจสอบสถานะของ entropy_service
    python feed_attack_data.py --status --target http://localhost:8080

    # 2. Feed ข้อมูลจากไฟล์เข้า entropy_service ทีละ interval (หน่วงเวลา 1 วินาทีต่อ interval)
    python feed_attack_data.py --file Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --target http://localhost:8080 --delay 1.0

    # 3. แปลง CSV/Log เป็นไฟล์ attack_replay.json สำหรับใช้กับ entropy_service.py --replay
    python feed_attack_data.py --convert Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --output attack_replay.json

    # 4. สังเคราะห์ EDoS Yo-Yo Traffic แล้วยิงตรงเข้า Service
    python feed_attack_data.py --generate --target http://localhost:8080 --n-bots 17 --cycles 5 --delay 0.5

    # 5. Reset IP ที่ถูกบล็อกและคิวใน service
    python feed_attack_data.py --reset --target http://localhost:8080
"""

import os
import sys
import csv
import json
import time
import random
import argparse
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from datetime import datetime

# Windows console UTF-8 support
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')


def make_request(url: str, method: str = "GET", data: dict = None, timeout: int = 10) -> tuple:
    """Helper สำหรับส่ง HTTP Request โดยใช้ urllib (ไม่ต้องลง requests เพิ่ม)"""
    headers = {"Content-Type": "application/json"}
    payload = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=payload, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            try:
                return resp.status, json.loads(body)
            except json.JSONDecodeError:
                return resp.status, body
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(err_body)
        except Exception:
            return e.code, err_body
    except Exception as e:
        return 0, str(e)


def check_status(target: str):
    """ตรวจสอบสถานะของ Entropy Service"""
    print(f"🔍 Checking status at {target} ...")
    status_code, health = make_request(f"{target}/health")
    if status_code != 200:
        print(f"❌ Cannot connect to service: {health} (HTTP {status_code})")
        return False

    print(f"✅ Service Health: OK (HTTP {status_code})")

    status_code, blocked = make_request(f"{target}/api/blocked-ips")
    if status_code == 200 and isinstance(blocked, dict):
        count = blocked.get("count", 0)
        ips = blocked.get("blocked_ips", [])
        print(f"🛡️  Blocked IPs Count: {count}")
        if count > 0:
            print(f"    Sample: {ips[:10]} ...")

    status_code, q_info = make_request(f"{target}/api/queue-status")
    if status_code == 200 and isinstance(q_info, dict):
        print(f"📥 Pending Queue Size: {q_info.get('queue_size', 0)}")

    return True


def reset_service(target: str):
    """ส่งคำขอ Reset สถานะ Blocked IPs และ Queue"""
    print(f"🧹 Resetting service at {target} ...")
    status_code, resp = make_request(f"{target}/api/reset", method="POST")
    if status_code == 200:
        print(f"✅ Reset successful: {resp}")
    else:
        print(f"❌ Reset failed: HTTP {status_code} - {resp}")


def parse_intervals_from_file(file_path: str, interval_seconds: int = 30) -> list:
    """อ่านและแยกข้อมูลไฟล์ Log/CSV ให้เป็น list ของ interval [{ip: count}, ...]"""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    intervals = []
    ext = os.path.splitext(file_path)[1].lower()

    print(f"📖 Reading input file: {file_path} (format: {ext}) ...")

    if ext in (".json", ".jsonl"):
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            first_char = ""
            for line in f:
                stripped = line.strip()
                if stripped:
                    first_char = stripped[0]
                    break
            f.seek(0)

            # JSON Array / Object
            if first_char in ("[", "{"):
                try:
                    data = json.load(f)
                    if isinstance(data, list):
                        if len(data) > 0 and isinstance(data[0], dict) and "ip_counts" in data[0]:
                            for item in data:
                                intervals.append(dict(item.get("ip_counts", {})))
                            return intervals
                        elif len(data) > 0 and isinstance(data[0], dict) and ("downstream_remote_address_no_port" in data[0] or "ip" in data[0]):
                            return bucket_entries(data, interval_seconds)
                    elif isinstance(data, dict):
                        if "intervals" in data and isinstance(data["intervals"], list):
                            for item in data["intervals"]:
                                intervals.append(dict(item.get("ip_counts", item if isinstance(item, dict) else {})))
                            return intervals
                except json.JSONDecodeError:
                    f.seek(0)

            # JSON Lines
            raw_entries = []
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if "ip_counts" in entry:
                        intervals.append(dict(entry["ip_counts"]))
                    else:
                        raw_entries.append(entry)
                except Exception:
                    continue

            if raw_entries:
                return bucket_entries(raw_entries, interval_seconds)

    elif ext == ".csv":
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if not header:
                return []

            header_lower = [c.strip().lower() for c in header]
            ip_idx = 0
            for cand in ("source ip", "src_ip", "src ip", "source_ip", "ip", "client_ip", "downstream_remote_address_no_port"):
                if cand in header_lower:
                    ip_idx = header_lower.index(cand)
                    break

            int_idx = None
            for cand in ("interval", "interval_num", "window"):
                if cand in header_lower:
                    int_idx = header_lower.index(cand)
                    break

            time_idx = None
            if int_idx is None:
                for cand in ("timestamp", "time", "date_time", "datetime"):
                    if cand in header_lower:
                        time_idx = header_lower.index(cand)
                        break

            count_idx = None
            for cand in ("count", "requests", "reqs", "total_reqs", "request_count"):
                if cand in header_lower:
                    count_idx = header_lower.index(cand)
                    break

            buckets = defaultdict(Counter)
            base_time = None
            row_count = 0

            for row in reader:
                if len(row) <= ip_idx:
                    continue
                ip = row[ip_idx].strip()
                if not ip or ip == "-":
                    continue

                cnt = 1
                if count_idx is not None and len(row) > count_idx:
                    try:
                        cnt = int(float(row[count_idx]))
                    except ValueError:
                        cnt = 1

                if int_idx is not None and len(row) > int_idx:
                    try:
                        b_id = int(row[int_idx])
                    except ValueError:
                        b_id = 0
                    buckets[b_id][ip] += cnt
                elif time_idx is not None and len(row) > time_idx:
                    t_val = parse_timestamp(row[time_idx].strip())
                    if t_val is not None:
                        if base_time is None:
                            base_time = t_val
                        b_id = int((t_val - base_time) // interval_seconds)
                        buckets[b_id][ip] += cnt
                    else:
                        buckets[0][ip] += cnt
                else:
                    b_id = row_count // 500
                    buckets[b_id][ip] += cnt
                    row_count += 1

            for b_id in sorted(buckets.keys()):
                intervals.append(dict(buckets[b_id]))

    return intervals


def bucket_entries(entries: list, interval_seconds: int) -> list:
    """Bucket log entries into intervals"""
    buckets = defaultdict(Counter)
    base_time = None
    for e in entries:
        t_str = e.get("start_time") or e.get("timestamp") or e.get("time")
        ip = e.get("downstream_remote_address_no_port") or e.get("ip") or e.get("src_ip", "")
        if not ip or ip == "-":
            continue
        t_val = parse_timestamp(str(t_str)) if t_str else None
        if t_val is not None:
            if base_time is None:
                base_time = t_val
            bucket_id = int((t_val - base_time) // interval_seconds)
            buckets[bucket_id][ip] += 1
        else:
            buckets[0][ip] += 1

    return [dict(buckets[k]) for k in sorted(buckets.keys())]


def parse_timestamp(t_str: str):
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
            return datetime.strptime(t_str, fmt).timestamp()
        except ValueError:
            continue
    return None


def generate_synthetic_intervals(n_bots: int = 17, cycles: int = 5, on_reqs: tuple = (150, 300),
                                  bg_ips: int = 15, bg_reqs: tuple = (10, 40)) -> list:
    """สังเคราะห์ Traffic ผสม Normal Background + EDoS Yo-Yo"""
    intervals = []
    print(f"⚡ Generating Synthetic EDoS Traffic ({n_bots} bots, {cycles} cycles ON/OFF) ...")

    # 3 intervals of pure normal background (warmup)
    for i in range(3):
        counts = {f"192.168.1.{10+j}": random.randint(*bg_reqs) for j in range(bg_ips)}
        intervals.append(counts)

    # Cycles of ON/OFF
    for c in range(cycles):
        # 2 ON intervals
        for on_step in range(2):
            counts = {f"192.168.1.{10+j}": random.randint(*bg_reqs) for j in range(bg_ips)}
            for bot in range(n_bots):
                counts[f"10.42.0.{50+bot}"] = random.randint(*on_reqs)
            intervals.append(counts)

        # 1 OFF interval
        counts = {f"192.168.1.{10+j}": random.randint(*bg_reqs) for j in range(bg_ips)}
        intervals.append(counts)

    # 3 intervals of trailing normal traffic
    for i in range(3):
        counts = {f"192.168.1.{10+j}": random.randint(*bg_reqs) for j in range(bg_ips)}
        intervals.append(counts)

    return intervals


def feed_to_service(target: str, intervals: list, delay_sec: float = 1.0):
    """ส่ง intervals ไปยัง entropy_service ผ่าน POST /api/feed-interval ทีละชุด"""
    total = len(intervals)
    print(f"🚀 Feeding {total} intervals to {target}/api/feed-interval (delay: {delay_sec}s) ...")

    success_count = 0
    endpoint = f"{target}/api/feed-interval"

    for idx, ip_counts in enumerate(intervals, 1):
        total_reqs = sum(ip_counts.values())
        unique_ips = len(ip_counts)

        payload = {"ip_counts": ip_counts, "interval_num": idx}
        status_code, resp = make_request(endpoint, method="POST", data=payload)

        if status_code == 200:
            success_count += 1
            print(f"  [{idx}/{total}] ✅ Queued: {unique_ips} IPs, {total_reqs} reqs (qsize: {resp.get('queue_size', 1)})")
        else:
            print(f"  [{idx}/{total}] ❌ Failed: HTTP {status_code} - {resp}")

        if delay_sec > 0 and idx < total:
            time.sleep(delay_sec)

    print(f"\n🎉 Finished feeding! ({success_count}/{total} intervals sent successfully)")

    # สรุปสถานะหลังส่งเสร็จ
    time.sleep(1.0)
    check_status(target)


def main():
    parser = argparse.ArgumentParser(description="Attack Data Feeder & Converter Tool for entropy_service.py")
    parser.add_argument("--target", type=str, default="http://localhost:8080", help="Base URL of entropy_service (default: http://localhost:8080)")
    parser.add_argument("--file", type=str, help="Input attack log or dataset file (.csv, .json, .log)")
    parser.add_argument("--delay", type=float, default=1.0, help="Delay (seconds) between interval pushes (default: 1.0, 0 for max speed)")
    parser.add_argument("--convert", type=str, help="Convert input file to standard replay JSON without pushing")
    parser.add_argument("--output", type=str, default="attack_replay.json", help="Output path when using --convert or --generate")
    parser.add_argument("--generate", action="store_true", help="Generate synthetic EDoS Yo-Yo traffic")
    parser.add_argument("--n-bots", type=int, default=17, help="Number of attacker bots for synthetic generation (default: 17)")
    parser.add_argument("--cycles", type=int, default=5, help="Number of Yo-Yo cycles (default: 5)")
    parser.add_argument("--status", action="store_true", help="Check status of running entropy_service")
    parser.add_argument("--reset", action="store_true", help="Reset blocked IPs and queue in entropy_service")

    args = parser.parse_args()

    if args.status:
        check_status(args.target)
        return

    if args.reset:
        reset_service(args.target)
        return

    # Case A: Convert File to Replay JSON
    if args.convert:
        intervals = parse_intervals_from_file(args.convert)
        if not intervals:
            print("❌ No intervals could be extracted from input file.")
            sys.exit(1)

        out_data = [{"interval": i + 1, "ip_counts": counts} for i, counts in enumerate(intervals)]
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(out_data, f, indent=2)
        print(f"💾 Successfully converted {len(intervals)} intervals and saved to: {args.output}")
        print(f"👉 You can now run: python entropy_service.py --replay {args.output}")
        return

    # Case B: Generate Synthetic Traffic
    if args.generate:
        intervals = generate_synthetic_intervals(n_bots=args.n_bots, cycles=args.cycles)
        # If file output is requested without target feed
        if not args.target or args.target == "none":
            out_data = [{"interval": i + 1, "ip_counts": counts} for i, counts in enumerate(intervals)]
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(out_data, f, indent=2)
            print(f"💾 Saved {len(intervals)} synthetic intervals to: {args.output}")
            return
        else:
            feed_to_service(args.target, intervals, delay_sec=args.delay)
            return

    # Case C: Feed from File
    if args.file:
        intervals = parse_intervals_from_file(args.file)
        if not intervals:
            print("❌ No intervals extracted from file.")
            sys.exit(1)
        feed_to_service(args.target, intervals, delay_sec=args.delay)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
