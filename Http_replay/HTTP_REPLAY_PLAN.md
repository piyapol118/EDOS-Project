# แผนการทำ Real HTTP Replay จาก CIC-IDS2017 + Synthetic EDoS Yo-Yo (แนวทางที่ 1: X-Forwarded-For Replay)

เอกสารนี้สรุปขั้นตอนการแปลงทราฟฟิกจาก Dataset (`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`) ที่ผสานเข้ากับ Synthetic EDoS Yo-Yo Traffic (`edos_replay_traffic.json`) ให้กลายเป็นการส่ง **HTTP/HTTPS Request จริง** เข้าสู่ระบบทดสอบบน Kubernetes (`nginx-edos-sidecar-target` + `envoy-sidecar` + `entropy-detector`) เพื่อวัดผลการทำงานของ **Defense Policy** และ **Kubernetes HPA** แบบ Real-time

---

## 1. ภาพรวมสถาปัตยกรรม (End-to-End Flow)

```mermaid
flowchart LR
    CSV["Friday-WorkingHours CSV<br/>(CIC-IDS2017 BENIGN)"] --> GEN["test_edos_detection.py<br/>(Merge BENIGN + Yo-Yo)"]
    GEN --> JSON["edos_replay_traffic.json<br/>(93 Intervals / 201,688 Reqs)"]
    JSON --> REP["Async HTTP Replayer<br/>(aiohttp + X-Forwarded-For)"]
    REP -- "POST https://.../api/login-simple<br/>Header: X-Forwarded-For: &lt;IP&gt;" --> ENVOY["Envoy Sidecar<br/>(xff_num_trusted_hops: 1)"]

    subgraph Pod["nginx-edos-sidecar-target Pod (HPA 1-10 Pods, CPU 30%)"]
        ENVOY --> LUA["ด่าน 1: Lua Filter<br/>(Block 403 จาก Blocked IPs)"]
        LUA --> LRL["ด่าน 2: Local Rate Limit<br/>(Token Bucket 429)"]
        LRL --> APP["crypto-backend-app<br/>(Node.js PBKDF2-SHA256)"]
    end

    ENVOY -- "JSON Access Log (stdout)<br/>downstream_remote_address_no_port" --> ED["entropy-detector Pod<br/>(Volume-Weighted Entropy + K-Means)"]
    ED -- "GET /api/blocked-ips<br/>(port 8080)" --> LUA
    REP -. "เก็บค่า Pods / CPU% ต่อ Interval" .-> METRICS["live_replay_metrics.csv"]
```

---

## 2. ข้อมูลจริงจาก `edos_replay_traffic.json`

จากการตรวจสอบไฟล์ `/home/myadmin/EDOS-Project/entropy-detector/json_generator/edos_replay_traffic.json` บนเครื่อง VM (`10.0.24.35`):

* **จำนวน Interval ทั้งหมด:** `93 intervals` (แบ่งจาก Dataset ที่ 60 วินาที/interval)
* **จำนวน Request รวมทั้งหมด:** `201,688 requests`
* **จำนวน Unique Source IPs รวม:** `2,117 IPs` *(เหตุผลสำคัญที่ไม่สามารถรัน Locust 1 Pod/IP บน VM เครื่องเดียวได้)*

| Phase | จำนวน Intervals | ช่วง Interval ID | Requests / Interval (Min / Avg / Max) | Unique IPs / Interval (Min / Avg / Max) | อัตราเฉลี่ย @60s |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `benign_before` | 25 | `#1 – #25` | 103 / 731 / 1,905 | 24 / 69 / 159 | ~12 req/s |
| `edos_on` | 10 | `#26 – #39` (5 cycles × 2 ON) | 11,117 / 12,498 / 13,759 | 68 / 112 / 167 | ~208 req/s |
| `edos_off` | 5 | `#28, #31, #34, #37, #40` | 2,010 / 2,425 / 2,707 | 24 / 59 / 105 | ~40 req/s |
| `benign_after` | 53 | `#41 – #93` | 84 / 874 / 4,785 | 19 / 61 / 135 | ~15 req/s |

> **Attacker IPs ที่ถูกสังเคราะห์แทรกเข้าไป:** `10.42.0.50` – `10.42.0.99` (จำนวน 50 IPs, ยิง 100–300 reqs/IP × rate factor `0.75–1.35` ในช่วง `edos_on`)

---

## 3. ขั้นตอนการดำเนินงาน (Step-by-Step)

### Step 1: เตรียมและตรวจสอบไฟล์ Dataset Replay (`edos_replay_traffic.json`)
ตำแหน่งไฟล์บน VM: `/home/myadmin/EDOS-Project/entropy-detector/json_generator/`

1. สคริปต์ `test_edos_detection.py` ทำหน้าที่:
   * โหลด `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` และกรองเฉพาะแถวที่ `Label == BENIGN`
   * แบ่งตาม `Timestamp` ออกเป็นช่วงเวลาละ `INTERVAL_SECONDS` (ค่าปัจจุบัน `60s`) แล้วนับ `{Source IP: count}`
   * สังเคราะห์ทราฟฟิก EDoS Yo-Yo 50 IPs (`10.42.0.50` – `10.42.0.99`) เป็นวงรอบ 2 ON / 1 OFF ทั้งหมด 5 cycles แทรกตั้งแต่ Interval `#25` เป็นต้นไป
   * Export ผลรวมทั้งหมดเป็น `edos_replay_traffic.json`
2. **การปรับแต่งก่อนนำไปยิงจริง:**
   * หากต้องการเปลี่ยนค่าพารามิเตอร์การโจมตี (เช่น `N_EDOS_IPS`, `EDOS_REQS_PER_IP_ON`, `EDOS_START_INTERVAL`) ให้แก้ใน `test_edos_detection.py` แล้วรันใหม่เพื่อสร้าง `edos_replay_traffic.json` ตัวล่าสุด
   * สำหรับการทดลองยิงจริง ไม่จำเป็นต้องยิงครบทั้ง 93 นาทีในรอบทดสอบเบื้องต้น — ตัว Replayer จะรองรับการตัดช่วง (เช่น `--start-interval 15 --end-interval 45` = 31 intervals) เพื่อเก็บครบทั้ง `benign_before` (รวม warmup) → `edos_on/off` ครบ 5 cycles → `benign_after` (ดู HPA scale down)

---

### Step 2: ปรับแต่ง Envoy Sidecar (`envoy-config.yaml`) ให้อ่าน XFF + จัดลำดับ Policy
ตำแหน่งไฟล์บน VM: `/home/myadmin/EDOS-Project/infra/sidecar/envoy-config.yaml`

ปัจจุบัน Envoy มีจุดที่ต้องปรับ **3 จุด** เพื่อให้ระบบอ่าน IP จาก `X-Forwarded-For` ได้ตรงกันทั้งฝั่ง Access Log และฝั่ง Lua Block:

1. **เปิด Trusted XFF Hop 1 ชั้น (จำลอง Edge Proxy / Load Balancer):**
   ```yaml
   xff_num_trusted_hops: 1
   use_remote_address: true
   ```
   * **ผลลัพธ์:** Envoy จะใช้ IP จาก `X-Forwarded-For` เป็น Client IP หลักอัตโนมัติ ส่งผลให้ฟิลด์ `%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%` ใน Access Log และ Header `x-envoy-external-address` ตรงกับ IP ที่ Replayer ส่งมาทันที
   * **ข้อดี:** ไม่ต้องแก้โค้ด `extract_ip_counts()` ใน `entropy_service.py` เลย เพราะเดิมอ่าน `downstream_remote_address_no_port` อยู่แล้ว

2. **แก้ Lua Filter ให้ดึง Client IP จาก `x-envoy-external-address`:**
   เปลี่ยนจากเดิม:
   ```lua
   local addr = request_handle:streamInfo():downstreamDirectRemoteAddress()
   local ip = addr and addr:match("^(.+):%d+$")
   ```
   เป็น:
   ```lua
   local ip = request_handle:headers():get("x-envoy-external-address")
   if not ip or ip == "" then
     local xff = request_handle:headers():get("x-forwarded-for")
     if xff then
       ip = xff:match("^%s*([^,%s]+)")
     end
   end
   if not ip or ip == "" then
     local addr = request_handle:streamInfo():downstreamDirectRemoteAddress()
     ip = addr and addr:match("^(.+):%d+$")
   end
   ```
   *(และสามารถลด `LAST_REFRESH >= 20` เหลือ `>= 10` เพื่อให้ Envoy ซิงก์ลิสต์ IP ที่เพิ่งโดนแบนได้ไวขึ้น)*

3. **จัดลำดับ Defense Policy (สลับ Lua 403 ขึ้นหน้า Local Rate Limit):**
   * **เดิม:** `local_ratelimit (429)` → `lua (403)` → `router`
   * **แนะนำให้สลับเป็น:** **`lua (403)` → `local_ratelimit (429)` → `router`**
   * **เหตุผลเชิง Policy:** IP ที่ถูก `entropy-detector` ยืนยันว่าเป็น Attacker แล้วจะถูกดีดทิ้งด้วย `403` ทันทีตั้งแต่ด่านแรก **ไม่ให้เข้ามาเผา Token Bucket ของผู้ใช้ปกติ (Benign Users)** ในด่าน Local Rate Limit

4. **Apply และ Restart Sidecar:**
   ```bash
   kubectl apply -f /home/myadmin/EDOS-Project/infra/sidecar/envoy-config.yaml
   kubectl rollout restart deployment/nginx-edos-sidecar-target -n default
   kubectl rollout status deployment/nginx-edos-sidecar-target -n default
   ```

---

### Step 3: ซิงก์ค่า Config ของ `entropy-detector` (`entropy-detector.yaml`)
ตำแหน่งไฟล์บน VM: `/home/myadmin/EDOS-Project/entropy-detector/entropy-detector.yaml`

ตรวจสอบและปรับ Env ให้ตรงกับสภาวะที่จูนไว้ใน `test_edos_detection.py` และตัว Replayer:

| Env Variable | ค่าเดิมใน `entropy-detector.yaml` | ค่าที่แนะนำให้ซิงก์ | หมายเหตุ |
| :--- | :---: | :---: | :--- |
| `INTERVAL_SECONDS` | `30` | `30` หรือ `60` | **ต้องตั้งให้ตรงกับ `--interval-sec` ของ Replayer** |
| `VOLUME_TOLERANCE` | `3.0` | `5.0` | ซิงก์ให้ตรงกับ `test_edos_detection.py` |
| `WARMUP_INTERVALS` | `3` | `3` | ให้มีอย่างน้อย 3 benign intervals ก่อนช่วง EDoS |
| `STD_MULTIPLIER` | `2.0` | `2.0` | คุม `beta_lower = mean - 2*std` |
| `DELTA_ATTACK` | `0.9` | `0.9` | เกณฑ์ Ratio Verification ของ Attacker cluster |
| `DELTA_SUSPICIOUS` | `0.9` | `0.9` | เกณฑ์ Ratio Verification ของ Suspicious cluster |

ก่อนเริ่มรันเทสต์ทุกรอบ ให้รีสตาร์ต `entropy-detector` เพื่อรีเซ็ต `Interval #1`, ล้าง History, และเคลียร์ `/data/blocked_ips.json` เป็น 0:
```bash
kubectl rollout restart deployment/entropy-detector -n default
kubectl rollout status deployment/entropy-detector -n default
```

---

### Step 4: ออกแบบและสร้าง Real HTTP Replayer Script (`replay_http.py`)
ต่อยอดจาก `/home/myadmin/EDOS-Project/entropy-detector/test.py` เดิม โดยแก้ข้อจำกัดทั้งหมดและเพิ่มระบบเก็บผล:

#### 4.1 สิ่งที่ต้องแก้จาก `test.py` เดิม
* **Target URL & TLS:** เปลี่ยนจาก `http://localhost:8080` เป็น **`https://10.43.160.47:80/api/login-simple`** (ClusterIP ของ `nginx-sidecar-service` ถ้ารันบน VM) หรือ **`https://10.0.24.35:32001/api/login-simple`** (NodePort `32001`) พร้อม `ssl=False`
* **ตัด `print()` ราย Request:** การ print กว่า 12,000 บรรทัด/นาทีทำให้ Python ช้าและ pacing เพี้ยน → เปลี่ยนเป็นเก็บ Counter ในหน่วยความจำแล้วพิมพ์สรุปตอนจบแต่ละ Interval
* **Clock-based Pacing (ป้องกันเวลาไหล/Drift):**
  * แทนที่จะ `await asyncio.sleep(duration / total)` ตรง ๆ ให้คำนวณ `target_time = interval_start + (i / total) * interval_duration` แล้ว `sleep(max(0, target_time - loop.time()))` เพื่อให้ส่งครบจบตรงเวลาพอดี
* **Concurrency & Timeout Control:**
  * ใช้ `aiohttp.TCPConnector(limit=300, ssl=False)` และ `ClientTimeout(total=10)` เพื่อไม่ให้ request ที่ค้างดึง interval ถัดไปช้า

#### 4.2 ขั้นตอนการทำงานภายใน 1 Interval ของ `replay_http.py`
1. อ่านบล็อก JSON ของ Interval นั้น (`interval`, `phase`, `actual_attack`, `ip_counts`)
2. ถ้ากำหนด `--scale` (เช่น `0.5` หรือ `1.0`) ให้คูณจำนวน request ต่อ IP (ขั้นต่ำ 1 สำหรับ IP ที่มีอยู่ เพื่อไม่ให้ Unique IP count หายไปจน Entropy เพี้ยน)
3. แตก `{ip: count}` เป็นลิสต์แล้ว `random.shuffle()` เพื่อให้ทราฟฟิกของ Benign และ Attacker สลับกันเข้ามาสมจริงตลอดทั้ง Interval
4. ยิง `POST /api/login-simple` พร้อม:
   * Header: `Content-Type: application/json`, `X-Forwarded-For: <ip>`
   * Body: `{"username": "<random>", "password": "<random>"}`
5. นับผลลัพธ์แยก **2 กลุ่มชัดเจน (Benign IPs vs Attacker IPs `10.42.0.50–99`)**:
   * `benign_ok` (`200` / `401`) — ผู้ใช้ปกติเข้าถึงระบบได้
   * `benign_blocked_403` — False Positive จาก Entropy Detector
   * `benign_ratelimited_429` — ผู้ใช้ปกติโดนลูกหลงจาก Rate Limit
   * `attacker_passed` (`200` / `401`) — คำขอโจมตีที่หลุดไปถึง Backend
   * `attacker_blocked_403` — คำขอโจมตีที่โดน Entropy Detector สกัดสำเร็จ
   * `attacker_ratelimited_429` — คำขอโจมตีที่โดน Local Rate Limit สกัด
   * `errors_5xx_or_timeout` — ระบบล่ม / timeout
6. จบ Interval → Query ค่าสดจาก Kubernetes (`kubectl get hpa nginx-edos-sidecar-target -o json` และ `GET http://10.43.17.49:8080/api/blocked-ips`) บันทึกลงไฟล์ **`live_replay_metrics.csv`**

#### 4.3 CLI Arguments ที่ควรรองรับ
```bash
python3 replay_http.py \
  --file /home/myadmin/EDOS-Project/entropy-detector/json_generator/edos_replay_traffic.json \
  --target https://10.0.24.35:32001/api/login-simple \
  --interval-sec 30 \
  --start-interval 15 \
  --end-interval 45 \
  --scale 0.5 \
  --output live_replay_metrics.csv
```

> **หมายเหตุเรื่อง `--scale` และ `--interval-sec`:**
> * ช่วง `edos_on` มี ~12,500 reqs/interval ถ้าใช้ `--interval-sec 60 --scale 1.0` จะยิง ~208 req/s (เทียบกับ Local Rate Limit 100 rps/pod ของ Envoy → พอ 1–2 pods แรกโดนเต็ม HPA จะเริ่มสเกลทันที)
> * ถ้าใช้ `--interval-sec 30` (รันเร็วขึ้น 2 เท่า) แนะนำเริ่มทดสอบที่ `--scale 0.5` เพื่อคงอัตรา ~208 req/s เท่าเดิมโดยไม่โอเวอร์โหลดเครื่องคนยิง

---

### Step 5: การตรวจสอบความถูกต้องก่อนรันจริง (Smoke Test Checklist)

ก่อนรันเต็มรูปแบบ ให้ทดสอบ 3 ขั้นนี้ก่อนเพื่อยืนยันว่า XFF ทำงานครบทั้งลูป:

1. **ทดสอบยิง 1 Request ด้วย `curl`:**
   ```bash
   curl -sk -X POST https://10.0.24.35:32001/api/login-simple \
     -H "Content-Type: application/json" \
     -H "X-Forwarded-For: 203.0.113.99" \
     -d '{"username":"demo_user","password":"demo_password_123"}'
   ```
2. **ตรวจ Envoy Access Log:**
   ```bash
   kubectl logs -l app=nginx-sidecar-target -c envoy-sidecar --tail=5
   ```
   ต้องเห็น `"downstream_remote_address_no_port": "203.0.113.99"` (ไม่ใช่ IP ของ Node/Pod)
3. **ตรวจ `entropy-detector` Log:**
   ```bash
   kubectl logs -f deployment/entropy-detector -n default --tail=30
   ```
   ภายใน 1 interval ต้องเห็น `203.0.113.99` ปรากฏใน `Top 10 IPs`
4. **ตรวจการบล็อก 403:** รันเทสต์สั้น ๆ 5–8 intervals (เช่น `--start-interval 22 --end-interval 30`) แล้วเช็กว่าเมื่อเข้า `#26 (edos_on)` ตัว `entropy-detector` ตรวจเจอ Attack, เพิ่ม `10.42.0.50–99` ลง `/api/blocked-ips`, และ Envoy เริ่มตอบ `403` กลับมาใน Replayer

---

### Step 6: แผนการทดลองเปรียบเทียบ Policy (Experiment Matrix)

เมื่อ Smoke Test ผ่านแล้ว ให้รัน Replay ชุดเดียวกัน (`--start-interval`, `--end-interval`, `--scale` เท่ากันทุกเคส) เพื่อเปรียบเทียบ 3 สภาวะ:

| การทดลอง | การตั้งค่า Defense Policy | ตัวชี้วัดหลักที่เก็บจากระบบจริง |
| :--- | :--- | :--- |
| **Case 1: No Defense** | ปิด Lua 403 + ปิด/เปิด Local Rate Limit สูงมาก | Peak Pods, Total Pod-Intervals, CPU%, Benign Success% |
| **Case 2: Rate Limit Only** | เปิดเฉพาะ Local Rate Limit (100 rps/pod), ปิด Lua 403 | ดูว่า Attacker แย่ง Token จน Benign โดน `429` แค่ไหน และ HPA บวมแค่ไหน |
| **Case 3: Entropy Detector + Lua 403 + Rate Limit** | เปิดครบทุกด่าน (Lua 403 ด่าน 1 → Rate Limit ด่าน 2) | Attacker Blocked% (`403`), Benign Availability% (`200/401`), **จำนวน Pod-Intervals ที่ประหยัดได้จริงบน K8s HPA** |

---

## สรุปไฟล์ที่จะเกี่ยวข้องเมื่อเริ่มลงมือทำ

* `envoy-config.yaml` (VM) — ปรับ `xff_num_trusted_hops: 1`, แก้ Lua อ่าน `x-envoy-external-address`, สลับลำดับ Lua ขึ้นหน้า Local Rate Limit
* `entropy-detector/entropy-detector.yaml` (VM) — ซิงก์ `INTERVAL_SECONDS` และ `VOLUME_TOLERANCE`
* `Http_replay/replay_http.py` (Local + VM) — สคริปต์ Async HTTP Replayer ตัวใหม่พร้อมระบบเก็บสถิติและ HPA CSV
