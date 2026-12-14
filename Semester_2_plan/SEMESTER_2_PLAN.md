# แผนงานโครงงาน 2 (Semester 2 Plan) — แก้ตาม Comment อาจารย์

เอกสารนี้รวบรวมแนวทางปรับปรุงงานวิจัยสำหรับ **โครงงาน 2** จาก 2 ประเด็นหลักที่อาจารย์คอมเมนต์จากการนำเสนอโครงงาน 1:
1. **มุมมองการป้องกัน EDoS ต้องกว้างกว่าแค่ Envoy Policy** (ต้องศึกษาและทดลองฝั่ง **Auto-Scaling Policy / ASG / HPA** และมาตรการชั้นอื่น ๆ ด้วยว่า *อะไรกันได้ อะไรกันไม่ได้*)
2. **Time Frame การทดลอง 5 นาทีสั้นเกินไป** เมื่อเทียบกับโลก Cloud จริง (ต้องขยับเป็นหลักชั่วโมงขึ้นไป พร้อมวิธีรันที่สะดวก ไม่ต้องนั่งเฝ้าข้ามวันข้ามคืน)

---

## ส่วนที่ 1: ขยายขอบเขตการศึกษา Defense Policies (มากกว่าแค่ Envoy)

> **โจทย์จากอาจารย์:** ถ้าหัวข้อคือการศึกษาเรื่อง **EDoS** จะดูแค่ Rate Limit ของ Envoy อย่างเดียวไม่ได้ เพราะหัวใจของ EDoS คือการโจมตีกลไก **Auto-Scaling + Billing** ของ Cloud ดังนั้นต้องศึกษาให้ครบว่า *กลไกป้องกันแต่ละชั้นกันอะไรได้บ้าง และมีช่องโหว่อะไรบ้าง*

### 1.1 สิ่งที่ควรศึกษาและทดลองเพิ่ม (แยกตามชั้นของระบบ)

#### A. ชั้น Auto-Scaling Policy (HPA / ASG Policy) ⭐ *จุดที่อาจารย์จี้โดยตรง*
- [ ] **Scale-Up Policy (`behavior.scaleUp`):**
  - ลองปรับ `stabilizationWindowSeconds` (เช่น `0s` vs `60s` vs `120s`) เพื่อดูว่าถ้าระบบ "ใจเย็นขึ้น" ก่อนสั่งเพิ่ม Pod จะช่วยลดอาการตกใจจาก Burst สั้น ๆ ของ Yo-Yo ได้แค่ไหน
  - ลองจำกัดอัตราการเพิ่ม Pod (`policies`: เพิ่มได้ทีละ 1–2 Pods ต่อนาที แทนที่จะดีดทีเดียว 4–10 Pods)
  - *Trade-off ที่ต้องเก็บผล:* ประหยัด Pod ขึ้นจริง แต่ Latency / Error ช่วง Spike ของผู้ใช้ปกติจะแย่ลงไหม?
- [ ] **Scale-Down Policy (`behavior.scaleDown`):**
  - ทดสอบเปรียบเทียบ Cooldown / `stabilizationWindowSeconds` แบบสั้น (`60s`) vs ค่ามาตรฐาน Cloud จริง (`300s` = 5 นาที)
  - *จุดขายสำหรับ Yo-Yo:* ถ้า Cooldown ยาว (300s) Yo-Yo แค่ยิงกระตุก 1 ครั้งทุก 4 นาทีก็เลี้ยง Pod ค้างได้ฟรี ๆ ตลอดวัน — แต่ถ้าลด Cooldown ให้สั้นเกินไป ระบบจะเกิด **Pod Thrashing** (สร้าง-ลบรัว ๆ จนเสีย Cold-start overhead)
- [ ] **การเลือก Metric สำหรับ Scale (Metric Selection):**
  - ชี้ให้เห็นจุดอ่อนของการใช้ **`CPU Utilization`** อย่างเดียว (เพราะแค่ Envoy ถอดรหัส TLS หรือตอบ 429 ก็กิน CPU จนปั่น HPA ให้บวมได้ ทั้งที่คำขอไม่ได้เข้าแอปจริง!)
  - ศึกษาทางเลือกแบบ **Custom Metrics (เช่น Prometheus Adapter / KEDA):** สเกลตาม *Valid Requests/s (เฉพาะ 200/401 ไม่นับ 403/429)* หรือ *Queue Length* แทน CPU เพียว ๆ
- [ ] **Hard Cap / Budget Guardrails (`maxReplicas`, `ResourceQuota`):**
  - ล็อกเพดานสูงสุดเพื่อคุมงบไม่ให้บานปลาย แต่ชี้ให้เห็นข้อเสียว่า *"การตั้ง Max Cap ต่ำเกินไปจะเปลี่ยน EDoS ให้กลายเป็น DoS (ผู้ใช้ปกติเข้าไม่ได้แทน)"*

#### B. ชั้น Network / Perimeter (L3–L4) — ดักก่อนถึง Envoy/Pod
- [ ] **Dynamic IP Ban ระดับ Kernel (eBPF / XDP / iptables / Cilium / KubeArmor):**
  - แก้จุดอ่อนที่เจอในเทอม 1 ว่าการบล็อก L7 (ตอบ 429/403) ยังเสีย CPU ค่า TLS Handshake
  - *ศึกษา/เปรียบเทียบ:* หากส่ง IP จาก `entropy-detector` ไป Drop แพ็กเก็ตทิ้งที่ระดับ L3/L4 ก่อนถึง Envoy จะช่วยลด CPU Overhead ของ Pod และกัน HPA บวมได้ดีกว่า L7 แค่ไหน
- [ ] **Connection / SYN Limit ระดับ Perimeter:**
  - จำกัดจำนวน Concurrent Connection ต่อ IP ตั้งแต่ขอบเครือข่าย (ช่วยกัน Slowloris และ Connection Exhaustion ก่อนกิน RAM ของ Gateway/Sidecar)

#### C. ชั้น Application / Proxy & Behavioral Detection (L7) — พระเอกของเทอม 2
- [ ] **Static Rate Limit + Timeout (จากเทอม 1):**
  - ใช้เป็น Baseline เปรียบเทียบ — สรุปจุดอ่อนชัดเจนว่ากัน Flood/Slowloris จาก IP เดียวได้ แต่แพ้ **Distributed Yo-Yo** และยังมีปัญหา Attacker แย่ง Token Bucket ของผู้ใช้ปกติ
- [ ] **ลำดับของ Defense Policy (Filter Chaining Order):**
  - ทดสอบสลับลำดับใน Envoy: เอา **Known-Attacker Block (Lua 403)** ไว้ **หน้า** **Local Rate Limit (429)** เพื่อพิสูจน์ว่าช่วยรักษา Availability ของผู้ใช้ปกติ (Benign Users) ไม่ให้โดนลูกหลง 429
- [ ] **Anomaly / Behavioral Detection (`entropy-detector`):**
  - ใช้ **Volume-Weighted Shannon Entropy + K-Means + Ratio Verification** แยก IP คนร้ายออกจากผู้ใช้ปกติแบบอัตโนมัติ (แก้ปัญหา Distributed / Low-and-Slow Yo-Yo ที่ Static Rate Limit จับไม่ได้)
- [ ] **Challenge-Response / Proof-of-Work (ศึกษาเชิงเปรียบเทียบใน Literature):**
  - เช่นแนวคิด *EDoS-Shield / CAPTCHA / Crypto Puzzle (sPoW)* สำหรับ IP กลุ่ม `Suspicious` (ที่ยังไม่ชัวร์ 100% ว่าเป็นโจร) เพื่อผลักต้นทุนการคำนวณกลับไปให้คนร้ายแทนการแบนผิดคน (ลด False Positive)

#### D. ชั้น Cloud Architecture & FinOps (มิติเศรษฐกิจของ EDoS)
- [ ] **สถาปัตยกรรมแยก Resource (Gateway vs Sidecar):**
  - สรุปผลจากเทอม 1 ต่อยอดว่า Sidecar แย่ง CPU กับแอปใน Pod เดียวกันจนปั่น HPA ง่ายกว่า ส่วน Gateway แยกโหลดได้ดีกว่าแต่ต้องทำ Multi-Replica + Global Rate Limit เพื่อกัน SPOF
- [ ] **FinOps / Cost Monitoring & Anomaly Alerts:**
  - ศึกษาเครื่องมือฝั่ง Cloud จริง เช่น AWS Budgets, CloudWatch Cost Anomaly Detection — ชี้ให้เห็นว่ามันเป็น **Reactive Defense** (แจ้งเตือนช้าเป็นชั่วโมง/วัน รู้ตัวตอนเสียเงินไปแล้ว) จึงยังต้องมี Real-time Defense ข้างต้นช่วย

---

### 1.2 ตารางสรุปภาพรวม (Checklist เปรียบเทียบ: อะไรกันได้ / ไม่ได้)

| กลไกป้องกัน | ชั้น (Layer) | กัน Flood | กัน Slowloris | กัน Distributed Yo-Yo | ข้อจำกัด / ช่องโหว่สำคัญ |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Static Rate Limit (429)** | L7 | ดี | ต่ำ | ไม่ได้ | ตอบ 429 ยังกิน CPU, โดน Spoof/Botnet หลบได้, Benign โดนลูกหลง |
| **Connection Timeout** | L4/L7 | ไม่ได้ | ดีมาก | ไม่ได้ | กันเฉพาะการแช่ Socket ไม่ได้ลด Request Volume |
| **HPA / ASG Policy Tuning** | Orchestration | บางส่วน | ไม่ได้ | **ช่วยลดผลกระทบได้** | ปรับช้าไป = ช้า/ล่มช่วง Spike, ปรับเร็วไป = Thrashing, กันได้แค่ชะลอ ไม่ได้คัดแยกโจร |
| **Custom Metric HPA (Valid RPS)** | Orchestration | ดี | บางส่วน | บางส่วน | ไม่โดน 429/403 ปั่น CPU แต่ถ้าโจรส่ง Valid Request เข้าแอปได้ก็ยังสเกลอยู่ดี |
| **Entropy Detector + Lua 403** | L7 Behavioral | ดีมาก | ปานกลาง | **ดีมาก (พระเอก)** | ต้องมีช่วง Warmup / Interval delay, ยังมีค่า TLS overhead เล็กน้อยก่อนดีด 403 |
| **L3/L4 Dynamic Drop (eBPF/iptables)** | L3/L4 Kernel | ดีมาก | ดีมาก | ดีมาก (เมื่อจับคู่ตัวตรวจจับ) | แบนผิด IP/NAT องค์กรจะกระทบผู้ใช้ปกติหลายคน |
| **FinOps / Billing Alert** | Cloud Ops | ไม่ได้ (ช้า) | ไม่ได้ | แจ้งเตือนย้อนหลัง | ป้องกันแบบ Real-time ไม่ได้ แค่ช่วยจำกัดความเสียหายรายวัน/เดือน |

---

## ส่วนที่ 2: วางแผน Time Frame การทดลอง (ให้สมจริงระดับ Cloud โดยไม่ต้องนั่งเฝ้าข้ามคืน)

> **โจทย์จากอาจารย์:** ทดลองแค่ 5 นาที Resource และ HPA ยังไม่ทันวิ่งครบวงจรของ Cloud จริง (แค่ Default Scale-down Stabilization Window ของ Kubernetes/AWS ASG ก็ 5 นาที = 300 วินาทีแล้ว!) ควรทดลองในสเกลเวลาหลัก **ชั่วโมง** หรือมากกว่านั้น

### แนวทางการทดลองที่แนะนำ: **แบบ 2 ระดับ (Two-Tier Experiment) + รันอัตโนมัติ**

วิธีนี้เป็นมาตรฐานที่ใช้ในงานวิจัย Cloud Computing เพราะได้ทั้ง **"ข้อมูลจริงจากระบบที่รันนานเป็นชั่วโมง"** และ **"ภาพรวมค่าใช้จ่ายระยะยาวเป็นวัน/เดือน"** โดยที่เราไม่ต้องมานั่งเฝ้าหน้าจอครับ

---

### แนวทางที่ 1: รันจริงระดับ "หลักชั่วโมง" แบบอัตโนมัติ (Unattended Batch Run) ⭐ *ต้องทำ*
ใช้ไฟล์ `edos_replay_traffic.json` จาก Dataset CIC-IDS2017 ที่เรามีอยู่แล้ว — เพราะมันมีความยาว **93 นาที (1 ชั่วโมง 33 นาที)** พอดีเป๊ะ!

- [ ] **ปรับ HPA ให้ใช้ค่ามาตรฐาน Cloud จริง:**
  - ตั้ง `scaleDown.stabilizationWindowSeconds: 300` (5 นาที ตามค่า Default จริงของ K8s) เพื่อให้เห็นชัด ๆ ว่า Yo-Yo กินประโยชน์จาก Cooldown 5 นาทียังไงในระยะเวลา 1.5 ชั่วโมง
- [ ] **เขียน Orchestrator Script (`run_batch_experiments.sh`) รันต่อกันเองอัตโนมัติ:**
  - สคริปต์จะวนรันทีละ Scenario เองทั้งหมด:
    1. Apply config ของ Scenario นั้น (`No Defense` / `HPA Tuning Only` / `Rate Limit Only` / `Full Entropy + HPA Tuning`)
    2. Restart `nginx-edos-sidecar-target` และ `entropy-detector` ให้สะอาด (`Interval #1`, `blocked_ips = 0`)
    3. รอ Pod Ready + Cool down 2 นาที
    4. รัน `replay_http.py` ยาว **93 นาที** พร้อมเก็บ log: `Pods`, `CPU%`, `200/401`, `403`, `429`, `5xx`, `Latency` ลงไฟล์ CSV อัตโนมัติ
    5. จบรอบ → สร้างกราฟ PNG สรุปให้อัตโนมัติ แล้วขึ้น Scenario ถัดไปทันที
- [ ] **วิธีรันแบบไม่ต้องนั่งเฝ้า:**
  - รันผ่าน `tmux` บนเครื่อง VM (`10.0.24.35`) ทิ้งไว้ตอนกลางคืนหรือก่อนไปเรียน:
    - 1 Scenario = ~1.5 ชม.
    - 4 Scenarios ต่อกัน = **~6.5 ชั่วโมง** (สั่งรันก่อนนอน ตื่นเช้ามาได้ CSV + กราฟครบทุกเคส!)

---

### แนวทางที่ 2: ขยายผลเป็น "24 ชั่วโมง / 30 วัน" ด้วย Trace-Driven Cost Simulation (เสริมความปัง)
ถ้าอาจารย์ถามต่อว่า *"แล้วถ้าโดน Yo-Yo แบบนี้ทั้งวัน หรือทั้งเดือน จะเสียเงินจริงเท่าไหร่?"* — เราไม่ต้องเปิด VM ทิ้งไว้ 30 วันครับ:

- [ ] **Calibrate โมเดลจากผลจริงในแนวทางที่ 1:**
  - เอาค่าจริงที่วัดได้จากรัน 93 นาที (เช่น อัตรา Pod-Minutes ต่อชั่วโมง, เวลาเฉลี่ยที่ HPA Scale-up/down, Detection Delay, % Attack Blocked) มาเป็นพารามิเตอร์ตั้งต้น
- [ ] **จำลอง Long-Horizon (24 ชม. / 7 วัน / 30 วัน) ด้วย Python (รันจบใน < 5 วินาที):**
  - แปลงหน่วย `Pod-Hours` เป็น **ค่าใช้จ่ายจริง (USD)** อ้างอิงเรตราคาจริงของ AWS Fargate / EKS / GCP Autopilot (เช่น vCPU/hour + GB-RAM/hour)
  - ได้กราฟเปรียบเทียบ **Estimated Monthly Cloud Bill** ระหว่างแต่ละ Policy ชัดเจนมาก (ตอบโจทย์คำว่า **Economic** ใน EDoS ได้ตรงเป้าที่สุด)

---

### แนวทางที่ 3: Time-Compression สำหรับช่วงพัฒนา/จูนค่า (Dev Mode เท่านั้น)
- [ ] ระหว่างที่กำลังลองผิดลองถูก (จูนค่า `DELTA`, `VOLUME_TOLERANCE`, หรือ `HPA behavior` หลาย ๆ สูตร) ไม่ต้องรอรอบละ 93 นาที
- [ ] ใช้โหมด **ย่นเวลาแบบคงสัดส่วน (Proportional Time Scaling)** เช่น ย่น 2× หรือตัดช่วงเฉพาะ Interval `#15–#45` (ใช้เวลาแค่ ~15–20 นาที/รอบ) เพื่อเช็กแนวโน้มเร็ว ๆ
- [ ] **กฎเหล็ก:** ผลที่จะเอาไปใส่ในเล่ม/สไลด์จริง ต้องรันด้วย **เวลาจริง 1:1 (93 นาทีเต็ม)** จากแนวทางที่ 1 เท่านั้น เพื่อไม่ให้โดนทักเรื่องเวลาเพี้ยน

---

## ส่วนที่ 3: Action Checklist (ไล่ทำทีละขั้นสำหรับโครงงาน 2)

### Phase 1: เตรียมระบบ Real HTTP Replay & Telemetry (สัปดาห์ที่ 1–2)
- [ ] ปรับ `envoy-config.yaml` (`xff_num_trusted_hops: 1`, Lua อ่าน `x-envoy-external-address`, สลับ Lua 403 ขึ้นหน้า Local Rate Limit)
- [ ] สร้าง `replay_http.py` จากแผนใน `Http_replay/HTTP_REPLAY_PLAN.md` ให้เก็บ CSV ครบ (`Pods`, `CPU%`, `Benign OK/403/429`, `Attacker Pass/403/429`, `Latency`)
- [ ] ทำ Smoke Test สั้น ๆ (5–10 นาที) ให้ชัวร์ว่า XFF, Entropy Detector, Lua 403, และ HPA ทำงานประสานกันครบทั้งลูป

### Phase 2: ทดลองเทียบ Defense Policies — รวมฝั่ง HPA/ASG Policy (สัปดาห์ที่ 3–4)
- [ ] เตรียมชุด Config เปรียบเทียบอย่างน้อย **5 Scenarios**:
  1. `Baseline (No Defense)` — HPA default (cooldown 300s), ไม่เปิด Rate Limit / Entropy
  2. `Rate Limit Only` — Envoy Local/Global Rate Limit (ผลจากเทอม 1)
  3. `HPA Policy Tuning Only` — ปรับ `scaleUp` window/rate limit + `scaleDown` cooldown (เปรียบเทียบ 60s vs 300s) โดยไม่เปิด Entropy
  4. `Entropy Detector + Lua 403 (Default HPA)` — เปิดระบบตรวจจับ + บล็อก 403 (Lua หน้า Rate Limit)
  5. `Combined Defense (Entropy + Lua 403 + Tuned HPA)` — ผสานทั้งสองฝั่ง (และถ้ามีเวลาเพิ่ม **Custom Metric HPA** หรือ **L3/L4 Drop** เป็นตัวที่ 6)
- [ ] เขียนสคริปต์ `run_batch_experiments.sh` รันยาว 93 นาทีอัตโนมัติใน `tmux` บน VM

### Phase 3: วิเคราะห์ผล & แปลงเป็นมูลค่าทางเศรษฐกิจ (สัปดาห์ที่ 5–6)
- [ ] เขียนสคริปต์พล็อตกราฟเปรียบเทียบ Time-Series ตลอด 93 นาที (จำนวน Pods vs เวลา, CPU% vs เวลา, Benign Success Rate vs Attacker Block Rate)
- [ ] คำนวณ **Pod-Minutes / Pod-Hours** จริงของทุก Scenario
- [ ] ทำ **24h / 30-Day Cost Projection** เทียบราคา Cloud จริง (USD) เพื่อสรุปความคุ้มค่าเชิงเศรษฐกิจ
- [ ] ทำตารางสรุป *"อะไรกันได้ / กันไม่ได้ + ข้อแลกเปลี่ยน (Cost vs Availability vs Latency)"*

### Phase 4: สรุปเล่มและเตรียมตอบคำถามกรรมการ (สัปดาห์ที่ 7+)
- [ ] เตรียมสไลด์ภาพรวม **Multi-Layer EDoS Defense** (L3/L4 → L7 Proxy → Behavioral Detection → HPA/ASG Policy → FinOps)
- [ ] เตรียมคำตอบเรื่องจุดอ่อนของแต่ละ Policy (เช่น ทำไม HPA Tuning อย่างเดียวไม่พอ, ทำไม Rate Limit อย่างเดียวไม่พอ, และทำไม Entropy + Policy Layering ถึงดีที่สุด)

(ทำให้เห็นภาพ instance โลกจริง เทียบกับ provisioning)

yoyo attack ต้องมี ramp up ขึ้นไป คาไปกี่วิ ลดยังไง (หา parameter เพิ่ม เช่น parameter -> การเพิ่ม user กี่วิ, ลด user กี่วินาที, พวกนี้ถือว่าเป็น parameter เหมือนกัน ไม่ใช่แค่ user, ramp up)

** กัน DDOS กับ EDoS ต่างกันยังไง (เอา entropy ที่รัน ไปตอบซะ) **

** ตอนนี้เสริมฐานก่อน คือ หาพวก asg policy, tweak variable (ทำ comment กรรมการก่อน) **