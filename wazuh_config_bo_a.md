# Cấu hình Wazuh cho Bộ A

Giả định Wazuh 4.x. Tên menu, đường dẫn và tên rule có thể khác theo phiên bản; kiểm tra từng bước ở mục 8 trước khi tin cấu hình.

## 1. Kiến trúc và một quyết định quan trọng: lọc log trước khi vào Wazuh

Bộ A cần **flow** (khối lượng lớn). Wazuh chỉ cần **cảnh báo và log bảo mật**. Vì vậy đi hai đường riêng:

| Nguồn | Tới Wazuh | Tới máy ML (Bộ A) |
|---|---|---|
| Log hệ thống và firewall (filterlog) của pfSense/OPNsense | Agent hoặc syslog | Không |
| Suricata, sự kiện `alert` | Agent đọc file | Không cần |
| Suricata, sự kiện `flow` | **Không** | syslog TCP (cổng 5514) → `anomaly_ids.py run --syslog-port 5514` |
| PCAP của thiết bị IoT | Không | `tcpdump ... -w - \| anomaly_ids.py run --pcap -` hoặc file |
| Log cảm biến (telemetry) | **Không** (chỉ gửi sự kiện bảo mật) | JSONL → `--telemetry` |
| Log và sự kiện của gateway IoT | Agent trên gateway | Không |
| **Cảnh báo ML của Bộ A** | Agent trên máy ML đọc `alerts.json` | — |

Không đẩy toàn bộ flow hay mọi giá trị cảm biến vào Wazuh: tốn băng thông, CPU của manager và dung lượng chỉ mục mà không tạo thêm cảnh báo.

```
pfSense/OPNsense ──(syslog-ng: chỉ alert)────────► Wazuh manager ◄── agent ◄── gateway IoT
        │                                              ▲
        └──(syslog-ng: chỉ flow, TCP 5514)──► Máy ML ──┘  (agent đọc alerts.json của Bộ A)
```

---

## 2. Wazuh manager (`/var/ossec/etc/ossec.conf`)

Thêm hai khối `<remote>` để nhận syslog. Giữ nguyên khối `secure` (cổng 1514) cho agent.

```xml
<ossec_config>
  <!-- syslog từ pfSense / OPNsense -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.1.1</allowed-ips>
    <allowed-ips>192.168.2.1</allowed-ips>
  </remote>

  <!-- syslog từ gateway / thiết bị IoT (TCP, chỉ dải IoT) -->
  <remote>
    <connection>syslog</connection>
    <port>5515</port>
    <protocol>tcp</protocol>
    <allowed-ips>10.50.0.0/24</allowed-ips>
  </remote>
</ossec_config>
```

```bash
sudo systemctl restart wazuh-manager
sudo ss -lunp | grep 514 ; sudo ss -ltnp | grep 5515        # kiểm tra đã lắng nghe
```

Lưu ý:
- Syslog của manager **không xác thực và không mã hoá**. Chỉ đặt trong VLAN quản trị hoặc VPN, luôn dùng `allowed-ips`, và mở cổng trên tường lửa của manager chỉ cho các IP đó.
- Manager chỉ nhận syslog dạng RFC3164. Thiết bị gửi định dạng khác cần chỉnh phía gửi (xem mục 4).
- Giữ `<logall_json>no</logall_json>` khi chạy thật (chỉ bật tạm khi gỡ lỗi).
- Mở cổng agent → manager: 1514/TCP (log) và 1515/TCP (đăng ký agent).

---

## 3. pfSense

### 3.1 Cách A (khuyến nghị): Wazuh agent trên pfSense + nhóm agent

Wazuh không phát hành gói agent chính thức cho pfSense. Các hướng dẫn cộng đồng cài agent từ kho FreeBSD; hãy kiểm tra tương thích với bản pfSense và Wazuh của bạn trước khi triển khai thật.

Trên manager, tạo nhóm `pfSense`, gán agent vào nhóm rồi sửa `/var/ossec/etc/shared/pfSense/agent.conf`:

```xml
<agent_config>
  <!-- log tường lửa (filterlog): manager đã có sẵn decoder và rule cho định dạng này -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/filter.log</location>
  </localfile>

  <!-- cảnh báo Suricata: file đã lọc chỉ còn event_type=alert (xem 3.3) -->
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve-alerts.json</location>
  </localfile>
</agent_config>
```

### 3.2 Cách B: syslog từ pfSense

*Status → System Logs → Settings → Remote Logging*: bật gửi log, nhập `IP_MANAGER:514`, chọn nội dung (System, Firewall events, DNS, DHCP). Trên manager đã có khối `<remote>` ở mục 2. Cách này chỉ đưa được log hệ thống và tường lửa. Với Suricata, dùng 3.3 thay vì gửi qua syslog.

### 3.3 Tách Suricata: alert vào Wazuh, flow vào máy ML (gói `syslog-ng` trên pfSense)

Trong cấu hình syslog-ng (tab Advanced của gói; tên khoá có thể khác theo phiên bản):

```
source s_eve {
    wildcard-file(base-dir("/var/log/suricata") filename-pattern("eve.json")
                  recursive(yes) follow-freq(1) flags(no-parse));
};
filter f_alert { message('"event_type":"alert"'); };
filter f_flow  { message('"event_type":"flow"'); };

# alert -> file mà Wazuh agent đọc
destination d_alert { file("/var/log/suricata/eve-alerts.json" template("$MSG\n")); };
# flow -> máy ML (Bộ A), JSON thuần mỗi dòng
destination d_ml    { network("IP_MAY_ML" port(5514) transport("tcp") template("$MSG\n")); };

log { source(s_eve); filter(f_alert); destination(d_alert); };
log { source(s_eve); filter(f_flow);  destination(d_ml); };
```

Chú ý: bật loại sự kiện `flow` (và `alert`) trong phần EVE Output của Suricata trên từng interface; cần xoay vòng `eve-alerts.json` (logrotate hoặc xoay vòng của syslog-ng); nếu `wildcard-file` không chạy ở bản của bạn, dùng `file()` cho từng interface.

---

## 4. OPNsense

### 4.1 Cách A: plugin Wazuh agent

Cài `os-wazuh-agent` (*System → Firmware → Plugins*), rồi cấu hình ở mục Wazuh Agent: địa chỉ manager, bật dịch vụ, chọn các ứng dụng syslog muốn gửi. Theo tài liệu OPNsense, có thể chọn "Intrusion detection events" trong phần cài đặt chung để gửi các sự kiện của Suricata. Do Wazuh chỉ hỗ trợ syslog RFC3164, plugin ghi một bản sao các sự kiện đã chọn vào `/var/ossec/logs/opnsense_syslog.log` để agent đọc.

Muốn thêm file riêng vào agent, plugin dùng thư mục mẫu `ossec_config.d`; ví dụ tệp `099-my-feed.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

### 4.2 Cách B: syslog

*System → Settings → Logging → Targets*: thêm đích `IP_MANAGER:514` (UDP), chọn các ứng dụng. Với Suricata gửi qua syslog, dòng JSON bị bọc header syslog nên decoder JSON mặc định không đọc được; cộng đồng đề xuất decoder tuỳ chỉnh (kết quả không đồng đều giữa các phiên bản, cần thử):

```xml
<!-- /var/ossec/etc/decoders/local_decoder.xml -->
<decoder name="suricata-syslog-json">
  <program_name>suricata</program_name>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
```
Nếu `wazuh-logtest` vẫn cho decoder `json` mà không ra các field, hãy chuyển sang Cách A hoặc agent đọc file.

### 4.3 Tách alert và flow trên OPNsense

GUI không cho lọc theo loại sự kiện. Nếu cần như 3.3, chạy `syslog-ng`/`filebeat`-tương đương hoặc đọc `/var/log/suricata/eve.json` bằng agent và để manager bỏ qua sự kiện không phải alert (xem mục 9).

---

## 5. Suricata trên máy Linux

Cài Wazuh agent trên chính máy chạy Suricata và thêm vào `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```
Restart agent (`sudo systemctl restart wazuh-agent`). Bộ luật Suricata của Wazuh dựa trên định dạng JSON của `eve.json`, nên phải dùng `log_format json`.

---

## 6. IoT sensor và gateway

Cảm biến nhỏ (LoRa, Zigbee, BLE, MCU) **không chạy được Wazuh agent**. Phần được giám sát là:
- **Gateway** (Linux): cài agent.
- **Network server / broker** (ChirpStack, Mosquitto...): log của dịch vụ.
- **Thiết bị có thể gửi syslog** (ESP32, camera, router IoT): gửi tới cổng syslog 5515.
- **Hành vi cảm biến**: lấy từ sự kiện bảo mật do gateway sinh ra, và từ cảnh báo ML của Bộ A (profile `telemetry`, PCAP).

### 6.1 Agent trên gateway (`/var/ossec/etc/ossec.conf`)

```xml
<ossec_config>
  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location></localfile>
  <localfile><log_format>syslog</log_format><location>/var/log/mosquitto/mosquitto.log</location></localfile>
  <!-- sự kiện bảo mật IoT do gateway ghi, định dạng ở 6.3 -->
  <localfile><log_format>json</log_format><location>/var/log/iot/events.jsonl</location></localfile>

  <!-- theo dõi thay đổi cấu hình broker và network server -->
  <syscheck>
    <directories check_all="yes" realtime="yes">/etc/mosquitto,/etc/chirpstack</directories>
  </syscheck>
</ossec_config>
```
Đường dẫn là ví dụ; chỉnh theo hệ thống của bạn.

### 6.2 Telemetry: ghi ra file riêng cho Bộ A, KHÔNG đưa vào Wazuh

```bash
# /usr/local/bin/mqtt-telemetry.sh  (chạy bằng systemd; điều chỉnh topic và trường JSON)
mosquitto_sub -h localhost -t 'sensors/+/data' -F '%t %p' | \
while IFS=' ' read -r topic payload; do
  echo "$payload" | jq -c --arg t "$topic" '{ts: now, device: ($t | split("/")[1]), topic: $t, value: .value}'
done >> /var/log/iot/telemetry.jsonl
```
Tên cột `ts`, `device`, `value` trùng mặc định của Bộ A, nên dùng trực tiếp:

```bash
python anomaly_ids.py collect --profile telemetry --input /var/log/iot/telemetry.jsonl --out baseline_tel.npz
python anomaly_ids.py run --model iforest --telemetry /var/log/iot/telemetry.jsonl
```
(Cách này tạo một process cho mỗi tin nhắn nên chỉ hợp với tần suất thấp; tải lớn thì viết bộ đăng ký MQTT riêng.)

### 6.3 Định dạng sự kiện bảo mật IoT (ghi vào `events.jsonl`)

Ví dụ một dòng JSON mỗi sự kiện, do script trên gateway hoặc hook của network server tạo ra:

```json
{"source_type":"iot","gateway":"gw-01","device":"node-12","event":"join_failed","detail":"MIC mismatch"}
```
Các giá trị `event` gợi ý: `join_failed`, `mic_failed`, `auth_failed`, `fcnt_replay`, `duplicate_devaddr`, `device_silent`.

### 6.4 Rule cho sự kiện IoT (`/var/ossec/etc/rules/iot_rules.xml`)

```xml
<group name="iot,">
  <rule id="100400" level="3">
    <decoded_as>json</decoded_as>
    <field name="source_type">^iot$</field>
    <description>IoT: sự kiện từ gateway $(gateway)</description>
  </rule>

  <rule id="100410" level="8">
    <if_sid>100400</if_sid>
    <field name="event">^(join_failed|mic_failed|auth_failed)$</field>
    <description>IoT: $(event) từ thiết bị $(device)</description>
  </rule>

  <rule id="100411" level="11" frequency="5" timeframe="120">
    <if_matched_sid>100410</if_matched_sid>
    <same_field>device</same_field>
    <description>IoT: $(event) lặp lại từ $(device): nghi dò khoá hoặc giả mạo thiết bị</description>
  </rule>

  <rule id="100420" level="10">
    <if_sid>100400</if_sid>
    <field name="event">^(fcnt_replay|duplicate_devaddr)$</field>
    <description>IoT: nghi phát lại gói hoặc trùng địa chỉ thiết bị ($(device))</description>
  </rule>

  <rule id="100430" level="7">
    <if_sid>100400</if_sid>
    <field name="event">^(device_silent)$</field>
    <description>IoT: thiết bị $(device) ngừng gửi dữ liệu</description>
  </rule>
</group>
```

### 6.5 Thiết bị IoT gửi syslog thẳng

Cấu hình thiết bị gửi tới `IP_MANAGER:5515` (TCP, RFC3164). Muốn rule riêng cho từng loại thiết bị, viết decoder theo `program_name` của chúng trong `local_decoder.xml`, rồi kiểm tra bằng `wazuh-logtest`.

---

## 7. Máy ML của Bộ A: gửi cảnh báo ML vào Wazuh

Agent trên máy ML (`ossec.conf`):

```xml
<localfile><log_format>json</log_format><location>/var/log/anomaly-ids/alerts.json</location></localfile>
<localfile><log_format>json</log_format><location>/var/log/anomaly-ids/control.json</location></localfile>
```

Rule (`/var/ossec/etc/rules/anomaly_ids_rules.xml`), phiên bản có trường `profile` mới của Bộ A v2. Mỗi alert mang `profile` = `suricata`, `ciciot2023`, `nbaiot`, `iotwin` hoặc `telemetry`:

```xml
<group name="ml,anomaly_ids,">
  <rule id="100300" level="3">
    <decoded_as>json</decoded_as>
    <field name="integration">anomaly-ids</field>
    <description>Anomaly-IDS: sự kiện ML</description>
  </rule>

  <!-- model ACTIVE, dữ liệu Suricata -->
  <rule id="100310" level="6">
    <if_sid>100300</if_sid>
    <field name="mode">^active$</field>
    <field name="profile">^suricata$</field>
    <description>Anomaly-IDS [$(ml_model)]: bất thường mạng từ $(srcip), $(flow_count) flow, lệch: $(top_features)</description>
    <group>anomaly,</group>
  </rule>
  <rule id="100311" level="9">
    <if_sid>100310</if_sid>
    <field name="anomaly_confidence" type="pcre2">^(0\.[89]|1)</field>
    <description>Anomaly-IDS [$(ml_model)]: độ tin cậy cao từ $(srcip) (conf $(anomaly_confidence))</description>
    <group>anomaly,</group>
  </rule>

  <!-- model ACTIVE, dữ liệu IoT (PCAP hoặc telemetry) -->
  <rule id="100315" level="7">
    <if_sid>100300</if_sid>
    <field name="mode">^active$</field>
    <field name="profile">^(ciciot2023|nbaiot|iotwin|telemetry)$</field>
    <description>Anomaly-IDS IoT [$(profile)/$(ml_model)]: bất thường từ $(srcip), lệch: $(top_features)</description>
    <group>anomaly,iot,</group>
  </rule>
  <rule id="100316" level="10">
    <if_sid>100315</if_sid>
    <field name="anomaly_confidence" type="pcre2">^(0\.[89]|1)</field>
    <description>Anomaly-IDS IoT [$(profile)/$(ml_model)]: độ tin cậy cao từ $(srcip) (conf $(anomaly_confidence))</description>
    <group>anomaly,iot,</group>
  </rule>

  <!-- model SHADOW: mức thấp, chỉ để so sánh trên dashboard -->
  <rule id="100320" level="3">
    <if_sid>100300</if_sid>
    <field name="mode">^shadow$</field>
    <description>Anomaly-IDS shadow [$(profile)/$(ml_model)]: $(srcip), $(flow_count) mẫu</description>
    <group>anomaly_shadow,</group>
  </rule>

  <!-- nhật ký đổi model -->
  <rule id="100330" level="8">
    <decoded_as>json</decoded_as>
    <field name="integration">anomaly-ids-control</field>
    <field name="event">^model_changed$</field>
    <description>Anomaly-IDS: đổi model, active=$(active)</description>
  </rule>
  <rule id="100331" level="9">
    <decoded_as>json</decoded_as>
    <field name="integration">anomaly-ids-control</field>
    <field name="event">^refused$</field>
    <description>Anomaly-IDS: yêu cầu đổi model bị từ chối</description>
  </rule>
</group>
```
Với profile `telemetry`, `srcip` là **tên thiết bị** (không phải IP). Rule 100310 và 100315 loại trừ nhau theo `profile`, nên mỗi alert chỉ khớp một rule.

---

## 8. Kiểm tra từng bước

```bash
# 1) Manager đang nghe syslog chưa?
sudo ss -lunp | grep ':514' ; sudo ss -ltnp | grep ':5515'
# 2) Log có tới manager không? (trên manager)
sudo tcpdump -ni any port 514 or port 5515
# 3) Agent có kết nối không? (trên manager)
sudo /var/ossec/bin/agent_control -l
# 4) Một dòng log có được decode và khớp rule không? Dán một dòng mẫu vào:
sudo /var/ossec/bin/wazuh-logtest
# 5) Cảnh báo xuất hiện chưa?
sudo tail -f /var/ossec/logs/alerts/alerts.json
# 6) Lỗi của manager / agent
sudo tail -f /var/ossec/logs/ossec.log
```
Sau mỗi thay đổi decoder, rule, hoặc `ossec.conf`: `sudo systemctl restart wazuh-manager`. Nếu cần xem log thô trước khi decode, bật tạm `<logall_json>yes</logall_json>` rồi đọc `/var/ossec/logs/archives/archives.json`, nhớ tắt lại sau khi xong.

Thứ tự gỡ lỗi khi không thấy alert: (1) gói có tới manager không (tcpdump) → (2) có bị `allowed-ips` chặn không (`ossec.log`) → (3) `wazuh-logtest` có decode đúng và khớp rule không → (4) mức rule có đủ để lưu và hiển thị không (alert mức < 3 không vào chỉ mục mặc định).

---

## 9. Vận hành và bảo mật

- **Giờ hệ thống**: đồng bộ NTP trên firewall, gateway, máy ML và manager. Sai giờ làm lệch cửa sổ thời gian của Bộ A và làm khó đối chiếu sự kiện.
- **Khối lượng**: sự kiện Suricata không phải `alert` thường có mức 0 trong bộ luật mặc định của Wazuh (không vào chỉ mục alert) nhưng vẫn tốn băng thông và CPU của manager khi đưa vào. Hãy đo bằng `archives.json` hoặc tải CPU, và dùng phương án lọc ở 3.3 nếu cao.
- **Phân quyền**: agent của gateway và máy ML nên là agent riêng với nhóm riêng (ví dụ `iot-gateways`, `ml-hosts`), `agent.conf` theo nhóm quản trị tập trung.
- **Syslog không mã hoá**: đặt trong VLAN quản trị hoặc VPN; không mở cổng 514 và 5515 ra Internet.
- **Quyền file**: file `alerts.json` của Bộ A thuộc user dịch vụ, agent (chạy bằng root) đọc được; đừng cho file này ghi được bởi user khác.
- **Hồi quy**: sau khi nâng cấp Wazuh, chạy lại `wazuh-logtest` với các dòng mẫu của từng nguồn để chắc decoder và rule còn hoạt động.
