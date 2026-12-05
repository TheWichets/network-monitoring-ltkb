# PORT SCANNER CONFIGURATION
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3306, 3389, 8080]
SENSITIVE_PORTS = {23: "critical", 3389: "critical", 445: "critical"}
PORT_SCAN_INTERVAL = 300   # seconds
PORT_SCAN_TIMEOUT = 0.5
PORT_SCAN_WORKERS = 100 

# SNIFFER CONFIGURATION
FLOW_FLUSH_INTERVAL = 60 
FLOW_IDLE_TIMEOUT = 300
SNIFF_IFACE = None

# ANOMALY CONFIGURATION
FANOUT_WINDOW_MIN = 10
FANOUT_THRESHOLD = 50        # số dst_ip khác nhau -> nghi quét mạng
PORTSCAN_PORT_THRESHOLD = 30 # số dst_port khác nhau -> nghi port scan
SPIKE_FACTOR = 5             # tức thời > 5 x trung bình
SPIKE_MIN_BYTES = 1_000_000  # bỏ qua nếu tuyệt đối còn quá nhỏ
TRAFFIC_INTERVAL = 5
ALERT_COOLDOWN = 600         # giây: cùng (type, key) không báo lại trước ngưỡng này
UNKNOWN_DEVICE_COOLDOWN = 3600
EPHEMERAL_PORT_MIN = 32768
SYN_RATE_THRESHOLD = 100