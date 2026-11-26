"""OCSF identifiers used by the normalizers (OCSF schema version 1.3.0)."""

OCSF_VERSION = "1.3.0"

# Category 1: System Activity
CATEGORY_SYSTEM = 1
CLASS_PROCESS_ACTIVITY = 1007
PROCESS_ACTIVITY_LAUNCH = 1

# Category 4: Network Activity
CATEGORY_NETWORK = 4
CLASS_NETWORK_ACTIVITY = 4001
NETWORK_ACTIVITY_OPEN = 1
NETWORK_ACTIVITY_TRAFFIC = 6

CATEGORY_NAMES = {CATEGORY_SYSTEM: "System Activity", CATEGORY_NETWORK: "Network Activity"}
CLASS_NAMES = {CLASS_PROCESS_ACTIVITY: "Process Activity", CLASS_NETWORK_ACTIVITY: "Network Activity"}
PROCESS_ACTIVITY_NAMES = {PROCESS_ACTIVITY_LAUNCH: "Launch"}
NETWORK_ACTIVITY_NAMES = {NETWORK_ACTIVITY_OPEN: "Open", NETWORK_ACTIVITY_TRAFFIC: "Traffic"}

SEVERITY_INFORMATIONAL = 1

# connection_info.direction_id
DIRECTION_UNKNOWN = 0
DIRECTION_INBOUND = 1
DIRECTION_OUTBOUND = 2
DIRECTION_NAMES = {DIRECTION_UNKNOWN: "Unknown", DIRECTION_INBOUND: "Inbound", DIRECTION_OUTBOUND: "Outbound"}

# file.type_id
FILE_TYPE_REGULAR = 1

# device.type_id 0 = Unknown (we only know the hostname)
DEVICE_TYPE_UNKNOWN = 0

# IANA protocol numbers
PROTOCOL_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17}

# Sysmon event IDs this tool understands
SYSMON_PROCESS_CREATE = 1
SYSMON_NETWORK_CONNECT = 3

# A Sysmon ParentProcessGuid of all zeros means "no parent known" (root process).
NULL_GUID = "{00000000-0000-0000-0000-000000000000}"

# Correlation / tree-building defaults
DEFAULT_WINDOW_MS = 5000   # max |Zeek time - Sysmon time| for a 5-tuple match
MAX_TREE_DEPTH = 64        # safety stop for corrupt / looping ancestry
