# Node Status & Hex Colors (Synced with Member 4's PyVis Renderer)
STATUS_SAFE = "SAFE"
STATUS_AT_RISK = "AT_RISK"
STATUS_COMPROMISED = "COMPROMISED"
STATUS_BLOCKED = "BLOCKED"

COLOR_MAP = {
    STATUS_SAFE: "#00CC96",         # Green
    STATUS_AT_RISK: "#FFA500",      # Orange
    STATUS_COMPROMISED: "#FF4B4B",
    STATUS_BLOCKED: "#3498DB",  # Red
}

# Propagation Decision Thresholds
COMPROMISE_THRESHOLD = 0.55  # >= 0.55 -> Node breached & continues spreading
AT_RISK_THRESHOLD = 0.30     # 0.30 to 0.54 -> Node exposed/probed, stops spreading

# Defense Reduction Factors (Applied multiplicatively when active on target node)
DEFENSE_REDUCTIONS = {
    "mfa_enabled": 0.40,     # Reduces spread probability by 40%
    "is_patched": 0.35,      # Reduces spread probability by 35%
    "edr_active": 0.30,      # Reduces spread probability by 30%
    "firewall_filtered": 0.50  # Edge-level firewall rule reduces spread by 50%
}

# Protocol Exploitability Multipliers
PROTOCOL_MULTIPLIERS = {
    "SMB": 1.25,
    "RDP": 1.20,
    "SQL": 1.15,
    "SSH": 1.10,
    "HTTP": 1.05,
    "HTTPS": 0.70,
}

# Time elapsed (in minutes) per simulated attack hop
DEFAULT_HOP_DELAY_MINS = 3