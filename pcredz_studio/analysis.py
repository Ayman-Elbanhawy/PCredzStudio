# analysis.py - REPLACE with full credential extraction

from __future__ import annotations

import re
import base64
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Optional, Tuple

from scapy.all import IP, IPv6, TCP, UDP, Raw

from .models import Finding, Credential


PROTOCOLS = ["NTLM", "Kerberos", "HTTP", "FTP", "IRC", "LDAP", "SMTP", "SNMP", "MSSQL", "POP3", "IMAP", "CreditCard"]
INSECURE_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 1433: "MSSQL"}

# Credential extraction patterns
PASSWORD_FIELD_RE = re.compile(rb"(password|passwd|pwd|pass|token|api_key|secret|auth)\s*=\s*([^\s&]+)", re.I)
BASIC_AUTH_RE = re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.I)
NTLM_AUTH_RE = re.compile(rb"Authorization:\s*NTLM\s+([A-Za-z0-9+/=]+)", re.I)
NTLMSSP_RE = re.compile(rb"NTLMSSP\x00", re.I)
FTP_USER_RE = re.compile(rb"USER\s+([^\r\n]+)", re.I)
FTP_PASS_RE = re.compile(rb"PASS\s+([^\r\n]+)", re.I)
SMTP_AUTH_RE = re.compile(rb"AUTH\s+(PLAIN|LOGIN)\s+([^\r\n]*)", re.I)
IMAP_LOGIN_RE = re.compile(rb"LOGIN\s+([^\s]+)\s+([^\s]+)", re.I)
POP3_USER_RE = re.compile(rb"USER\s+([^\r\n]+)", re.I)
POP3_PASS_RE = re.compile(rb"PASS\s+([^\r\n]+)", re.I)
LDAP_BIND_RE = re.compile(rb"bind(?:Request)?.*?(?:name|dn):\s*([^,\r\n]+).*?authentication.*?simple.*?password:\s*([^\r\n]+)", re.I | re.DOTALL)
SNMP_COMMUNITY_RE = re.compile(rb"(community|string):\s*([A-Za-z0-9]+)", re.I)
CARD_RE = re.compile(rb"\b(?:\d[ -]*?){13,19}\b")
KERBEROS_RE = re.compile(rb"kerberos|krb", re.I)
IRC_PASS_RE = re.compile(rb"PASS\s+([^\r\n]+)", re.I)
IRC_NICK_RE = re.compile(rb"NICK\s+([^\r\n]+)", re.I)
IRC_USER_RE = re.compile(rb"USER\s+([^\s]+)\s+[^\s]+\s+[^\s]+\s+:\s*(.+)", re.I)


def packet_metadata(pkt: Any) -> tuple[str, str, str, str, str]:
    src = ""
    dst = ""
    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst
    sport = dport = ""
    if pkt.haslayer(TCP):
        sport = str(pkt[TCP].sport)
        dport = str(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        sport = str(pkt[UDP].sport)
        dport = str(pkt[UDP].dport)
    timestamp = datetime.fromtimestamp(float(getattr(pkt, "time", 0))).isoformat(sep=" ", timespec="seconds")
    return timestamp, src, dst, sport, dport


def extract_ntlm(payload: bytes) -> Optional[str]:
    """Extract NTLM hash from payload"""
    # Look for NTLMSSP header
    if b"NTLMSSP\x00" not in payload:
        return None
    
    # Try to extract type 3 message (authenticate)
    # This is simplified - full NTLM extraction would need more parsing
    match = re.search(rb"NTLMSSP\x00.{8}([A-Za-z0-9+/=]+)", payload, re.DOTALL)
    if match:
        return f"NTLMv2:{match.group(1).decode('ascii', errors='ignore')}"
    return None


def extract_basic_auth(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract HTTP Basic Authentication credentials"""
    match = BASIC_AUTH_RE.search(payload)
    if match:
        try:
            encoded = match.group(1).decode('ascii')
            decoded = base64.b64decode(encoded).decode('utf-8', errors='replace')
            if ':' in decoded:
                username, password = decoded.split(':', 1)
                return (username, password)
        except:
            pass
    return None


def extract_form_credentials(payload: bytes) -> list[Tuple[str, str]]:
    """Extract credentials from form fields"""
    credentials = []
    for match in PASSWORD_FIELD_RE.finditer(payload):
        field_name = match.group(1).decode('utf-8', errors='replace')
        value = match.group(2).decode('utf-8', errors='replace')
        credentials.append((field_name, value))
    return credentials


def extract_ftp_credentials(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract FTP USER/PASS credentials"""
    username = None
    password = None
    
    user_match = FTP_USER_RE.search(payload)
    if user_match:
        username = user_match.group(1).decode('utf-8', errors='replace').strip()
    
    pass_match = FTP_PASS_RE.search(payload)
    if pass_match:
        password = pass_match.group(1).decode('utf-8', errors='replace').strip()
    
    if username and password:
        return (username, password)
    return None


def extract_smtp_auth(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract SMTP AUTH credentials"""
    match = SMTP_AUTH_RE.search(payload)
    if match:
        auth_type = match.group(1).decode('ascii', errors='replace')
        auth_data = match.group(2).decode('ascii', errors='replace')
        if auth_type == "PLAIN" and auth_data:
            try:
                decoded = base64.b64decode(auth_data).decode('utf-8', errors='replace')
                parts = decoded.split('\x00')
                if len(parts) >= 3:
                    return (parts[1], parts[2])
            except:
                pass
        elif auth_type == "LOGIN":
            # Would need to track state across packets for full LOGIN extraction
            return ("<username>", "<password>")
    return None


def extract_imap_login(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract IMAP LOGIN credentials"""
    match = IMAP_LOGIN_RE.search(payload)
    if match:
        username = match.group(1).decode('utf-8', errors='replace')
        password = match.group(2).decode('utf-8', errors='replace')
        return (username, password)
    return None


def extract_pop3_credentials(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract POP3 USER/PASS credentials"""
    username = None
    password = None
    
    user_match = POP3_USER_RE.search(payload)
    if user_match:
        username = user_match.group(1).decode('utf-8', errors='replace').strip()
    
    pass_match = POP3_PASS_RE.search(payload)
    if pass_match:
        password = pass_match.group(1).decode('utf-8', errors='replace').strip()
    
    if username and password:
        return (username, password)
    return None


def extract_irc_credentials(payload: bytes) -> Optional[Tuple[str, str, str]]:
    """Extract IRC credentials (PASS, NICK, USER)"""
    password = None
    nickname = None
    username = None
    
    pass_match = IRC_PASS_RE.search(payload)
    if pass_match:
        password = pass_match.group(1).decode('utf-8', errors='replace').strip()
    
    nick_match = IRC_NICK_RE.search(payload)
    if nick_match:
        nickname = nick_match.group(1).decode('utf-8', errors='replace').strip()
    
    user_match = IRC_USER_RE.search(payload)
    if user_match:
        username = user_match.group(1).decode('utf-8', errors='replace').strip()
        realname = user_match.group(2).decode('utf-8', errors='replace').strip()
    
    if password or (nickname and username):
        return (nickname or "", username or "", password or "")
    return None


def extract_ldap_credentials(payload: bytes) -> Optional[Tuple[str, str]]:
    """Extract LDAP Simple Bind credentials"""
    match = LDAP_BIND_RE.search(payload)
    if match:
        dn = match.group(1).decode('utf-8', errors='replace').strip()
        password = match.group(2).decode('utf-8', errors='replace').strip()
        return (dn, password)
    return None


def extract_snmp_community(payload: bytes) -> Optional[str]:
    """Extract SNMP community string"""
    # SNMP v1/v2c community string appears in plaintext
    # Simplified extraction - look for community string in SNMP packet structure
    match = SNMP_COMMUNITY_RE.search(payload)
    if match:
        return match.group(2).decode('ascii', errors='replace')
    
    # Try to extract from common SNMP positions
    if len(payload) > 30:
        # SNMP community is often between version and PDU type
        parts = payload.split(b'\x00')
        for part in parts:
            if 3 < len(part) < 32 and part.isalnum():
                return part.decode('ascii', errors='replace')
    return None


def extract_credit_cards(payload: bytes) -> list[str]:
    """Extract potential credit card numbers"""
    cards = []
    for match in CARD_RE.finditer(payload):
        card_num = re.sub(rb'[ -]', b'', match.group())
        # Luhn validation would go here
        cards.append(card_num.decode('ascii', errors='replace'))
    return list(set(cards))  # Deduplicate


def analyze_packet(pkt: Any, disabled: set[str] | None = None, excluded_hosts: set[str] | None = None) -> tuple[list[Finding], list[Credential]]:
    disabled = {item.upper() for item in (disabled or set())}
    excluded_hosts = excluded_hosts or set()
    timestamp, src, dst, sport, dport = packet_metadata(pkt)
    
    if src in excluded_hosts or dst in excluded_hosts:
        return [], []

    findings: list[Finding] = []
    credentials: list[Credential] = []
    payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    lower = payload.lower()
    ports = {int(value) for value in [sport, dport] if value.isdigit()}
    port_str = dport or sport

    def add_finding(protocol: str, event_type: str, severity: str, evidence: str) -> None:
        if protocol.upper() not in disabled:
            findings.append(Finding(timestamp, src, dst, protocol, port_str, event_type, severity, evidence))

    def add_credential(protocol: str, cred_type: str, username: str, password: str, extra: str = "") -> None:
        if protocol.upper() not in disabled:
            credentials.append(Credential(timestamp, src, dst, protocol, port_str, cred_type, username, password, extra))

    # NTLM Extraction
    if b"ntlmssp" in lower:
        ntlm_hash = extract_ntlm(payload)
        if ntlm_hash:
            add_finding("NTLM", "NTLM authentication hash extracted", "High", f"NTLM hash: {ntlm_hash[:50]}...")
            add_credential("NTLM", "NTLM Hash", "", ntlm_hash, f"Source: {src}:{sport} -> {dst}:{dport}")
    
    # HTTP Basic Auth
    basic = extract_basic_auth(payload)
    if basic:
        username, password = basic
        add_finding("HTTP", "HTTP Basic Authentication credentials", "High", f"Basic auth: {username}:{password}")
        add_credential("HTTP", "Basic Auth", username, password, "")
    
    # HTTP Form Credentials
    for field, value in extract_form_credentials(payload):
        add_finding("HTTP", "Form field credential", "High", f"{field}={value}")
        add_credential("HTTP", "Form Field", field, value, "")
    
    # FTP
    ftp_creds = extract_ftp_credentials(payload)
    if ftp_creds and 21 in ports:
        username, password = ftp_creds
        add_finding("FTP", "FTP USER/PASS credentials", "High", f"FTP: {username}:{password}")
        add_credential("FTP", "Plaintext", username, password, "")
    
    # SMTP
    smtp_creds = extract_smtp_auth(payload)
    if smtp_creds:
        username, password = smtp_creds
        add_finding("SMTP", "SMTP AUTH credentials", "High", f"SMTP: {username}:{password}")
        add_credential("SMTP", "Plaintext", username, password, "")
    
    # IMAP
    imap_creds = extract_imap_login(payload)
    if imap_creds and 143 in ports:
        username, password = imap_creds
        add_finding("IMAP", "IMAP LOGIN credentials", "High", f"IMAP: {username}:{password}")
        add_credential("IMAP", "Plaintext", username, password, "")
    
    # POP3
    pop3_creds = extract_pop3_credentials(payload)
    if pop3_creds:
        username, password = pop3_creds
        add_finding("POP3", "POP3 USER/PASS credentials", "High", f"POP3: {username}:{password}")
        add_credential("POP3", "Plaintext", username, password, "")
    
    # IRC
    irc_creds = extract_irc_credentials(payload)
    if irc_creds:
        nick, username, password = irc_creds
        cred_str = f"IRC: NICK={nick}, USER={username}"
        if password:
            cred_str += f", PASS={password}"
        add_finding("IRC", "IRC authentication", "Medium", cred_str)
        if password:
            add_credential("IRC", "Plaintext", username or nick, password, f"Nick: {nick}")
    
    # LDAP
    ldap_creds = extract_ldap_credentials(payload)
    if ldap_creds and 389 in ports:
        dn, password = ldap_creds
        add_finding("LDAP", "LDAP Simple Bind credentials", "High", f"LDAP: {dn} : {password}")
        add_credential("LDAP", "Plaintext", dn, password, "")
    
    # SNMP
    snmp_community = extract_snmp_community(payload)
    if snmp_community and (161 in ports or 162 in ports):
        add_finding("SNMP", "SNMP community string", "High", f"Community: {snmp_community}")
        add_credential("SNMP", "Community String", "public/private", snmp_community, "")
    
    # Credit Cards
    cards = extract_credit_cards(payload)
    for card in cards:
        add_finding("CreditCard", "Credit card number detected", "Critical", f"Card: ****-****-****-{card[-4:]}")
        add_credential("CreditCard", "Card Number", "", card, "Redacted in display, full in export")
    
    # Kerberos
    if KERBEROS_RE.search(lower) or 88 in ports:
        add_finding("Kerberos", "Kerberos authentication", "Medium", "Kerberos ticket/hash present")
        # Kerberos hash extraction would need AS-REQ parsing
    
    # MSSQL (TDS)
    if 1433 in ports and payload:
        add_finding("MSSQL", "MSSQL/TDS traffic", "Medium", "MSSQL authentication data present")
    
    # Insecure protocol warnings
    for port, proto in INSECURE_PORTS.items():
        if port in ports and proto.upper() not in disabled:
            add_finding(proto, f"Insecure protocol on port {port}", "Info", "Traffic may contain plaintext credentials")
    
    return findings, credentials


def build_metrics(findings: list[Finding], credentials: list[Credential], packet_count: int, first_ts: str = "", last_ts: str = "") -> dict[str, Any]:
    protocol_counts = Counter(item.protocol for item in findings)
    severity_counts = Counter(item.severity for item in findings)
    cred_protocols = Counter(cred.protocol for cred in credentials)
    hosts = {item.source for item in findings if item.source} | {item.destination for item in findings if item.destination}
    activity: Counter[tuple[str, str]] = Counter((item.source, item.destination) for item in findings if item.source or item.destination)
    timeline: defaultdict[str, int] = defaultdict(int)
    for item in findings:
        timeline[item.timestamp] += 1
    
    return {
        "packet_count": packet_count,
        "flagged_events": len(findings),
        "credentials_extracted": len(credentials),
        "credential_types": cred_protocols,
        "protocol_counts": protocol_counts,
        "severity_counts": severity_counts,
        "unique_hosts": len(hosts),
        "activity": activity,
        "timeline": dict(timeline),
        "first_ts": first_ts,
        "last_ts": last_ts,
    }