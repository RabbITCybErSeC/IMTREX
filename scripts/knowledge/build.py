#!/usr/bin/env python3
"""Reproducible generator and verifier for the embedded pentest knowledge pack.

The curated dataset definitions live in this script so regenerating the JSON
files never needs the network. Run without arguments to rewrite
knowledge/data/*.json and knowledge/NOTICE; run with --check to verify that
committed files match these definitions, satisfy the schema, and match every
SHA-256 digest recorded in NOTICE.

Requires only the Python 3 standard library.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE_DIR = ROOT / "knowledge"
DATA_DIR = KNOWLEDGE_DIR / "data"
NOTICE_PATH = KNOWLEDGE_DIR / "NOTICE"

RETRIEVED = "2026-12-19"
MAX_SUMMARY_CHARS = 400
MAX_KEYWORDS = 12
WSTG_BASE = "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/"

# Every schema regex is anchored with ^ and $ so validation is whole-string.
ID_PATTERNS = {
    "attack": re.compile(r"^T\d{4}(?:\.\d{3})?$"),
    "wstg": re.compile(r"^WSTG-[A-Z]{4}-\d{2}(?:\.\d)?$"),
    "cwe": re.compile(r"^CWE-\d+$"),
}
URL_PATTERNS = {
    "attack": re.compile(r"^https://attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?/$"),
    "wstg": re.compile(
        r"^https://wstg\.owasp\.org/v4\.2/4-Web_Application_Security_Testing/"
        r"[0-9A-Za-z_.-]+/[0-9A-Za-z_.-]+/$"
    ),
    "cwe": re.compile(r"^https://cwe\.mitre\.org/data/definitions/\d+\.html$"),
}
PRINTABLE_ASCII = re.compile(r"^[\x20-\x7E]+$")

SOURCES = [
    {
        "id": "attack",
        "name": "MITRE ATT&CK Enterprise",
        "upstream_url": "https://attack.mitre.org/",
        "license": "MITRE ATT&CK Terms of Use",
        "license_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "license_file": "licenses/MITRE-ATTACK-LICENSE.txt",
        "data_file": "data/attack.json",
    },
    {
        "id": "wstg",
        "name": "OWASP Web Security Testing Guide (WSTG) v4.2",
        "upstream_url": "https://wstg.owasp.org/v4.2/",
        "license": "CC-BY-SA-4.0",
        "license_url": "https://creativecommons.org/licenses/by-sa/4.0/",
        "license_file": "licenses/CC-BY-SA-4.0.txt",
        "data_file": "data/wstg.json",
    },
    {
        "id": "cwe",
        "name": "MITRE Common Weakness Enumeration (CWE)",
        "upstream_url": "https://cwe.mitre.org/",
        "license": "CWE Terms of Use",
        "license_url": "https://cwe.mitre.org/about/termsofuse.html",
        "license_file": "licenses/CWE-TERMS-OF-USE.txt",
        "data_file": "data/cwe.json",
    },
]

# MITRE ATT&CK Enterprise techniques: (id, title, summary, keywords).
ATTACK_ENTRIES = [
    (
        "T1595",
        "Active Scanning",
        "Adversaries probe victim infrastructure with network, vulnerability, and application scans to discover hosts, services, and exploitable weaknesses.",
        ["reconnaissance", "scanning", "port scan", "vulnerability scan", "nmap", "nuclei"],
    ),
    (
        "T1592",
        "Gather Victim Host Information",
        "Adversaries collect details about victim hosts such as hardware, software, firmware, and client configurations to plan later access or exploitation.",
        ["reconnaissance", "host enumeration", "fingerprinting", "version detection"],
    ),
    (
        "T1590",
        "Gather Victim Network Information",
        "Adversaries gather network topology, domain, IP, and security configuration details to identify targets and shape follow-on access paths.",
        ["reconnaissance", "network enumeration", "dns", "subdomain", "ip ranges"],
    ),
    (
        "T1591",
        "Gather Victim Org Information",
        "Adversaries research an organization's business relationships, physical locations, roles, and employee details to support targeting and social engineering.",
        ["reconnaissance", "osint", "organization", "employees", "business relationships"],
    ),
    (
        "T1598",
        "Phishing for Information",
        "Adversaries send deceptive messages to elicit information such as credentials, multi-factor codes, or internal details without necessarily delivering malware.",
        ["reconnaissance", "phishing", "social engineering", "credential harvesting"],
    ),
    (
        "T1583",
        "Acquire Infrastructure",
        "Adversaries procure or lease infrastructure such as domains, servers, cloud accounts, or proxy services to support operations and evade attribution.",
        ["resource development", "infrastructure", "domains", "cloud", "c2"],
    ),
    (
        "T1608",
        "Stage Capabilities",
        "Adversaries upload or install tools, malware, and resources on infrastructure they control so victims can retrieve them during an operation.",
        ["resource development", "staging", "malware hosting", "watering hole"],
    ),
    (
        "T1190",
        "Exploit Public-Facing Application",
        "Adversaries exploit weaknesses in internet-facing applications, services, or appliances, such as SQL injection, SSRF, deserialization, or remote code execution, to gain initial access.",
        [
            "initial access",
            "web",
            "sql injection",
            "sqli",
            "ssrf",
            "rce",
            "remote code execution",
            "deserialization",
            "public-facing",
        ],
    ),
    (
        "T1078",
        "Valid Accounts",
        "Adversaries use legitimate credentials, including default, local, domain, or cloud accounts, to access systems and blend in with normal activity.",
        ["initial access", "credentials", "default credentials", "account takeover", "persistence"],
    ),
    (
        "T1133",
        "External Remote Services",
        "Adversaries leverage internet-facing remote services such as VPN, RDP, SSH, or remote management portals with valid accounts to enter a network.",
        ["initial access", "vpn", "rdp", "ssh", "remote access", "persistence"],
    ),
    (
        "T1566",
        "Phishing",
        "Adversaries send fraudulent messages with malicious attachments or links to trick users into opening content, running code, or disclosing credentials.",
        ["initial access", "phishing", "email", "social engineering", "malicious attachment"],
    ),
    (
        "T1195",
        "Supply Chain Compromise",
        "Adversaries manipulate products or delivery mechanisms such as software dependencies, update channels, or hardware before they reach the victim.",
        ["initial access", "supply chain", "dependency", "third-party", "compromised update"],
    ),
    (
        "T1199",
        "Trusted Relationship",
        "Adversaries use access established through a trusted third party such as a managed service provider, partner, or contractor to enter victim systems.",
        ["initial access", "trusted relationship", "third-party", "msp", "partner access"],
    ),
    (
        "T1059",
        "Command and Scripting Interpreter",
        "Adversaries execute commands and scripts through interpreters such as PowerShell, Bash, Python, or JavaScript to run actions on a host.",
        ["execution", "shell", "powershell", "bash", "python", "scripting", "command"],
    ),
    (
        "T1203",
        "Exploitation for Client Execution",
        "Adversaries exploit vulnerabilities in client software such as browsers, plugins, or document readers to execute code when a user opens crafted content.",
        ["execution", "client-side", "browser exploit", "document exploit", "memory corruption"],
    ),
    (
        "T1047",
        "Windows Management Instrumentation",
        "Adversaries abuse Windows Management Instrumentation (WMI) to execute commands, run scripts, and move laterally using built-in administrative interfaces.",
        ["execution", "wmi", "windows", "lateral movement", "living off the land"],
    ),
    (
        "T1204",
        "User Execution",
        "Adversaries rely on a user to execute malicious code by opening a file, clicking a link, or launching a trojanized application.",
        ["execution", "user interaction", "malicious file", "social engineering"],
    ),
    (
        "T1505",
        "Server Software Component",
        "Adversaries abuse server software components such as web shells, extensions, or database components to establish persistence and execute commands.",
        ["persistence", "server", "web shell", "extension", "backdoor"],
    ),
    (
        "T1505.003",
        "Web Shell",
        "Adversaries place a web shell on a compromised server to execute commands, transfer files, and maintain access through HTTP requests.",
        ["persistence", "web shell", "webshell", "web", "rce", "backdoor", "upload"],
    ),
    (
        "T1098",
        "Account Manipulation",
        "Adversaries modify accounts and credentials, such as adding credentials, changing permissions, or enabling accounts, to maintain and elevate access.",
        ["persistence", "account", "credential", "permissions", "privilege escalation"],
    ),
    (
        "T1136",
        "Create Account",
        "Adversaries create local, domain, or cloud accounts to maintain persistent access and evade detection by blending in with legitimate users.",
        ["persistence", "account creation", "backdoor account", "local account"],
    ),
    (
        "T1543",
        "Create or Modify System Process",
        "Adversaries create or modify system processes and services so malicious code runs automatically at startup or system events.",
        ["persistence", "privilege escalation", "service", "daemon", "systemd"],
    ),
    (
        "T1547",
        "Boot or Logon Autostart Execution",
        "Adversaries configure autostart mechanisms such as registry keys, startup folders, or login scripts to execute code at boot or logon.",
        ["persistence", "privilege escalation", "autostart", "registry run key", "startup"],
    ),
    (
        "T1068",
        "Exploitation for Privilege Escalation",
        "Adversaries exploit software vulnerabilities in the operating system or applications to elevate privileges from a lower-privileged process or user.",
        ["privilege escalation", "local privilege escalation", "kernel exploit", "vulnerability"],
    ),
    (
        "T1548",
        "Abuse Elevation Control Mechanism",
        "Adversaries bypass or abuse elevation controls such as UAC, sudo, setuid binaries, or authorization prompts to gain higher privileges.",
        ["privilege escalation", "uac bypass", "sudo", "setuid", "elevation"],
    ),
    (
        "T1562",
        "Impair Defenses",
        "Adversaries disable, weaken, or tamper with security controls such as antivirus, logging, firewalls, or monitoring to avoid detection.",
        ["defense evasion", "antivirus", "edr", "logging", "disable security"],
    ),
    (
        "T1070",
        "Indicator Removal",
        "Adversaries erase evidence such as logs, command history, files, or network artifacts to complicate incident response and forensic analysis.",
        ["defense evasion", "log clearing", "anti-forensics", "history", "file deletion"],
    ),
    (
        "T1036",
        "Masquerading",
        "Adversaries manipulate names, paths, signatures, or metadata so malicious files and processes appear legitimate or benign.",
        ["defense evasion", "renaming", "disguise", "fake extension", "signature"],
    ),
    (
        "T1027",
        "Obfuscated Files or Information",
        "Adversaries encode, encrypt, pack, or otherwise obfuscate files and payloads to hide content from defenders and evade detection.",
        ["defense evasion", "obfuscation", "encoding", "encryption", "packing"],
    ),
    (
        "T1055",
        "Process Injection",
        "Adversaries inject malicious code into another process to run under its identity, evade defenses, and access its memory or privileges.",
        ["defense evasion", "privilege escalation", "process injection", "dll injection"],
    ),
    (
        "T1218",
        "System Binary Proxy Execution",
        "Adversaries abuse trusted signed system binaries to proxy execution of malicious behavior while bypassing defensive controls.",
        ["defense evasion", "living off the land", "lolbin", "signed binary", "proxy execution"],
    ),
    (
        "T1110",
        "Brute Force",
        "Adversaries guess credentials through password guessing, credential stuffing, or spraying to gain account access.",
        ["credential access", "password brute force", "credential stuffing", "password spraying"],
    ),
    (
        "T1003",
        "OS Credential Dumping",
        "Adversaries extract credential material such as hashes, tickets, or plaintext passwords from operating system memory and stores.",
        ["credential access", "password dump", "sam", "lsass", "ntds", "mimikatz"],
    ),
    (
        "T1552",
        "Unsecured Credentials",
        "Adversaries search files, environment variables, configuration, repositories, and command history for exposed credentials.",
        ["credential access", "hardcoded credentials", "secrets", "config files", "env"],
    ),
    (
        "T1555",
        "Credentials from Password Stores",
        "Adversaries obtain credentials from password managers, browsers, or system keychains and credential vaults.",
        ["credential access", "password manager", "browser credentials", "keychain"],
    ),
    (
        "T1558",
        "Steal or Forge Kerberos Tickets",
        "Adversaries steal or forge Kerberos tickets, such as TGT or service tickets, to authenticate and move laterally in Active Directory environments.",
        ["credential access", "kerberos", "kerberoasting", "golden ticket", "active directory"],
    ),
    (
        "T1040",
        "Network Sniffing",
        "Adversaries capture network traffic to collect credentials, session tokens, and sensitive data traversing the network.",
        ["credential access", "discovery", "sniffing", "packet capture", "tcpdump", "mitm"],
    ),
    (
        "T1046",
        "Network Service Discovery",
        "Adversaries enumerate network services and open ports to identify reachable hosts and potential attack surface.",
        ["discovery", "port scanning", "service enumeration", "nmap", "network scan"],
    ),
    (
        "T1087",
        "Account Discovery",
        "Adversaries enumerate local, domain, or cloud accounts and groups to identify targets for credential access and lateral movement.",
        ["discovery", "account enumeration", "users", "groups", "active directory"],
    ),
    (
        "T1082",
        "System Information Discovery",
        "Adversaries collect operating system, hardware, and host details to understand the environment and select follow-on actions.",
        ["discovery", "system info", "os enumeration", "host reconnaissance"],
    ),
    (
        "T1083",
        "File and Directory Discovery",
        "Adversaries enumerate files, directories, and permissions to locate sensitive data, configuration, and execution opportunities.",
        ["discovery", "file enumeration", "directory listing", "filesystem"],
    ),
    (
        "T1057",
        "Process Discovery",
        "Adversaries enumerate running processes to identify security tools, privileged services, and targets for injection or termination.",
        ["discovery", "process listing", "tasklist", "ps"],
    ),
    (
        "T1018",
        "Remote System Discovery",
        "Adversaries identify other systems on a network through discovery protocols, scans, and shared resources to plan lateral movement.",
        ["discovery", "host discovery", "network mapping", "lateral movement"],
    ),
    (
        "T1021",
        "Remote Services",
        "Adversaries log into remote services such as SSH, RDP, SMB, WinRM, or VNC using valid accounts to move laterally and execute actions.",
        ["lateral movement", "ssh", "rdp", "smb", "winrm", "remote login"],
    ),
    (
        "T1210",
        "Exploitation of Remote Services",
        "Adversaries exploit vulnerabilities in remote services and network-exposed applications to move laterally across systems.",
        ["lateral movement", "remote exploit", "smb", "service exploitation", "pivot"],
    ),
    (
        "T1550",
        "Use Alternate Authentication Material",
        "Adversaries use stolen tokens, hashes, tickets, or certificates instead of passwords to authenticate and access resources.",
        ["lateral movement", "defense evasion", "pass the hash", "token theft", "kerberos"],
    ),
    (
        "T1556",
        "Modify Authentication Process",
        "Adversaries alter authentication components, plugins, or configuration to bypass controls and maintain persistent access to accounts.",
        ["credential access", "persistence", "defense evasion", "auth bypass", "backdoor login"],
    ),
    (
        "T1005",
        "Data from Local System",
        "Adversaries search local system sources such as files, databases, and configuration to collect information of interest.",
        ["collection", "data collection", "local files", "sensitive data"],
    ),
    (
        "T1115",
        "Clipboard Data",
        "Adversaries collect data copied to the clipboard, such as usernames, passwords, or sensitive text, from compromised systems.",
        ["collection", "clipboard", "credential access", "session"],
    ),
    (
        "T1071",
        "Application Layer Protocol",
        "Adversaries communicate with command and control infrastructure using standard application layer protocols such as HTTP, HTTPS, DNS, or SMTP to blend with normal traffic.",
        ["command and control", "c2", "http", "https", "dns", "protocol"],
    ),
    (
        "T1105",
        "Ingress Tool Transfer",
        "Adversaries transfer tools or files from external infrastructure into a compromised environment to support follow-on actions.",
        ["command and control", "file download", "tool transfer", "payload", "curl", "wget"],
    ),
    (
        "T1090",
        "Proxy",
        "Adversaries use proxies, relays, or multi-hop infrastructure to route network traffic, hide the true command and control source, or pivot internally.",
        ["command and control", "proxy", "pivot", "relay", "tor"],
    ),
    (
        "T1095",
        "Non-Application Layer Protocol",
        "Adversaries communicate using non-application layer protocols such as ICMP, Raw TCP, or UDP to evade protocol-based detection.",
        ["command and control", "icmp", "raw socket", "covert channel"],
    ),
    (
        "T1102",
        "Web Service",
        "Adversaries use legitimate external web services such as cloud storage, paste sites, or social media for command and control or data transfer.",
        ["command and control", "web service", "cloud", "paste site", "covert channel"],
    ),
    (
        "T1041",
        "Exfiltration Over C2 Channel",
        "Adversaries exfiltrate stolen data over the same command and control channel used for remote access.",
        ["exfiltration", "c2", "data theft", "command and control"],
    ),
    (
        "T1048",
        "Exfiltration Over Alternative Protocol",
        "Adversaries exfiltrate data over a protocol different from the command and control channel, such as DNS, FTP, or SMTP.",
        ["exfiltration", "dns exfiltration", "ftp", "alternative protocol", "data theft"],
    ),
    (
        "T1567",
        "Exfiltration Over Web Service",
        "Adversaries exfiltrate data to legitimate web services such as cloud storage, code repositories, or file sharing platforms.",
        ["exfiltration", "web service", "cloud storage", "data theft"],
    ),
    (
        "T1486",
        "Data Encrypted for Impact",
        "Adversaries encrypt data on target systems and demand payment or disrupt operations, commonly through ransomware.",
        ["impact", "ransomware", "encryption", "data destruction"],
    ),
    (
        "T1490",
        "Inhibit System Recovery",
        "Adversaries delete or disable backups, snapshots, and recovery features to prevent restoration after destructive attacks.",
        ["impact", "backup deletion", "shadow copy", "recovery inhibition", "ransomware"],
    ),
    (
        "T1498",
        "Network Denial of Service",
        "Adversaries overwhelm network resources with traffic to degrade or deny availability for users and services.",
        ["impact", "dos", "ddos", "availability", "traffic flood"],
    ),
    (
        "T1499",
        "Endpoint Denial of Service",
        "Adversaries exhaust endpoint resources such as CPU, memory, disk, or connection pools to degrade or prevent service availability.",
        ["impact", "dos", "application dos", "resource exhaustion", "availability"],
    ),
    (
        "T1565",
        "Data Manipulation",
        "Adversaries alter stored, transmitted, or processed data to influence decisions, corrupt results, or disrupt business operations.",
        ["impact", "data tampering", "integrity", "manipulation", "fraud"],
    ),
]

# OWASP WSTG v4.2 tests: (id, title, category directory, page slug, summary, keywords).
INFO = "01-Information_Gathering"
CONF = "02-Configuration_and_Deployment_Management_Testing"
IDNT = "03-Identity_Management_Testing"
ATHN = "04-Authentication_Testing"
ATHZ = "05-Authorization_Testing"
SESS = "06-Session_Management_Testing"
INPV = "07-Input_Validation_Testing"
ERRH = "08-Testing_for_Error_Handling"
CRYP = "09-Testing_for_Weak_Cryptography"
BUSL = "10-Business_Logic_Testing"
CLNT = "11-Client-side_Testing"

WSTG_ENTRIES = [
    ("WSTG-INFO-01", "Conduct Search Engine Discovery Reconnaissance for Information Leakage", INFO, "01-Conduct_Search_Engine_Discovery_Reconnaissance_for_Information_Leakage",
     "Use search engines and dorking to find leaked documents, exposed panels, internal data, and infrastructure details indexed for the target.",
     ["reconnaissance", "osint", "search engines", "dorking", "information leakage"]),
    ("WSTG-INFO-02", "Fingerprint Web Server", INFO, "02-Fingerprint_Web_Server",
     "Identify the web server software, version, and operating system from response headers, error pages, and behavioral probing.",
     ["reconnaissance", "fingerprinting", "web server", "banner", "version detection"]),
    ("WSTG-INFO-03", "Review Webserver Metafiles for Information Leakage", INFO, "03-Review_Webserver_Metafiles_for_Information_Leakage",
     "Inspect robots.txt, sitemap, security.txt, and other metafiles for hidden paths, disallowed directories, and sensitive disclosures.",
     ["reconnaissance", "robots.txt", "sitemap", "metafiles", "information leakage"]),
    ("WSTG-INFO-04", "Enumerate Applications on Webserver", INFO, "04-Enumerate_Applications_on_Webserver",
     "Discover hosted applications, virtual hosts, and alternate services on a web server that may expand the attack surface.",
     ["reconnaissance", "virtual hosts", "application enumeration", "vhost", "attack surface"]),
    ("WSTG-INFO-05", "Review Webpage Content for Information Leakage", INFO, "05-Review_Webpage_Content_for_Information_Leakage",
     "Review HTML, JavaScript, comments, and metadata for leaked secrets, internal paths, developer notes, and API details.",
     ["reconnaissance", "source review", "comments", "information disclosure", "secrets"]),
    ("WSTG-INFO-06", "Identify Application Entry Points", INFO, "06-Identify_Application_Entry_Points",
     "Map all HTTP parameters, headers, cookies, and request paths that accept or influence user input for later testing.",
     ["reconnaissance", "entry points", "parameters", "attack surface", "mapping"]),
    ("WSTG-INFO-07", "Map Execution Paths Through Application", INFO, "07-Map_Execution_Paths_Through_Application",
     "Trace application workflows and request sequences to understand how features process input and enforce state.",
     ["reconnaissance", "workflow", "mapping", "execution paths"]),
    ("WSTG-INFO-08", "Fingerprint Web Application Framework", INFO, "08-Fingerprint_Web_Application_Framework",
     "Identify the web framework, component versions, and known weaknesses from cookies, headers, assets, and error behavior.",
     ["reconnaissance", "framework", "fingerprinting", "technology detection"]),
    ("WSTG-INFO-09", "Fingerprint Web Application", INFO, "09-Fingerprint_Web_Application",
     "Determine application identity, version, and architecture from public assets, behavior, and technology indicators.",
     ["reconnaissance", "fingerprinting", "application detection"]),
    ("WSTG-INFO-10", "Map Application Architecture", INFO, "10-Map_Application_Architecture",
     "Build a picture of components, proxies, data stores, and trust boundaries to prioritize security testing.",
     ["reconnaissance", "architecture", "components", "trust boundaries"]),
    ("WSTG-CONF-01", "Test Network Infrastructure Configuration", CONF, "01-Test_Network_Infrastructure_Configuration",
     "Review network device and host configurations for exposed management interfaces, weak services, and insecure defaults.",
     ["configuration", "network", "infrastructure", "management interfaces"]),
    ("WSTG-CONF-02", "Test Application Platform Configuration", CONF, "02-Test_Application_Platform_Configuration",
     "Check web server and runtime configuration for default files, verbose errors, unnecessary modules, and insecure settings.",
     ["configuration", "platform", "default files", "hardening"]),
    ("WSTG-CONF-03", "Test File Extensions Handling for Sensitive Information", CONF, "03-Test_File_Extensions_Handling_for_Sensitive_Information",
     "Test how the server handles sensitive file extensions and backup files that may disclose source code or credentials.",
     ["configuration", "file extensions", "source disclosure", "backup files"]),
    ("WSTG-CONF-04", "Review Old Backup and Unreferenced Files for Sensitive Information", CONF, "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
     "Enumerate backup archives, temporary files, and unreferenced files left on the server that may expose sensitive data.",
     ["configuration", "backup files", "exposed files", "information disclosure"]),
    ("WSTG-CONF-05", "Enumerate Infrastructure and Application Admin Interfaces", CONF, "05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
     "Discover administrative interfaces, consoles, and management endpoints that should be restricted and strongly authenticated.",
     ["configuration", "admin interface", "enumeration", "access control"]),
    ("WSTG-CONF-06", "Test HTTP Methods", CONF, "06-Test_HTTP_Methods",
     "Check which HTTP methods are enabled and whether risky methods such as PUT, DELETE, or TRACE expose functionality or data.",
     ["configuration", "http methods", "put", "trace", "verb tampering"]),
    ("WSTG-CONF-07", "Test HTTP Strict Transport Security", CONF, "07-Test_HTTP_Strict_Transport_Security",
     "Verify that HSTS is configured with suitable max-age and directives to prevent protocol downgrade and cookie leakage.",
     ["configuration", "hsts", "tls", "transport security", "headers"]),
    ("WSTG-CONF-08", "Test RIA Cross Domain Policy", CONF, "08-Test_RIA_Cross_Domain_Policy",
     "Review cross-domain policy files and rich internet application settings for overly permissive origins.",
     ["configuration", "crossdomain.xml", "ria", "cors", "cross-domain"]),
    ("WSTG-CONF-09", "Test File Permission", CONF, "09-Test_File_Permission",
     "Check filesystem permissions and sensitive file exposure that could allow unauthorized reading or modification.",
     ["configuration", "file permissions", "access control", "sensitive files"]),
    ("WSTG-CONF-10", "Test for Subdomain Takeover", CONF, "10-Test_for_Subdomain_Takeover",
     "Identify dangling DNS records pointing to unclaimed cloud or third-party resources that an attacker could take over.",
     ["configuration", "subdomain takeover", "dns", "dangling record", "cloud"]),
    ("WSTG-CONF-11", "Test Cloud Storage", CONF, "11-Test_Cloud_Storage",
     "Check cloud storage buckets and objects for weak access controls, public listings, and sensitive data exposure.",
     ["configuration", "cloud storage", "s3", "bucket", "access control"]),
    ("WSTG-IDNT-01", "Test Role Definitions", IDNT, "01-Test_Role_Definitions",
     "Review role definitions and permission mappings to ensure roles enforce least privilege and cannot be abused across tenants or workflows.",
     ["identity", "roles", "permissions", "rbac", "least privilege"]),
    ("WSTG-IDNT-02", "Test User Registration Process", IDNT, "02-Test_User_Registration_Process",
     "Assess registration flows for weak verification, duplicate accounts, role manipulation, and abuse of automated signup.",
     ["identity", "registration", "account creation", "verification"]),
    ("WSTG-IDNT-03", "Test Account Provisioning Process", IDNT, "03-Test_Account_Provisioning_Process",
     "Review how accounts and entitlements are provisioned, changed, and deprovisioned, looking for authorization or lifecycle gaps.",
     ["identity", "provisioning", "account lifecycle", "authorization"]),
    ("WSTG-IDNT-04", "Testing for Account Enumeration and Guessable User Account", IDNT, "04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
     "Check whether responses and timing reveal valid usernames and whether account names can be guessed or enumerated.",
     ["identity", "account enumeration", "username enumeration", "user discovery"]),
    ("WSTG-IDNT-05", "Testing for Weak or Unenforced Username Policy", IDNT, "05-Testing_for_Weak_or_Unenforced_Username_Policy",
     "Assess username rules for predictability, collisions, impersonation, and lack of normalization or uniqueness enforcement.",
     ["identity", "username policy", "account registration", "impersonation"]),
    ("WSTG-ATHN-01", "Testing for Credentials Transported over an Encrypted Channel", ATHN, "01-Testing_for_Credentials_Transported_over_an_Encrypted_Channel",
     "Verify that authentication credentials are transmitted only over encrypted channels and are not leaked by redirects or mixed content.",
     ["authentication", "tls", "https", "credentials", "transport security"]),
    ("WSTG-ATHN-02", "Testing for Default Credentials", ATHN, "02-Testing_for_Default_Credentials",
     "Check applications, appliances, and admin interfaces for unchanged default usernames and passwords.",
     ["authentication", "default credentials", "weak passwords", "login"]),
    ("WSTG-ATHN-03", "Testing for Weak Lock Out Mechanism", ATHN, "03-Testing_for_Weak_Lock_Out_Mechanism",
     "Evaluate account lockout and rate limiting controls for bypasses, denial-of-service risk, and ineffective thresholds.",
     ["authentication", "lockout", "rate limiting", "brute force"]),
    ("WSTG-ATHN-04", "Testing for Bypassing Authentication Schema", ATHN, "04-Testing_for_Bypassing_Authentication_Schema",
     "Attempt to bypass authentication through forced browsing, parameter manipulation, alternate paths, or flawed session checks.",
     ["authentication", "auth bypass", "forced browsing", "access control"]),
    ("WSTG-ATHN-05", "Testing for Vulnerable Remember Password", ATHN, "05-Testing_for_Vulnerable_Remember_Password",
     "Review persistent login and remember-me features for insecure storage, weak tokens, and indefinite session lifetime.",
     ["authentication", "remember me", "persistent cookie", "token"]),
    ("WSTG-ATHN-06", "Testing for Browser Cache Weaknesses", ATHN, "06-Testing_for_Browser_Cache_Weaknesses",
     "Check cache-control headers on authenticated and sensitive responses to prevent exposure through browser or intermediary caches.",
     ["authentication", "browser cache", "cache-control", "sensitive data"]),
    ("WSTG-ATHN-07", "Testing for Weak Password Policy", ATHN, "07-Testing_for_Weak_Password_Policy",
     "Assess password requirements, breach checks, and account protections for weaknesses that enable guessing or reuse attacks.",
     ["authentication", "password policy", "weak passwords", "credential stuffing"]),
    ("WSTG-ATHN-08", "Testing for Weak Security Question Answer", ATHN, "08-Testing_for_Weak_Security_Question_Answer",
     "Evaluate knowledge-based recovery questions for guessable, publicly discoverable, or brute-forceable answers.",
     ["authentication", "security questions", "password reset", "account recovery"]),
    ("WSTG-ATHN-09", "Testing for Weak Password Change or Reset Functionalities", ATHN, "09-Testing_for_Weak_Password_Change_or_Reset_Functionalities",
     "Review password change and reset flows for token flaws, user enumeration, missing verification, and session invalidation gaps.",
     ["authentication", "password reset", "password change", "token"]),
    ("WSTG-ATHN-10", "Testing for Weaker Authentication in Alternative Channel", ATHN, "10-Testing_for_Weaker_Authentication_in_Alternative_Channel",
     "Check mobile apps, APIs, and secondary channels for authentication controls weaker than the primary web flow.",
     ["authentication", "alternative channel", "mobile", "api"]),
    ("WSTG-ATHZ-01", "Testing Directory Traversal File Include", ATHZ, "01-Testing_Directory_Traversal_File_Include",
     "Test path parameters and file handlers for directory traversal and local or remote file inclusion vulnerabilities.",
     ["authorization", "directory traversal", "path traversal", "lfi", "rfi", "file inclusion"]),
    ("WSTG-ATHZ-02", "Testing for Bypassing Authorization Schema", ATHZ, "02-Testing_for_Bypassing_Authorization_Schema",
     "Attempt to access privileged functions and data by bypassing role checks, path restrictions, or HTTP method controls.",
     ["authorization", "auth bypass", "privilege escalation", "access control"]),
    ("WSTG-ATHZ-03", "Testing for Privilege Escalation", ATHZ, "03-Testing_for_Privilege_Escalation",
     "Check whether a lower-privileged user can gain administrative rights through role manipulation, hidden functions, or trust flaws.",
     ["authorization", "privilege escalation", "admin access", "role manipulation"]),
    ("WSTG-ATHZ-04", "Testing for Insecure Direct Object References", ATHZ, "04-Testing_for_Insecure_Direct_Object_References",
     "Verify that object identifiers cannot be swapped to read or modify other users' records without authorization.",
     ["authorization", "idor", "insecure direct object reference", "horizontal privilege escalation"]),
    ("WSTG-SESS-01", "Testing for Session Management Schema", SESS, "01-Testing_for_Session_Management_Schema",
     "Analyze session token generation, storage, and binding for predictability, insufficient entropy, and weak protections.",
     ["session management", "session token", "cookie", "entropy"]),
    ("WSTG-SESS-02", "Testing for Cookies Attributes", SESS, "02-Testing_for_Cookies_Attributes",
     "Review cookie flags such as Secure, HttpOnly, SameSite, Domain, Path, and expiration for missing or unsafe settings.",
     ["session management", "cookies", "httponly", "samesite", "secure flag"]),
    ("WSTG-SESS-03", "Testing for Session Fixation", SESS, "03-Testing_for_Session_Fixation",
     "Check whether the application issues a new session identifier after authentication and rejects attacker-supplied session IDs.",
     ["session management", "session fixation", "authentication", "session id"]),
    ("WSTG-SESS-04", "Testing for Exposed Session Variables", SESS, "04-Testing_for_Exposed_Session_Variables",
     "Review URLs, logs, referrers, and caches for exposure of session identifiers or sensitive tokens.",
     ["session management", "session exposure", "referrer", "url tokens"]),
    ("WSTG-SESS-05", "Testing for Cross Site Request Forgery", SESS, "05-Testing_for_Cross_Site_Request_Forgery",
     "Verify anti-CSRF protections on state-changing requests, including token validation and SameSite cookie behavior.",
     ["session management", "csrf", "cross-site request forgery", "state-changing request"]),
    ("WSTG-SESS-06", "Testing for Logout Functionality", SESS, "06-Testing_for_Logout_Functionality",
     "Confirm logout invalidates server-side sessions and tokens and that browser history or caches do not retain authenticated data.",
     ["session management", "logout", "session invalidation", "token revocation"]),
    ("WSTG-SESS-07", "Testing Session Timeout", SESS, "07-Testing_Session_Timeout",
     "Verify idle and absolute session timeouts are enforced server-side and expire both session identifiers and tokens.",
     ["session management", "session timeout", "idle timeout", "expiration"]),
    ("WSTG-SESS-08", "Testing for Session Puzzling", SESS, "08-Testing_for_Session_Puzzling",
     "Check for session variable reuse and pollution across features that could bypass authentication or authorization.",
     ["session management", "session puzzling", "variable reuse", "auth bypass"]),
    ("WSTG-SESS-09", "Testing for Session Hijacking", SESS, "09-Testing_for_Session_Hijacking",
     "Assess whether stolen or guessed session tokens can be reused from another client, IP address, or context.",
     ["session management", "session hijacking", "token theft", "cookie theft"]),
    ("WSTG-INPV-01", "Testing for Reflected Cross Site Scripting", INPV, "01-Testing_for_Reflected_Cross_Site_Scripting",
     "Test reflected input handling for executable script injection across HTML, attributes, JavaScript, and URL contexts.",
     ["input validation", "xss", "cross-site scripting", "reflected xss", "injection"]),
    ("WSTG-INPV-02", "Testing for Stored Cross Site Scripting", INPV, "02-Testing_for_Stored_Cross_Site_Scripting",
     "Check whether user-supplied content persisted by the application executes as script for other users.",
     ["input validation", "xss", "cross-site scripting", "stored xss", "persistent xss"]),
    ("WSTG-INPV-03", "Testing for HTTP Verb Tampering", INPV, "03-Testing_for_HTTP_Verb_Tampering",
     "Verify authorization and input handling for alternate HTTP methods that may bypass access controls or reach hidden handlers.",
     ["input validation", "http methods", "verb tampering", "access control"]),
    ("WSTG-INPV-04", "Testing for HTTP Parameter Pollution", INPV, "04-Testing_for_HTTP_Parameter_Pollution",
     "Test how duplicate or conflicting parameters are parsed across components to bypass validation or alter application logic.",
     ["input validation", "parameter pollution", "hpp", "parameter parsing"]),
    ("WSTG-INPV-05", "Testing for SQL Injection", INPV, "05-Testing_for_SQL_Injection",
     "Test every user-controlled input and request path for SQL injection across databases and query contexts, including error-based, blind, and time-based techniques.",
     ["input validation", "sql injection", "sqli", "sql", "database", "injection", "blind sql"]),
    ("WSTG-INPV-06", "Testing for LDAP Injection", INPV, "06-Testing_for_LDAP_Injection",
     "Test directory-backed authentication and search features for LDAP filter injection that alters query results or bypasses checks.",
     ["input validation", "ldap injection", "ldap", "injection", "authentication"]),
    ("WSTG-INPV-07", "Testing for XML Injection", INPV, "07-Testing_for_XML_Injection",
     "Assess XML parsers and request bodies for injection flaws, malformed XML handling, and insecure external entity processing.",
     ["input validation", "xml injection", "xxe", "xml", "external entity"]),
    ("WSTG-INPV-08", "Testing for SSI Injection", INPV, "08-Testing_for_SSI_Injection",
     "Test inputs rendered by servers with server-side includes for directive injection that can execute commands or leak files.",
     ["input validation", "ssi injection", "server-side includes", "injection"]),
    ("WSTG-INPV-09", "Testing for XPath Injection", INPV, "09-Testing_for_XPath_Injection",
     "Test XML-backed lookup and authentication logic for XPath injection that alters queries or bypasses authentication.",
     ["input validation", "xpath injection", "xml", "injection", "authentication bypass"]),
    ("WSTG-INPV-10", "Testing for IMAP SMTP Injection", INPV, "10-Testing_for_IMAP_SMTP_Injection",
     "Check email integration inputs for SMTP or IMAP command injection that enables header injection or message manipulation.",
     ["input validation", "smtp injection", "imap injection", "email injection"]),
    ("WSTG-INPV-11", "Testing for Code Injection", INPV, "11-Testing_for_Code_Injection",
     "Test inputs processed by dynamic evaluation, templates, or interpreters for code injection and remote code execution.",
     ["input validation", "code injection", "rce", "remote code execution", "injection"]),
    ("WSTG-INPV-11.1", "Testing for Local File Inclusion", INPV, "11.1-Testing_for_Local_File_Inclusion",
     "Test file path parameters for local file inclusion that can read source code, configuration, secrets, or execute uploaded files.",
     ["input validation", "lfi", "local file inclusion", "path traversal", "file inclusion"]),
    ("WSTG-INPV-11.2", "Testing for Remote File Inclusion", INPV, "11.2-Testing_for_Remote_File_Inclusion",
     "Test file inclusion parameters for loading attacker-controlled remote resources that lead to code execution or data theft.",
     ["input validation", "rfi", "remote file inclusion", "file inclusion", "rce"]),
    ("WSTG-INPV-12", "Testing for Command Injection", INPV, "12-Testing_for_Command_Injection",
     "Test inputs passed to operating system commands or shells for command injection and blind execution through timing or outbound callbacks.",
     ["input validation", "command injection", "os command injection", "rce", "shell injection"]),
    ("WSTG-INPV-15", "Testing for HTTP Splitting Smuggling", INPV, "15-Testing_for_HTTP_Splitting_Smuggling",
     "Test header and request parsing for HTTP response splitting, request smuggling, and cache poisoning across front-end and back-end servers.",
     ["input validation", "http smuggling", "request smuggling", "response splitting", "cache poisoning"]),
    ("WSTG-INPV-16", "Testing for HTTP Incoming Requests", INPV, "16-Testing_for_HTTP_Incoming_Requests",
     "Review how the server handles incoming HTTP requests, methods, headers, and callbacks for unexpected or dangerous behavior.",
     ["input validation", "http request", "headers", "request handling"]),
    ("WSTG-INPV-17", "Testing for Host Header Injection", INPV, "17-Testing_for_Host_Header_Injection",
     "Test Host header trust for password reset poisoning, cache poisoning, routing bypass, and reflected link generation.",
     ["input validation", "host header injection", "password reset poisoning", "cache poisoning"]),
    ("WSTG-INPV-18", "Testing for Server-side Template Injection", INPV, "18-Testing_for_Server-side_Template_Injection",
     "Test template-rendered inputs for server-side template injection that can read data, execute code, or disclose internals.",
     ["input validation", "ssti", "server-side template injection", "template injection", "rce"]),
    ("WSTG-INPV-19", "Testing for Server-Side Request Forgery", INPV, "19-Testing_for_Server-Side_Request_Forgery",
     "Test URL, webhook, and file fetch features for SSRF that can reach internal services, metadata endpoints, or local files.",
     ["input validation", "ssrf", "server-side request forgery", "url fetch", "metadata"]),
    ("WSTG-ERRH-01", "Testing For Improper Error Handling", ERRH, "01-Testing_For_Improper_Error_Handling",
     "Review error responses and handling for leaked stack traces, internal paths, database errors, and inconsistent failure behavior.",
     ["error handling", "error messages", "information disclosure", "stack trace"]),
    ("WSTG-ERRH-02", "Testing for Stack Traces", ERRH, "02-Testing_for_Stack_Traces",
     "Check whether crashes and malformed inputs trigger stack traces or debug output that expose internals.",
     ["error handling", "stack traces", "debug output", "information disclosure"]),
    ("WSTG-CRYP-01", "Testing for Weak Transport Layer Security", CRYP, "01-Testing_for_Weak_Transport_Layer_Security",
     "Evaluate TLS versions, cipher suites, certificate validation, and configuration for weak or obsolete transport security.",
     ["cryptography", "tls", "ssl", "certificate", "weak ciphers"]),
    ("WSTG-CRYP-02", "Testing for Padding Oracle", CRYP, "02-Testing_for_Padding_Oracle",
     "Test encrypted values and error behavior for padding oracle flaws that allow decryption or forgery of ciphertext.",
     ["cryptography", "padding oracle", "encryption", "cipher", "decryption"]),
    ("WSTG-CRYP-03", "Testing for Sensitive Information Sent via Unencrypted Channels", CRYP, "03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels",
     "Check all client-server channels for sensitive data sent over cleartext protocols or mixed-content requests.",
     ["cryptography", "cleartext", "http", "sensitive data", "encryption"]),
    ("WSTG-CRYP-04", "Testing for Weak Encryption", CRYP, "04-Testing_for_Weak_Encryption",
     "Review cryptographic algorithms, key management, randomness, and modes for weak or homegrown encryption.",
     ["cryptography", "weak encryption", "algorithm", "keys", "randomness"]),
    ("WSTG-BUSL-01", "Test Business Logic Data Validation", BUSL, "01-Test_Business_Logic_Data_Validation",
     "Test whether business rules and data constraints are enforced server-side against negative, out-of-range, or forged values.",
     ["business logic", "data validation", "integrity", "workflow"]),
    ("WSTG-BUSL-02", "Test Ability to Forge Requests", BUSL, "02-Test_Ability_to_Forge_Requests",
     "Check whether clients can forge requests, parameters, or state transitions that bypass intended business workflows.",
     ["business logic", "request forgery", "parameter tampering", "workflow bypass"]),
    ("WSTG-BUSL-03", "Test Integrity Checks", BUSL, "03-Test_Integrity_Checks",
     "Review integrity controls over prices, balances, tokens, and signed data to ensure server-side verification.",
     ["business logic", "integrity", "tampering", "checksum"]),
    ("WSTG-BUSL-04", "Test for Process Timing", BUSL, "04-Test_for_Process_Timing",
     "Test timing-sensitive workflows and race windows that could allow duplicate actions or inconsistent state.",
     ["business logic", "timing", "race condition", "workflow"]),
    ("WSTG-BUSL-05", "Test Number of Times a Function Can Be Used Limits", BUSL, "05-Test_Number_of_Times_a_Function_Can_Be_Used_Limits",
     "Verify that limited actions such as coupons, voting, and redemptions enforce usage counts server-side.",
     ["business logic", "rate limiting", "usage limits", "abuse"]),
    ("WSTG-BUSL-06", "Testing for the Circumvention of Work Flows", BUSL, "06-Testing_for_the_Circumvention_of_Work_Flows",
     "Test whether workflow steps can be skipped, reordered, or replayed to reach privileged states without required checks.",
     ["business logic", "workflow bypass", "state machine", "process"]),
    ("WSTG-BUSL-07", "Test Defenses Against Application Misuse", BUSL, "07-Test_Defenses_Against_Application_Misuse",
     "Assess monitoring, throttling, and response controls that limit automated abuse and misuse of legitimate features.",
     ["business logic", "application misuse", "throttling", "monitoring"]),
    ("WSTG-BUSL-08", "Test Upload of Unexpected File Types", BUSL, "08-Test_Upload_of_Unexpected_File_Types",
     "Test file upload restrictions for bypasses that allow unexpected extensions, content types, or executable files.",
     ["business logic", "file upload", "unexpected file types", "upload bypass"]),
    ("WSTG-BUSL-09", "Test Upload of Malicious Files", BUSL, "09-Test_Upload_of_Malicious_Files",
     "Test whether malicious files such as web shells or scripts can be uploaded, stored, and executed by the server.",
     ["business logic", "file upload", "malicious file", "web shell", "rce"]),
    ("WSTG-CLNT-01", "Testing for DOM-based Cross Site Scripting", CLNT, "01-Testing_for_DOM-based_Cross_Site_Scripting",
     "Analyze client-side JavaScript sources and sinks for DOM-based cross-site scripting reachable from attacker-controlled input.",
     ["client-side", "xss", "dom xss", "cross-site scripting", "javascript"]),
    ("WSTG-CLNT-02", "Testing for JavaScript Execution", CLNT, "02-Testing_for_JavaScript_Execution",
     "Test client-side input handling and dynamic code execution for script injection and JavaScript execution sinks.",
     ["client-side", "javascript", "injection", "xss"]),
    ("WSTG-CLNT-03", "Testing for HTML Injection", CLNT, "03-Testing_for_HTML_Injection",
     "Test inputs rendered into HTML for markup injection that enables UI redressing, phishing, or script execution.",
     ["client-side", "html injection", "markup injection", "xss"]),
    ("WSTG-CLNT-04", "Testing for Client-side URL Redirect", CLNT, "04-Testing_for_Client-side_URL_Redirect",
     "Test client-side redirects and navigation parameters for open redirect and script execution through URL schemes.",
     ["client-side", "open redirect", "client-side redirect", "url redirect"]),
    ("WSTG-CLNT-05", "Testing for CSS Injection", CLNT, "05-Testing_for_CSS_Injection",
     "Test user-controlled CSS content for injection that can exfiltrate data, alter UI, or load attacker resources.",
     ["client-side", "css injection", "injection", "data exfiltration"]),
    ("WSTG-CLNT-06", "Testing for Client-side Resource Manipulation", CLNT, "06-Testing_for_Client-side_Resource_Manipulation",
     "Check how client-side code loads scripts, styles, and other resources for manipulation that leads to code execution or data theft.",
     ["client-side", "resource manipulation", "script injection", "jsonp"]),
    ("WSTG-CLNT-07", "Testing Cross Origin Resource Sharing", CLNT, "07-Testing_Cross_Origin_Resource_Sharing",
     "Review CORS configuration for overly permissive origins, credential sharing, and origin validation flaws.",
     ["client-side", "cors", "cross-origin", "access control"]),
    ("WSTG-CLNT-08", "Testing for Cross Site Flashing", CLNT, "08-Testing_for_Cross_Site_Flashing",
     "Review legacy Flash and rich internet application configurations for cross-domain data access and script execution risks.",
     ["client-side", "cross site flashing", "flash", "cross-domain"]),
    ("WSTG-CLNT-09", "Testing for Clickjacking", CLNT, "09-Testing_for_Clickjacking",
     "Check framing protections and UI redress defenses to ensure sensitive actions cannot be overlaid or tricked.",
     ["client-side", "clickjacking", "iframe", "frame-ancestors", "ui redress"]),
    ("WSTG-CLNT-10", "Testing WebSockets", CLNT, "10-Testing_WebSockets",
     "Assess WebSocket origins, authentication, authorization, and message handling for injection and channel hijacking.",
     ["client-side", "websockets", "origin validation", "message injection"]),
    ("WSTG-CLNT-11", "Testing Web Messaging", CLNT, "11-Testing_Web_Messaging",
     "Review postMessage handlers for missing origin checks and unsafe message processing that enables script execution.",
     ["client-side", "postmessage", "web messaging", "origin validation"]),
    ("WSTG-CLNT-12", "Testing Browser Storage", CLNT, "12-Testing_Browser_Storage",
     "Check local storage, session storage, and other browser stores for sensitive data and injection into client-side sinks.",
     ["client-side", "browser storage", "localstorage", "sensitive data"]),
    ("WSTG-CLNT-13", "Testing for Cross Site Script Inclusion", CLNT, "13-Testing_for_Cross_Site_Script_Inclusion",
     "Test whether JavaScript responses or JSONP endpoints can be included cross-origin to leak sensitive data.",
     ["client-side", "cross site script inclusion", "jsonp", "javascript", "data leakage"]),
]

# MITRE CWE weaknesses: (number, title, summary, keywords).
CWE_ENTRIES = [
    (20, "Improper Input Validation",
     "The product receives input or data but does not validate or incorrectly validates the input, allowing unexpected or dangerous values to affect behavior.",
     ["input validation", "validation", "malformed input"]),
    (22, "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
     "The product uses external input to construct a pathname without neutralizing traversal sequences, allowing access to files outside the intended directory.",
     ["path traversal", "directory traversal", "lfi", "dotdot", "file path"]),
    (74, "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')",
     "The product constructs output from externally influenced input without neutralizing special elements, enabling injection into downstream interpreters or consumers.",
     ["injection", "special elements", "neutralization", "downstream component"]),
    (77, "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
     "The product constructs a command from externally influenced input without neutralizing special elements that change command syntax or arguments.",
     ["command injection", "injection", "shell command", "special elements"]),
    (78, "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
     "The product executes an operating system command using externally influenced input without neutralizing special elements, often enabling arbitrary command execution.",
     ["command injection", "os command injection", "shell injection", "rce", "shell"]),
    (79, "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
     "The product does not neutralize or incorrectly neutralizes untrusted input during web page generation, allowing script execution in another user's browser.",
     ["xss", "cross-site scripting", "web page generation", "html injection", "javascript"]),
    (89, "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
     "The product constructs SQL commands from externally influenced input without neutralizing special elements, allowing an attacker to alter queries and access or modify data.",
     ["sql injection", "sqli", "sql", "database", "injection", "blind sql injection"]),
    (90, "Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')",
     "The product constructs LDAP queries from externally influenced input without neutralizing special elements, allowing query alteration or authentication bypass.",
     ["ldap injection", "ldap", "directory", "injection"]),
    (94, "Improper Control of Generation of Code ('Code Injection')",
     "The product constructs code or code segments from externally influenced input without neutralizing special elements, allowing injected code execution.",
     ["code injection", "rce", "eval", "injection", "dynamic code"]),
    (116, "Improper Encoding or Escaping of Output",
     "The product prepares a structured message for another component but fails to encode or escape output correctly, enabling injection or misinterpretation.",
     ["encoding", "escaping", "output encoding", "injection"]),
    (117, "Improper Output Neutralization for Logs",
     "The product writes externally influenced input to log files without neutralizing special characters, allowing log injection or forging.",
     ["log injection", "log forging", "logging", "neutralization"]),
    (200, "Exposure of Sensitive Information to an Unauthorized Actor",
     "The product exposes sensitive information to an actor not explicitly authorized to access it, often through responses, files, or side channels.",
     ["information disclosure", "sensitive data", "data exposure", "leak"]),
    (209, "Generation of Error Message Containing Sensitive Information",
     "The product generates an error message that includes sensitive information such as stack traces, paths, queries, or internal state.",
     ["error message", "stack trace", "information disclosure", "debug"]),
    (269, "Improper Privilege Management",
     "The product does not properly assign, modify, track, or check privileges, allowing an actor to operate with unintended capabilities.",
     ["privilege management", "privilege escalation", "permissions", "authorization"]),
    (287, "Improper Authentication",
     "The product does not prove or incorrectly proves that an actor is who it claims to be, allowing authentication bypass or account takeover.",
     ["authentication", "auth bypass", "login", "account takeover"]),
    (295, "Improper Certificate Validation",
     "The product does not validate or incorrectly validates a certificate, allowing attackers to spoof trusted endpoints or intercept traffic.",
     ["certificate validation", "tls", "ssl", "mitm", "certificate"]),
    (306, "Missing Authentication for Critical Function",
     "The product does not require authentication for a critical function, allowing unauthenticated access to sensitive operations.",
     ["missing authentication", "auth bypass", "critical function", "access control"]),
    (307, "Improper Restriction of Excessive Authentication Attempts",
     "The product does not implement sufficient limits on authentication attempts, enabling brute force, spraying, or credential stuffing.",
     ["brute force", "rate limiting", "lockout", "password spraying", "authentication"]),
    (311, "Missing Encryption of Sensitive Data",
     "The product does not encrypt sensitive data at rest or in transit, exposing it to unauthorized readers or interception.",
     ["missing encryption", "sensitive data", "cleartext", "cryptography"]),
    (319, "Cleartext Transmission of Sensitive Information",
     "The product transmits sensitive data in cleartext over a network, exposing it to interception or modification.",
     ["cleartext", "transport security", "http", "sensitive data", "sniffing"]),
    (321, "Use of Hard-coded Cryptographic Key",
     "The product uses a hard-coded cryptographic key, allowing attackers who obtain the code or binary to compromise protected data.",
     ["hard-coded key", "cryptographic key", "secrets", "credential exposure"]),
    (326, "Inadequate Encryption Strength",
     "The product uses an encryption algorithm, key size, or mode that is too weak to provide adequate protection.",
     ["weak encryption", "encryption strength", "cryptography", "weak cipher"]),
    (327, "Use of a Broken or Risky Cryptographic Algorithm",
     "The product uses a broken or risky cryptographic algorithm or protocol that does not provide the intended security.",
     ["weak cryptography", "broken algorithm", "md5", "sha1", "des", "cryptography"]),
    (328, "Use of Weak Hash",
     "The product uses a weak hash algorithm for integrity or password protection, allowing collisions or efficient cracking.",
     ["weak hash", "md5", "sha1", "password hash", "hashing"]),
    (330, "Use of Insufficiently Random Values",
     "The product uses a predictable or insufficiently random value where unpredictability is required, such as tokens or keys.",
     ["randomness", "predictable token", "weak prng", "session id", "nonce"]),
    (338, "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
     "The product uses a pseudo-random number generator that is not cryptographically strong for security-sensitive values.",
     ["prng", "weak random", "predictable", "cryptography", "token"]),
    (347, "Improper Verification of Cryptographic Signature",
     "The product does not verify or incorrectly verifies a cryptographic signature, allowing forged or modified artifacts to be trusted.",
     ["signature verification", "jwt", "cryptography", "forgery", "integrity"]),
    (352, "Cross-Site Request Forgery (CSRF)",
     "The product does not verify that a request originated from a trusted source, allowing an attacker to trigger state-changing actions as another user.",
     ["csrf", "cross-site request forgery", "state-changing request", "forged request"]),
    (362, "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
     "The product uses a shared resource concurrently without proper synchronization, allowing race conditions and inconsistent state.",
     ["race condition", "concurrency", "toctou", "shared resource"]),
    (384, "Session Fixation",
     "The product authenticates a user but does not renew or invalidate the session identifier, allowing an attacker to fix and reuse a known session.",
     ["session fixation", "session management", "session id", "authentication"]),
    (400, "Uncontrolled Resource Consumption",
     "The product does not properly control the allocation and consumption of limited resources, enabling denial of service through exhaustion.",
     ["resource exhaustion", "dos", "denial of service", "uncontrolled consumption"]),
    (401, "Missing Release of Memory after Effective Lifetime",
     "The product does not release allocated memory after use, leading to memory exhaustion and denial of service over time.",
     ["memory leak", "resource exhaustion", "dos"]),
    (434, "Unrestricted Upload of File with Dangerous Type",
     "The product allows upload of files with dangerous types without validation, enabling code execution or server compromise.",
     ["file upload", "unrestricted upload", "web shell", "rce", "malicious file"]),
    (444, "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
     "The product acts as an HTTP intermediary or server but does not parse requests consistently with other components, enabling smuggling and cache poisoning.",
     ["http smuggling", "request smuggling", "response splitting", "desync"]),
    (476, "NULL Pointer Dereference",
     "The product dereferences a pointer that is expected to be valid but is NULL, causing crashes or denial of service.",
     ["null pointer", "crash", "dos", "memory"]),
    (502, "Deserialization of Untrusted Data",
     "The product deserializes untrusted data without sufficient validation, enabling object injection, code execution, or tampering.",
     ["deserialization", "insecure deserialization", "serialization", "rce", "object injection"]),
    (522, "Insufficiently Protected Credentials",
     "The product transmits or stores credentials without sufficient protection, enabling interception, disclosure, or reuse.",
     ["credentials", "password storage", "credential exposure", "secrets"]),
    (532, "Insertion of Sensitive Information into Log File",
     "The product logs sensitive information such as credentials, tokens, or personal data, exposing it to unauthorized access.",
     ["logging", "sensitive data", "log file", "information disclosure", "secrets in logs"]),
    (601, "URL Redirection to Untrusted Site ('Open Redirect')",
     "The product uses a user-controlled redirect target without validation, allowing attackers to redirect victims to untrusted sites.",
     ["open redirect", "url redirect", "redirection", "phishing"]),
    (611, "Improper Restriction of XML External Entity Reference",
     "The product processes XML input with external entity references enabled, allowing file disclosure, SSRF, or denial of service.",
     ["xxe", "xml external entity", "xml", "entity injection", "file disclosure"]),
    (613, "Insufficient Session Expiration",
     "The product retains a session beyond its intended lifetime, allowing reuse of stolen or abandoned session identifiers.",
     ["session expiration", "session timeout", "session management", "cookie"]),
    (614, "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
     "The product sets a sensitive cookie over HTTPS without the Secure attribute, allowing transmission over unencrypted channels.",
     ["cookie", "secure flag", "session management", "cleartext"]),
    (639, "Authorization Bypass Through User-Controlled Key",
     "The product uses a user-controlled key to access a resource without verifying authorization, enabling insecure direct object reference attacks.",
     ["idor", "insecure direct object reference", "authorization bypass", "user-controlled key"]),
    (770, "Allocation of Resources Without Limits or Throttling",
     "The product allocates resources without limits or throttling, allowing attackers to exhaust capacity and cause denial of service.",
     ["resource allocation", "rate limiting", "throttling", "dos"]),
    (798, "Use of Hard-coded Credentials",
     "The product contains hard-coded credentials such as passwords or keys, allowing attackers who obtain the code or binary to authenticate.",
     ["hard-coded credentials", "default credentials", "secrets", "password"]),
    (862, "Missing Authorization",
     "The product does not perform an authorization check when an actor attempts to access a resource or perform an action.",
     ["missing authorization", "access control", "authorization bypass", "privilege escalation"]),
    (863, "Incorrect Authorization",
     "The product performs an authorization check but does not correctly enforce it, allowing unintended access to resources or actions.",
     ["incorrect authorization", "access control", "authorization bypass", "privilege escalation"]),
    (915, "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
     "The product allows automatic binding of externally controlled attributes to internal objects, enabling mass assignment and privilege changes.",
     ["mass assignment", "object injection", "binding", "privilege escalation"]),
    (918, "Server-Side Request Forgery (SSRF)",
     "The product fetches a remote resource using a URL controlled by an attacker without restricting the target, enabling access to internal services or metadata.",
     ["ssrf", "server-side request forgery", "url fetch", "metadata", "internal access"]),
    (943, "Improper Neutralization of Special Elements in Data Query Logic",
     "The product constructs a data query from externally influenced input without neutralizing special elements, enabling query injection into non-SQL data stores.",
     ["nosql injection", "query injection", "ldap injection", "xpath injection", "data query"]),
    (1004, "Sensitive Cookie Without 'HttpOnly' Flag",
     "The product sets a sensitive cookie without the HttpOnly flag, allowing client-side scripts to read it.",
     ["cookie", "httponly", "session management", "xss"]),
    (1021, "Improper Restriction of Rendered UI Layers or Frames",
     "The product does not restrict how its UI can be embedded in frames, enabling clickjacking and UI redress attacks.",
     ["clickjacking", "iframe", "frame-ancestors", "ui redress"]),
    (1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
     "The product allows externally controlled input to modify object prototype attributes, enabling logic manipulation or code execution in JavaScript runtimes.",
     ["prototype pollution", "javascript", "object injection", "npm"]),
    (1333, "Inefficient Regular Expression Complexity",
     "The product uses a regular expression with inefficient complexity on untrusted input, allowing resource exhaustion and denial of service.",
     ["redos", "regex dos", "regular expression", "dos", "complexity"]),
]

SOURCE_ENTRIES = {
    "attack": ATTACK_ENTRIES,
    "wstg": WSTG_ENTRIES,
    "cwe": CWE_ENTRIES,
}


def attack_url(identifier):
    return "https://attack.mitre.org/techniques/%s/" % identifier.replace(".", "/")


def build_entries(source_id):
    entries = []
    if source_id == "attack":
        for identifier, title, summary, keywords in ATTACK_ENTRIES:
            entries.append({
                "id": identifier,
                "source": source_id,
                "title": title,
                "summary": summary,
                "url": attack_url(identifier),
                "keywords": list(keywords),
            })
    elif source_id == "wstg":
        for identifier, title, category, slug, summary, keywords in WSTG_ENTRIES:
            entries.append({
                "id": identifier,
                "source": source_id,
                "title": title,
                "summary": summary,
                "url": WSTG_BASE + category + "/" + slug + "/",
                "keywords": list(keywords),
            })
    elif source_id == "cwe":
        for number, title, summary, keywords in CWE_ENTRIES:
            entries.append({
                "id": "CWE-%d" % number,
                "source": source_id,
                "title": title,
                "summary": summary,
                "url": "https://cwe.mitre.org/data/definitions/%d.html" % number,
                "keywords": list(keywords),
            })
    return entries


def build_source_document(meta):
    entries = build_entries(meta["id"])
    return {
        "id": meta["id"],
        "name": meta["name"],
        "upstream_url": meta["upstream_url"],
        "license": meta["license"],
        "license_url": meta["license_url"],
        "retrieved": RETRIEVED,
        "entries": entries,
    }


def serialize_json(document):
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def validate_document(meta, document):
    errors = []
    source_id = meta["id"]
    expected_top = {
        "id", "name", "upstream_url", "license", "license_url", "retrieved", "entries",
    }
    if set(document.keys()) != expected_top:
        errors.append("%s: top-level keys %s do not match schema" % (source_id, sorted(document.keys())))
    if document.get("id") != source_id:
        errors.append("%s: top-level id mismatch" % source_id)
    for field in ("name", "upstream_url", "license", "license_url", "retrieved"):
        value = document.get(field)
        if not isinstance(value, str) or not value or not PRINTABLE_ASCII.match(value):
            errors.append("%s: field %s must be non-empty printable ASCII" % (source_id, field))
    if not str(document.get("upstream_url", "")).startswith("https://"):
        errors.append("%s: upstream_url must use https" % source_id)

    entries = document.get("entries")
    if not isinstance(entries, list) or not entries:
        errors.append("%s: entries must be a non-empty list" % source_id)
        return errors
    expected_entry_keys = {"id", "source", "title", "summary", "url", "keywords"}
    seen_ids = set()
    for index, entry in enumerate(entries):
        label = "%s entry[%d]" % (source_id, index)
        if set(entry.keys()) != expected_entry_keys:
            errors.append("%s: keys %s do not match schema" % (label, sorted(entry.keys())))
            continue
        identifier = entry["id"]
        if not isinstance(identifier, str) or not ID_PATTERNS[source_id].match(identifier):
            errors.append("%s: invalid id %r" % (label, identifier))
        if identifier in seen_ids:
            errors.append("%s: duplicate id %r" % (label, identifier))
        seen_ids.add(identifier)
        if entry["source"] != source_id:
            errors.append("%s: source %r does not match %r" % (label, entry["source"], source_id))
        title = entry["title"]
        summary = entry["summary"]
        url = entry["url"]
        keywords = entry["keywords"]
        if not isinstance(title, str) or not title.strip() or not PRINTABLE_ASCII.match(title):
            errors.append("%s: title must be non-empty printable ASCII" % label)
        if not isinstance(summary, str) or not summary.strip() or not PRINTABLE_ASCII.match(summary):
            errors.append("%s: summary must be non-empty printable ASCII" % label)
        elif len(summary) > MAX_SUMMARY_CHARS:
            errors.append("%s: summary is %d chars (max %d)" % (label, len(summary), MAX_SUMMARY_CHARS))
        if not isinstance(url, str) or not URL_PATTERNS[source_id].match(url):
            errors.append("%s: url %r does not match canonical pattern" % (label, url))
        if not isinstance(keywords, list) or not keywords or len(keywords) > MAX_KEYWORDS:
            errors.append("%s: keywords must be a list of 1..%d items" % (label, MAX_KEYWORDS))
        else:
            for keyword in keywords:
                if not isinstance(keyword, str) or not keyword or keyword != keyword.lower() or not PRINTABLE_ASCII.match(keyword):
                    errors.append("%s: invalid keyword %r" % (label, keyword))
        if source_id == "attack" and url != attack_url(identifier):
            errors.append("%s: url %r is not canonical for %s" % (label, url, identifier))
        if source_id == "cwe" and url != "https://cwe.mitre.org/data/definitions/%s.html" % identifier.split("-", 1)[1]:
            errors.append("%s: url %r is not canonical for %s" % (label, url, identifier))
    return errors


def build_notice(rendered_files):
    lines = [
        "IMTREX Embedded Pentest Knowledge Pack",
        "======================================",
        "",
        "This directory ships a small curated, English-only offline subset of",
        "public security knowledge. The JSON files in data/ are embedded into the",
        "IMTREX binary at compile time; no network access is performed at runtime.",
        "Summaries are capped at %d characters and link to canonical upstream pages." % MAX_SUMMARY_CHARS,
        "",
        "Regenerate and verify deterministically:",
        "  python3 scripts/knowledge/build.py",
        "  python3 scripts/knowledge/build.py --check",
        "",
        "Upstream sources, licenses, retrieval date, and SHA-256 digests:",
        "",
    ]
    for meta in SOURCES:
        content = rendered_files[meta["data_file"]]
        digest = hashlib.sha256(content).hexdigest()
        document = build_source_document(meta)
        lines.extend([
            "Source: %s (%s)" % (meta["name"], meta["id"]),
            "  Upstream URL: %s" % meta["upstream_url"],
            "  License: %s" % meta["license"],
            "  License URL: %s" % meta["license_url"],
            "  Local license text: %s" % meta["license_file"],
            "  Retrieved: %s" % RETRIEVED,
            "  Data file: %s" % meta["data_file"],
            "  Entries: %d" % len(document["entries"]),
            "  SHA-256: %s" % digest,
            "",
        ])
    lines.extend([
        "License texts are reproduced in licenses/. CWE, CWSS, CWRAF, and the CWE",
        "logo are trademarks of The MITRE Corporation. MITRE ATT&CK and ATT&CK are",
        "registered trademarks of The MITRE Corporation. OWASP WSTG is licensed",
        "under CC-BY-SA-4.0 by the OWASP Foundation.",
        "",
    ])
    return "\n".join(lines)


def generate_all():
    rendered = {}
    all_errors = []
    for meta in SOURCES:
        document = build_source_document(meta)
        all_errors.extend(validate_document(meta, document))
        rendered[meta["data_file"]] = serialize_json(document).encode("utf-8")
    if all_errors:
        for error in all_errors:
            print("schema error: " + error, file=sys.stderr)
        raise SystemExit("validation failed with %d error(s)" % len(all_errors))
    rendered["NOTICE"] = build_notice(rendered).encode("utf-8")
    return rendered


def verify_existing(rendered):
    mismatches = []
    for relative_path, expected in rendered.items():
        path = KNOWLEDGE_DIR / relative_path
        if not path.exists():
            mismatches.append("%s is missing" % relative_path)
            continue
        actual = path.read_bytes()
        if actual != expected:
            mismatches.append(
                "%s does not match generator output (committed sha256 %s, expected %s)"
                % (
                    relative_path,
                    hashlib.sha256(actual).hexdigest(),
                    hashlib.sha256(expected).hexdigest(),
                )
            )
    for meta in SOURCES:
        license_path = KNOWLEDGE_DIR / meta["license_file"]
        if not license_path.exists() or not license_path.read_text(encoding="utf-8").strip():
            mismatches.append("license file %s is missing or empty" % meta["license_file"])
    return mismatches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify committed files without writing")
    arguments = parser.parse_args()
    rendered = generate_all()
    if arguments.check:
        mismatches = verify_existing(rendered)
        if mismatches:
            for mismatch in mismatches:
                print("mismatch: " + mismatch, file=sys.stderr)
            return 1
        total = sum(
            len(build_source_document(meta)["entries"])
            for meta in SOURCES
        )
        print("knowledge pack OK: %d entries across %d files" % (total, len(SOURCES)))
        return 0
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for relative_path, content in rendered.items():
        path = KNOWLEDGE_DIR / relative_path
        path.write_bytes(content)
        print("wrote %s (%d bytes)" % (relative_path, len(content)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
