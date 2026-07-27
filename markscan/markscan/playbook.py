"""Port → ranked next actions.

Each entry: (rank, tool, label, why, [command templates])
  rank 1 = do this first, it wins boxes
Sibling tools in the user's own toolkit are referenced by name so markscan is
the spine that hands off: webrecon, lfirecon, marksploit, markpeas, markpeas-win,
markserve, loot.

Nothing here exploits. sqlmap is deliberately absent (banned).
"""
from __future__ import annotations

PLAYBOOK: dict[int, list[tuple]] = {

    # ── FTP ──────────────────────────────────────────────────────────────────
    21: [
        (1, "ftp", "anonymous login",
         "Anonymous FTP is a free file read (and sometimes write into a webroot).",
         ["ftp {IP}                       # user: anonymous  pass: anonymous",
          "curl -s ftp://anonymous:anonymous@{IP}:{PORT}/ --list-only",
          "wget -r --no-passive ftp://anonymous:anonymous@{IP}:{PORT}/ -P ftp-{IP}"]),
        (2, "nmap", "banner + version CVE check",
         "vsftpd 2.3.4 / ProFTPD 1.3.5 have well-known public exploits.",
         ["nmap -p {PORT} -sCV --script ftp-anon,ftp-syst,ftp-bounce {IP}",
          "searchsploit <product> <version>"]),
        (3, "ftp", "writable + webroot pivot",
         "If FTP root is the webroot, upload a webshell and browse to it.",
         ["# after login:  put test.txt   → then check http://{IP}/test.txt",
          "ftp> binary", "ftp> put shell.php"]),
        (4, "hydra", "credential spray (only if you have a userlist)",
         "Cheap when you already harvested usernames elsewhere.",
         ["hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ftp://{IP} -t 4 -f"]),
    ],

    # ── SSH ──────────────────────────────────────────────────────────────────
    22: [
        (2, "ssh", "try harvested creds / keys first",
         "SSH is rarely the way IN, but it is almost always the way BACK in once "
         "you have creds or an id_rsa from another service.",
         ["ssh USER@{IP}",
          "chmod 600 id_rsa && ssh -i id_rsa USER@{IP}",
          "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no USER@{IP}"]),
        (3, "nmap", "version + auth methods",
         "OpenSSH < 7.7 allows username enumeration (CVE-2018-15473); "
         "banner also fingerprints the distro.",
         ["nmap -p {PORT} -sCV --script ssh2-enum-algos,ssh-auth-methods {IP}",
          "nc -nv {IP} {PORT}   # read the banner",
          "searchsploit openssh <version>"]),
        (4, "hydra", "spray a known user",
         "Only worth it with a real username; blind SSH bruteforce burns exam time.",
         ["hydra -l USER -P /usr/share/wordlists/rockyou.txt ssh://{IP} -t 4 -f"]),
        (5, "markpeas", "post-access privesc",
         "Once you land a shell, run the privesc wizard.",
         ["# on target:  markpeas --lhost {LHOST}"]),
    ],

    # ── Telnet ───────────────────────────────────────────────────────────────
    23: [
        (2, "telnet", "banner + default creds",
         "Telnet on the exam usually means an appliance with default credentials.",
         ["telnet {IP} {PORT}",
          "nmap -p {PORT} -sCV --script telnet-ntlm-info,telnet-encryption {IP}"]),
    ],

    # ── SMTP ─────────────────────────────────────────────────────────────────
    25: [
        (2, "smtp-user-enum", "VRFY/EXPN/RCPT user enumeration",
         "A confirmed user list turns SSH/SMB/AD spraying from guesswork into a plan.",
         ["nc -nv {IP} {PORT}",
          "VRFY root", "VRFY admin",
          "smtp-user-enum -M VRFY -U /usr/share/seclists/Usernames/Names/names.txt "
          "-t {IP} -p {PORT}",
          "smtp-user-enum -M RCPT -U users.txt -t {IP}   # when VRFY is disabled",
          "nmap -p {PORT} --script smtp-enum-users,smtp-commands,smtp-open-relay {IP}"]),
        (3, "swaks", "open relay / phishing path",
         "An open relay lets you mail a payload to an internal user.",
         ["swaks --to user@{DOMAIN} --from test@{DOMAIN} --server {IP}"]),
    ],

    # ── DNS ──────────────────────────────────────────────────────────────────
    53: [
        (2, "dig", "zone transfer + hostname harvest",
         "AXFR hands you every internal hostname; on AD it maps the whole domain.",
         ["dig axfr @{IP} {DOMAIN}",
          "dig any @{IP} {DOMAIN}",
          "host -t ns {DOMAIN} {IP}",
          "nmap -p {PORT} --script dns-nsid,dns-recursion,dns-zone-transfer "
          "--script-args dns-zone-transfer.domain={DOMAIN} {IP}",
          "dnsrecon -d {DOMAIN} -n {IP} -t axfr"]),
        (3, "note", "add discovered names to /etc/hosts",
         "Vhosts and AD names must resolve before web/AD tooling works.",
         ["echo '{IP}  {DOMAIN}' | sudo tee -a /etc/hosts"]),
    ],

    # ── HTTP ─────────────────────────────────────────────────────────────────
    80: [
        (1, "webrecon", "hand off to your web recon tool",
         "Web is the single most common initial-foothold vector on the exam.",
         ["webrecon -t {URL}",
          "webrecon -t {URL} --mode full --exam"]),
        (1, "lfirecon", "test every parameter for file inclusion",
         "LFI → log poisoning / PHP wrappers is a top-3 OSCP foothold.",
         ["lfirecon -t '{URL}?page=FUZZ'"]),
        (2, "feroxbuster", "content discovery",
         "Hidden directories are where the vulnerable app usually lives.",
         ["feroxbuster -u {URL} -w /usr/share/seclists/Discovery/Web-Content/"
          "raft-medium-directories.txt -x php,txt,html,bak -t 50",
          "gobuster dir -u {URL} -w /usr/share/wordlists/dirb/common.txt "
          "-x php,txt,html,bak -t 40",
          "ffuf -u {URL}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/"
          "directory-list-2.3-medium.txt -mc 200,204,301,302,307,401,403"]),
        (2, "nmap", "http scripts + tech fingerprint",
         "Titles, headers and robots.txt often name the exact CMS to searchsploit.",
         ["nmap -p {PORT} -sCV --script http-title,http-headers,http-robots.txt,"
          "http-enum,http-methods {IP}",
          "whatweb {URL}",
          "curl -sI {URL}"]),
        (3, "ffuf", "vhost fuzzing",
         "A named vhost frequently hides the real, vulnerable app.",
         ["ffuf -u {URL} -H 'Host: FUZZ.{DOMAIN}' -w /usr/share/seclists/Discovery/"
          "DNS/subdomains-top1million-5000.txt -fs 0"]),
        (3, "searchsploit", "known-app exploit lookup",
         "If it's a named CMS/appliance, an authenticated RCE usually exists.",
         ["searchsploit <app> <version>",
          "searchsploit -m <id>   # copy locally before editing"]),
        (4, "note", "manual checks that pay off",
         "Cheap, fast, often decisive.",
         ["curl -s {URL}/robots.txt", "curl -s {URL}/.git/HEAD",
          "curl -s {URL}/sitemap.xml", "# view-source: comments and JS endpoints",
          "# default creds on any login form: admin:admin, admin:password"]),
    ],

    443: [
        (1, "webrecon", "hand off to your web recon tool",
         "Same as port 80 — TLS changes nothing about the attack surface.",
         ["webrecon -t {URL}"]),
        (2, "openssl", "certificate = free hostnames",
         "SAN entries reveal vhosts and, on AD, the domain and DC name.",
         ["openssl s_client -connect {IP}:{PORT} </dev/null 2>/dev/null | "
          "openssl x509 -noout -text | grep -A1 'Subject Alternative Name'",
          "nmap -p {PORT} --script ssl-cert,ssl-enum-ciphers,ssl-heartbleed {IP}"]),
        (2, "feroxbuster", "content discovery over TLS",
         "Hidden directories.",
         ["feroxbuster -u {URL} -k -w /usr/share/seclists/Discovery/Web-Content/"
          "raft-medium-directories.txt -x php,txt,html -t 50"]),
    ],

    # ── Kerberos / AD ────────────────────────────────────────────────────────
    88: [
        (1, "kerbrute", "user enumeration (pre-auth, no lockouts)",
         "Kerberos pre-auth enumeration is silent and gives you a real user list.",
         ["kerbrute userenum -d {DOMAIN} --dc {IP} "
          "/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt",
          "kerbrute passwordspray -d {DOMAIN} --dc {IP} users.txt 'Password123!'"]),
        (1, "impacket", "AS-REP roast (no creds needed)",
         "Any account with pre-auth disabled hands you a crackable hash for free.",
         ["impacket-GetNPUsers {DOMAIN}/ -usersfile users.txt -dc-ip {IP} -format hashcat",
          "hashcat -m 18200 asrep.txt /usr/share/wordlists/rockyou.txt"]),
        (2, "impacket", "kerberoast (needs any valid domain cred)",
         "Service accounts are usually over-privileged and weakly passworded.",
         ["impacket-GetUserSPNs {DOMAIN}/USER:PASS -dc-ip {IP} -request -outputfile spns.txt",
          "hashcat -m 13100 spns.txt /usr/share/wordlists/rockyou.txt"]),
        (2, "note", "fix clock skew first",
         "Kerberos fails with KRB_AP_ERR_SKEW if you are >5 min off the DC.",
         ["sudo ntpdate {IP}   # or: sudo rdate -n {IP}",
          "echo '{IP}  {DOMAIN} DC.{DOMAIN}' | sudo tee -a /etc/hosts"]),
        (2, "bloodhound", "map the attack path",
         "BloodHound turns a low-priv domain user into a mapped route to DA.",
         ["bloodhound-python -d {DOMAIN} -u USER -p PASS -ns {IP} -c All --zip"]),
    ],

    389: [
        (1, "ldapsearch", "anonymous bind → full domain dump",
         "Anonymous LDAP gives users, groups, descriptions (passwords live in "
         "description fields more often than they should).",
         ["ldapsearch -x -H ldap://{IP} -s base namingcontexts",
          "ldapsearch -x -H ldap://{IP} -b 'DC=DOMAIN,DC=LOCAL' '(objectClass=user)' "
          "sAMAccountName description",
          "nmap -p {PORT} --script ldap-rootdse,ldap-search {IP}"]),
        (2, "windapsearch", "structured domain enumeration",
         "Faster than raw ldapsearch for users/computers/admins.",
         ["windapsearch -d {DOMAIN} --dc-ip {IP} -U",
          "windapsearch -d {DOMAIN} --dc-ip {IP} --da"]),
        (2, "bloodhound", "collect once you have any credential",
         "Path to Domain Admin.",
         ["bloodhound-python -d {DOMAIN} -u USER -p PASS -ns {IP} -c All --zip"]),
    ],

    636: [
        (2, "ldapsearch", "LDAPS bind",
         "Same data as 389 over TLS; sometimes 389 is filtered and 636 is not.",
         ["ldapsearch -x -H ldaps://{IP} -s base namingcontexts"]),
    ],

    3268: [
        (2, "ldapsearch", "global catalog — whole forest",
         "The GC answers for every domain in the forest, not just this one.",
         ["ldapsearch -x -H ldap://{IP}:3268 -b 'DC=DOMAIN,DC=LOCAL' '(objectClass=user)'"]),
    ],

    # ── RPC / SMB ────────────────────────────────────────────────────────────
    111: [
        (2, "rpcinfo", "portmapper → find NFS and friends",
         "rpcinfo tells you whether NFS (2049) is really exposed.",
         ["rpcinfo -p {IP}",
          "nmap -p {PORT} --script rpcinfo,nfs-ls,nfs-showmount {IP}"]),
    ],

    135: [
        (3, "impacket", "RPC endpoint mapper",
         "Enumerates DCOM/RPC services and often leaks interface names.",
         ["impacket-rpcdump {IP}",
          "nmap -p {PORT} --script msrpc-enum {IP}"]),
    ],

    139: [
        (1, "marksploit", "hand off to your SMB tool",
         "SMB is the second most common foothold and the main AD lateral path.",
         ["marksploit -t {IP} -u guest -p ''"]),
        (2, "nbtscan", "NetBIOS names",
         "Gives you the hostname and workgroup/domain for free.",
         ["nbtscan {IP}", "nmblookup -A {IP}"]),
    ],

    445: [
        (1, "marksploit", "hand off to your SMB tool",
         "Null/guest sessions, share listing, and spraying all in one place.",
         ["marksploit -t {IP} -u guest -p ''",
          "marksploit -t {IP} -u '' -p ''",
          "marksploit -t {IP} -u USER -p PASS"]),
        (1, "smbclient", "null and guest session share listing",
         "A readable share is often the whole foothold.",
         ["smbclient -L //{IP} -N",
          "smbclient -L //{IP} -U 'guest%'",
          "smbmap -H {IP} -u guest -p ''",
          "smbmap -H {IP} -u null -p '' -R"]),
        (2, "nmap", "SMB version + signing + known CVEs",
         "Unsigned SMB enables relay; the version tells you if EternalBlue applies.",
         ["nmap -p {PORT} --script smb-protocols,smb-security-mode,smb2-security-mode,"
          "smb-os-discovery {IP}",
          "nmap -p {PORT} --script smb-vuln-ms17-010,smb-vuln-ms08-067 {IP}",
          "crackmapexec smb {IP}"]),
        (2, "enum4linux-ng", "users, groups, password policy",
         "The password policy tells you how hard you can spray without lockouts.",
         ["enum4linux-ng -A {IP}",
          "rpcclient -U '' -N {IP}   # then: enumdomusers / querydominfo"]),
        (3, "crackmapexec", "credential validation / spray",
         "Confirms which creds work where — the core of AD lateral movement.",
         ["crackmapexec smb {IP} -u USER -p PASS --shares",
          "crackmapexec smb {IP} -u users.txt -p 'Password123!' --continue-on-success"]),
        (3, "marksserve-note", "landing tools once you have a shell",
         "Serve payloads and pull loot back.",
         ["markserve serve --upload",
          "markserve smb"]),
    ],

    # ── SNMP ─────────────────────────────────────────────────────────────────
    161: [
        (1, "snmpwalk", "public community string → processes, users, ports",
         "SNMP with 'public' is a full read of the host, including process "
         "command lines that frequently contain passwords.",
         ["snmpwalk -v2c -c public {IP}",
          "snmpwalk -v2c -c public {IP} 1.3.6.1.4.1.77.1.2.25    # users",
          "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.25.4.2.1.2   # processes",
          "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.25.4.2.1.5   # process args",
          "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.25.6.3.1.2   # installed software",
          "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.6.13.1.3     # listening TCP"]),
        (2, "onesixtyone", "find the community string",
         "If 'public' fails, brute the community string — it is usually trivial.",
         ["onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-"
          "strings.txt {IP}",
          "nmap -sU -p 161 --script snmp-brute,snmp-info,snmp-processes {IP}"]),
    ],

    # ── NFS ──────────────────────────────────────────────────────────────────
    2049: [
        (1, "showmount", "list exports, then mount",
         "no_root_squash on an export is a direct root path: drop a SUID binary.",
         ["showmount -e {IP}",
          "sudo mkdir -p /mnt/nfs && sudo mount -t nfs {IP}:/EXPORT /mnt/nfs -o nolock",
          "sudo mount -t nfs -o vers=2 {IP}:/EXPORT /mnt/nfs   # old servers",
          "cat /mnt/nfs/etc/exports 2>/dev/null"]),
        (2, "note", "check for no_root_squash",
         "If root on your box maps to root on theirs, you own the host.",
         ["nmap -p 111,2049 --script nfs-showmount,nfs-ls,nfs-statfs {IP}",
          "# if no_root_squash: copy a SUID shell into the export as root, "
          "then execute it on the target"]),
    ],

    # ── databases ────────────────────────────────────────────────────────────
    1433: [
        (2, "impacket", "MSSQL login and enumeration",
         "sa with a weak password is common; xp_cmdshell is then RCE.",
         ["impacket-mssqlclient USER:PASS@{IP} -windows-auth",
          "nmap -p {PORT} --script ms-sql-info,ms-sql-empty-password,ms-sql-config {IP}",
          "crackmapexec mssql {IP} -u USER -p PASS"]),
    ],

    1521: [
        (3, "odat", "Oracle TNS enumeration",
         "SID discovery first — everything else needs the SID.",
         ["nmap -p {PORT} --script oracle-sid-brute,oracle-tns-version {IP}",
          "odat all -s {IP} -p {PORT}"]),
    ],

    3306: [
        (2, "mysql", "try anonymous / harvested creds",
         "Reused web-app DB creds are the standard route in.",
         ["mysql -h {IP} -u root -p",
          "mysql -h {IP} -u root --skip-ssl -e 'show databases;'",
          "nmap -p {PORT} --script mysql-info,mysql-empty-password,mysql-users {IP}"]),
        (3, "note", "post-access reads",
         "Hashes and file-read primitives.",
         ["# select user,authentication_string from mysql.user;",
          "# select load_file('/etc/passwd');",
          "# hashcat -m 300 mysql-hashes.txt rockyou.txt"]),
    ],

    5432: [
        (2, "psql", "default postgres:postgres",
         "Superuser postgres gives COPY-based file read/write and command exec.",
         ["psql -h {IP} -U postgres -W",
          "PGPASSWORD=postgres psql -h {IP} -U postgres -c '\\l'",
          "nmap -p {PORT} --script pgsql-brute {IP}"]),
        (3, "note", "post-access reads",
         "Superuser = file read.",
         ["# \\du   — role list",
          "# COPY (SELECT '') TO PROGRAM 'id';   (superuser only)"]),
    ],

    6379: [
        (1, "redis-cli", "unauthenticated Redis",
         "Unauthenticated Redis is a classic write-primitive: SSH keys, cron, webshell.",
         ["redis-cli -h {IP} -p {PORT} info",
          "redis-cli -h {IP} -p {PORT} CONFIG GET dir",
          "redis-cli -h {IP} -p {PORT} keys '*'",
          "nmap -p {PORT} --script redis-info {IP}"]),
        (2, "note", "known write primitives (verify scope before use)",
         "Only run these against your own lab/exam targets.",
         ["# CONFIG SET dir /var/www/html ; CONFIG SET dbfilename shell.php",
          "# CONFIG SET dir /root/.ssh   ; CONFIG SET dbfilename authorized_keys"]),
    ],

    27017: [
        (2, "mongosh", "unauthenticated MongoDB",
         "No auth by default on old builds — dump collections for creds.",
         ["mongosh mongodb://{IP}:{PORT}",
          "mongo {IP}:{PORT} --eval 'db.adminCommand({listDatabases:1})'",
          "nmap -p {PORT} --script mongodb-info,mongodb-databases {IP}"]),
    ],

    11211: [
        (3, "memcached", "unauthenticated cache dump",
         "Session tokens and creds get cached in the clear.",
         ["nc -nv {IP} {PORT}   # then: stats  /  stats items",
          "memcstat --servers={IP}"]),
    ],

    9200: [
        (3, "curl", "Elasticsearch open index",
         "Open ES = full data dump, frequently with credentials in documents.",
         ["curl -s {IP}:{PORT}/_cat/indices?v",
          "curl -s {IP}:{PORT}/_search?pretty&size=20"]),
    ],

    # ── remote access ────────────────────────────────────────────────────────
    3389: [
        (2, "xfreerdp", "RDP with harvested creds",
         "The moment you get a Windows credential, RDP is the easiest full shell.",
         ["xfreerdp /v:{IP} /u:USER /p:PASS /cert:ignore /dynamic-resolution +clipboard",
          "xfreerdp /v:{IP} /u:USER /pth:NTLMHASH /cert:ignore   # pass-the-hash",
          "nmap -p {PORT} --script rdp-ntlm-info,rdp-enum-encryption {IP}"]),
        (3, "crackmapexec", "validate RDP creds without a GUI",
         "Fast check before spending time on a session.",
         ["crackmapexec rdp {IP} -u USER -p PASS"]),
    ],

    5985: [
        (1, "evil-winrm", "WinRM shell with any valid credential",
         "WinRM is the cleanest Windows shell on the exam — no payload needed.",
         ["evil-winrm -i {IP} -u USER -p PASS",
          "evil-winrm -i {IP} -u USER -H NTLMHASH",
          "crackmapexec winrm {IP} -u USER -p PASS"]),
        (2, "markpeas-win", "hand off to your Windows privesc tool",
         "Once you have the shell, enumerate for SYSTEM.",
         ["# on target:  markpeas-win.ps1   (or serve winPEAS via markserve)"]),
    ],

    5986: [
        (2, "evil-winrm", "WinRM over TLS",
         "Same as 5985 with -S.",
         ["evil-winrm -i {IP} -u USER -p PASS -S"]),
    ],

    5900: [
        (2, "vncviewer", "VNC — often no password at all",
         "An unauthenticated VNC session is an instant interactive desktop.",
         ["vncviewer {IP}:{PORT}",
          "nmap -p {PORT} --script vnc-info,realvnc-auth-bypass {IP}"]),
    ],

    # ── misc high-value ──────────────────────────────────────────────────────
    873: [
        (2, "rsync", "list and pull modules",
         "Anonymous rsync modules are a full filesystem read.",
         ["rsync --list-only rsync://{IP}:{PORT}/",
          "rsync -av rsync://{IP}:{PORT}/MODULE ./rsync-{IP}/"]),
    ],

    2375: [
        (1, "docker", "unauthenticated Docker API = root on the host",
         "Mounting / into a container is a direct root path.",
         ["docker -H tcp://{IP}:{PORT} version",
          "docker -H tcp://{IP}:{PORT} ps",
          "docker -H tcp://{IP}:{PORT} images",
          "# root path: run a container with -v /:/mnt and chroot /mnt"]),
    ],

    1099: [
        (3, "nmap", "Java RMI registry",
         "Exposed RMI registries frequently allow class loading.",
         ["nmap -p {PORT} --script rmi-dumpregistry,rmi-vuln-classloader {IP}"]),
    ],

    8009: [
        (2, "nmap", "AJP — Ghostcat (CVE-2020-1938) file read",
         "AJP on Tomcat lets you read WEB-INF/web.xml, which holds manager creds.",
         ["nmap -p {PORT} --script ajp-methods,ajp-headers {IP}",
          "searchsploit ghostcat"]),
    ],

    10000: [
        (3, "curl", "Webmin",
         "Webmin has repeated pre-auth RCEs; the version is decisive.",
         ["curl -sk https://{IP}:{PORT}/ | head -40",
          "searchsploit webmin"]),
    ],

    515: [
        (4, "note", "LPD printer service",
         "Rare, but an old lpd is a known local-root vector on some appliances.",
         ["nmap -p {PORT} -sCV {IP}"]),
    ],

    79: [
        (3, "finger", "user enumeration",
         "Ancient but decisive when present.",
         ["finger @{IP}", "finger root@{IP}",
          "nmap -p {PORT} --script finger {IP}"]),
    ],

    6000: [
        (3, "xwd", "open X11 display",
         "An unauthenticated X server lets you screenshot and keylog the desktop.",
         ["nmap -p {PORT} --script x11-access {IP}",
          "xwd -root -display {IP}:0 -out screen.xwd"]),
    ],
}

# Ports whose playbook entry is the HTTP one, keyed onto 80/443 by suggest.py.
HTTP_ALIAS_PORTS = (81, 3000, 4848, 5000, 5601, 7001, 8000, 8008, 8080, 8081,
                    8082, 8088, 8090, 8180, 8500, 8834, 8880, 8888, 8983, 9000,
                    9080, 9090, 50070)

# Advice that applies to the host as a whole, not to a single port.
HOST_LEVEL = [
    (1, "nmap", "full TCP sweep in the background",
     "The exam box's real service is very often above port 1000.",
     ["nmap -p- --min-rate 1000 -T4 -oA full-{IP} {IP}",
      "markscan scan -t {IP} --full"]),
    (2, "nmap", "top UDP ports",
     "SNMP (161), TFTP (69) and NFS-related UDP services hide entire footholds.",
     ["sudo nmap -sU --top-ports 20 -oA udp-{IP} {IP}"]),
    (3, "markserve", "have the transfer hub ready before you get a shell",
     "Fumbling file transfer mid-shell is the classic exam time sink.",
     ["markserve serve --upload",
      "markserve cheatsheet --os windows"]),
]

AD_PLAYBOOK = [
    (1, "note", "this is a Domain Controller — treat it as the AD path",
     "Kerberos + LDAP + SMB together means DC. Enumerate the domain, not the host.",
     ["echo '{IP}  {DOMAIN} dc.{DOMAIN}' | sudo tee -a /etc/hosts",
      "sudo ntpdate {IP}   # kerberos needs clock sync"]),
    (1, "kerbrute", "build a user list with no credentials",
     "Pre-auth enumeration is quiet and never locks accounts.",
     ["kerbrute userenum -d {DOMAIN} --dc {IP} "
      "/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt"]),
    (1, "impacket", "AS-REP roast the user list",
     "Free crackable hashes for any pre-auth-disabled account.",
     ["impacket-GetNPUsers {DOMAIN}/ -usersfile users.txt -dc-ip {IP} -format hashcat"]),
    (2, "ldapsearch", "anonymous LDAP dump",
     "Descriptions and group memberships, often including a password.",
     ["ldapsearch -x -H ldap://{IP} -s base namingcontexts"]),
    (2, "impacket", "kerberoast once any credential works",
     "Service accounts are the standard path to a privileged credential.",
     ["impacket-GetUserSPNs {DOMAIN}/USER:PASS -dc-ip {IP} -request"]),
    (2, "bloodhound", "map to Domain Admin",
     "Do this the moment you have one working domain credential.",
     ["bloodhound-python -d {DOMAIN} -u USER -p PASS -ns {IP} -c All --zip"]),
    (3, "impacket", "post-compromise: dump the domain",
     "Only after you have DA or the right delegated rights.",
     ["impacket-secretsdump {DOMAIN}/USER:PASS@{IP}",
      "impacket-secretsdump -just-dc {DOMAIN}/USER:PASS@{IP}"]),
]
