# Metasploitable 2 Vulnerability Scan: Nmap + Wireshark

A hands-on lab where I scanned an intentionally vulnerable virtual machine, captured the network traffic, and wrote up the risks and fixes.

> **Scope and ethics:** everything here was done in an isolated VirtualBox **Host-Only** network on machines I own. Metasploitable 2 is deliberately insecure and must never be exposed to the internet or an untrusted network.

## Lab setup

| Role | Machine | IP address |
|---|---|---|
| Attacker | Kali Linux (VirtualBox) | 192.168.56.102 |
| Target | Metasploitable 2 (VirtualBox) | 192.168.56.101 |

Both VMs use a Host-Only adapter on the same network. Connectivity was confirmed with `ping`.

![Lab setup](screenshots/01-lab-setup.png)
![Kali IP](screenshots/02-kali-ip.png)
![Target IP](screenshots/03-metasploitable-ip.png)
![Ping test](screenshots/04-ping.png)

## Tools used

- **Nmap 7.99**: port and service/version scanning
- **Wireshark**: packet capture and analysis
- **ftp / telnet** clients: to generate legacy-protocol traffic

## Step 1: Nmap scan

```bash
sudo nmap -sV -O 192.168.56.101 -oN nmap-scan.txt
```

`-sV` detects service versions, `-O` guesses the operating system, and `-oN` saves the output. The scan found **23 open TCP ports** (977 closed) in about 15 seconds. Full output: [nmap-scan.txt](nmap-scan.txt).

![Nmap results](screenshots/05-nmap-results.png)

### Findings

| Port | Service / version | Risk | Severity |
|---|---|---|---|
| 21 | vsftpd 2.3.4 (FTP) | This exact version shipped with a backdoor (CVE-2011-2523). Anonymous login also worked. Credentials sent in plaintext. | High |
| 22 | OpenSSH 4.7p1 | Very old version with known weaknesses. | Medium |
| 23 | Linux telnetd | Plaintext remote login; passwords visible on the network. | High |
| 25 | Postfix smtpd | Outdated mail service; possible user enumeration and relay abuse. | Medium |
| 53 | ISC BIND 9.4.2 | Very outdated DNS server with many known vulnerabilities. | Medium |
| 80 | Apache 2.2.8 (DAV/2) | Outdated web server hosting deliberately vulnerable apps (DVWA, Mutillidae): SQL injection, XSS, file inclusion. | High |
| 111, 2049 | rpcbind, NFS | Exposed RPC and file sharing can leak or allow mounting of shares. | Medium |
| 139, 445 | Samba smbd 3.x | Old Samba releases have known remote code execution flaws (for example CVE-2007-2447 on the 3.0.x line). | High |
| 512, 513, 514 | rexec, rlogin, rsh | Legacy "r-services" with weak, trust-based authentication and no encryption. | High |
| 1099 | Java RMI registry | Insecure default configuration can allow remote code execution. | High |
| 1524 | "bindshell" | A root shell listening with **no authentication**. | Critical |
| 2121 | ProFTPD 1.3.1 | Outdated FTP server. | Medium |
| 3306 | MySQL 5.0.51a | Database exposed to the network; weak or default credentials possible. | High |
| 5432 | PostgreSQL 8.3.x | Database exposed to the network; weak credentials possible. | Medium |
| 5900 | VNC (protocol 3.3) | Remote desktop with weak password protection. | High |
| 6000 | X11 | Remote display service (access was denied). | Low |
| 6667 | UnrealIRCd | The default Metasploitable image runs a build with a known backdoor (CVE-2010-2075). | High |
| 8009, 8180 | Apache Jserv (AJP), Tomcat | Outdated application server; management interface exposed. | Medium |

> Severity ratings are my own judgment for a lab like this. Version-specific CVEs are the ones documented for Metasploitable 2; Nmap does not confirm that a backdoor is exploitable.

## Step 2: Wireshark capture

I started a capture on `eth0` **before** scanning, then ran the Nmap scan, an anonymous FTP login, a Telnet login, and browsed the web pages on the target. The capture is saved as [capture.pcapng](capture.pcapng) (about 3,250 packets, mostly TCP).

### Port scan (SYN) traffic

Filter: `tcp.flags.syn==1 && tcp.flags.ack==0`

This shows a long run of SYN packets from 192.168.56.102 to many different ports on 192.168.56.101 in a fraction of a second. That pattern, one source hitting many ports quickly, is what a SYN port scan looks like and what an IDS would flag.

![SYN scan in Wireshark](screenshots/06-wireshark-syn-scan.png)

### FTP: anonymous login

The target banner reads `vsFTPd 2.3.4`, and an anonymous login succeeded (`230 Login successful`). In the capture, the `USER` and `PASS` commands appear in plain text.

![FTP login](screenshots/07-ftp-anonymous-login.png)

### Telnet: plaintext session

I first mistyped the username (login failed), then logged in with the default Metasploitable credentials. Everything in a Telnet session, including usernames and passwords, travels unencrypted, so anyone on the network could read it with Wireshark (Follow → TCP Stream).

![Telnet login](screenshots/08-telnet-login.png)

### HTTP

Web requests to port 80 are visible in clear text, so anything sent through a login form on these pages could be read by an eavesdropper.

## Threat summary

| Threat | Evidence | Impact |
|---|---|---|
| Port scanning / reconnaissance | Burst of SYN packets across many ports | Attacker maps every exposed service |
| Weak FTP authentication | Anonymous login accepted on vsftpd 2.3.4 | Unauthorized file access; known backdoor |
| Telnet and r-services | Ports 23, 512-514 open | Credential theft and session hijacking |
| Unauthenticated root shell | Port 1524 open | Immediate full system compromise |
| Outdated services | Old Samba, Apache, BIND, MySQL, etc. | Remote code execution via known exploits |
| Unencrypted web traffic | HTTP on port 80 | Data interception, plus SQLi/XSS in the web apps |

## Mitigations

1. **Disable unused services.** Telnet, rsh/rlogin/rexec, the bindshell, and old database ports should not be running.
2. **Replace plaintext protocols:** SSH instead of Telnet, SFTP/FTPS instead of FTP, HTTPS instead of HTTP.
3. **Disable anonymous FTP** and upgrade vsftpd, ProFTPD, UnrealIRCd, and Samba to supported versions.
4. **Patch and update** the operating system and every exposed service.
5. **Use a firewall** to allow only the ports that are needed, and bind databases (MySQL, PostgreSQL) to localhost.
6. **Use strong, unique passwords** and change all default credentials.
7. **Secure web apps** with input validation, parameterized queries, output encoding, and a WAF.
8. **Monitor and detect:** run an IDS/IPS (such as Snort or Suricata) and alert on port-scan patterns.
9. **Scan regularly** with Nmap or a vulnerability scanner and review the results.

## What I learned

- How to set up an isolated lab with Kali and a vulnerable target.
- How to read Nmap service and version output and connect it to real risks.
- How a SYN scan looks in Wireshark, and why plaintext protocols (FTP, Telnet, HTTP) are dangerous.
- How to turn raw findings into a prioritized report with fixes.

## Next steps

- Run a vulnerability scanner (Nessus Essentials or OpenVAS) against the same target and compare results.
- Rescan after disabling services, to show the attack surface shrinking.
- Try the web apps (DVWA) to practice finding SQL injection and XSS safely.

## Files

| File | Description |
|---|---|
| `nmap-scan.txt` | Full Nmap output |
| `capture.pcapng` | Wireshark capture from the lab |
| `screenshots/` | Evidence screenshots |
