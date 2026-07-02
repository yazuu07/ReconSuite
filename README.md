## Overview 

A URL reconnaissance detector to check vulnerabilities of a website. The tools are combination of all reconnaissance tools FFUF, WPScan, OSINT Search, and DNS Enumeration

## Offers

**URL Input** - input url to identify what the target is
**Recon Mode** - it has GHOST/PASSIVE/SILENT/NORMAL/AGGRESSIVE/FULLAUTO for recommended use, click on NORMAL
**WPScan** - Scans WordPress Websites only on what versions or informations are open.
**FFUF** - brute-force discovery that enumerates each and every keyword and checks if the web has it.
**OSINT** - checks if the site is available on Shodan/crt.sh
**DNS Enumeration** enumerates information on the target DNS
**Runtime Log** - users can check what is happening on their tool

## Setup

1. Copy the repository
```bash
git clone https://github.com/yazuu07/ReconSuite.git
cd ReconSuite
```
2. Follow the requirements

```bash
pip install -r requirements.txt
```

3. Run in python