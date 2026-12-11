# Port Check

A command-line tool that checks which TCP ports on a computer respond, distinguishes open, closed and filtered ports, reads service banners, and saves scan results to a log file.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

## Screenshots

**Scan log**

![Port scan log](screenshot.png)

**Automated checks**

![All checks passing](screenshot-checks.png)

## What it does

- Accepts individual ports and ranges such as `22,80,8000-8010`, and identifies invalid input.
- Identifies whether the target is this computer, the local network or the internet.
- Requires permission confirmation before scanning internet addresses.
- Scans multiple ports concurrently, with a timeout for each connection.
- Distinguishes open, closed and filtered ports, and reports other network errors.
- Reads service banners from open ports and safely formats them for display.
- Saves a log containing the timestamp, target, settings, summary and port results.

## Run it

1. Install Python 3.10 or newer.
2. Start the practice services:

   `python practice_server.py`

   Leave this terminal open.

3. Open a second terminal and run:

   `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`

4. Run the automated checks:

   `python check.py`

## Scan log

The sample practice scan is available here: [scan-log.txt](scan-log.txt).

It shows 5 open ports and 6 closed ports.

## How I tested it

- Ran `python check.py` and passed all 16 checks.
- Scanned the local practice services and verified that 5 ports were open and 6 were closed.
- Stopped the practice services and checked that all 11 ports were reported closed.
- Tested timeout behaviour, single-worker scanning and default concurrent scanning.
- Tested invalid port names, invalid ranges and an invalid hostname.
- Verified that the program refuses to scan an internet address without permission.

## Use it responsibly

I use this tool only on my own computer or on systems I have written permission to test. The program includes a permission safeguard for internet addresses. The practice services listen on `127.0.0.1` only.

## What this project taught me

This project helped me understand TCP port checking, socket connections, service banners and concurrent programming in Python. Implementing and testing the scanner helped me understand how different connection states are identified and how errors should be handled. I also learned the importance of testing locally and using security tools responsibly.