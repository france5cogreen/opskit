# **rcmd**

Simple tool for parallel remote command execution over SSH

A lightweight multi-threaded Bash script designed for network administrators to run arbitrary commands across a fleet of hosts simultaneously and collect the output into a structured CSV file.

This tool focuses on reliability: it validates inputs before execution, handles legacy SSH negotiation options for older devices, normalises output for safe CSV encoding, and classifies connection failures into human-readable error categories.

## **Key Features**

* **Parallel Execution:** Uses `xargs -P` to query multiple hosts concurrently, drastically reducing execution time for large inventories.
* **CSV Output:** Results are saved to a tidy CSV (separator is configurable) with one row per host, ready to import into Excel, LibreOffice Calc, or any data pipeline.
* **Smart Error Classification:** Connection failures are automatically categorised (`AUTH_FAILED`, `TIMEOUT`, `NO_ROUTE`, `REFUSED`, etc.) instead of being dumped as raw SSH stderr.
* **Legacy Device Support:** Ships with extra SSH negotiation options (`ssh-rsa`, `diffie-hellman-group14-sha1`) to handle older firmware that rejects modern defaults.
* **Nagios-Compatible Exit Codes:** Returns `OK / WARNING / ERROR / UNKNOWN` codes so the script can be wired into monitoring pipelines in the future.
* **Configurable Workers:** Set the number of parallel threads to match your network and host count (default: 20).

## **Prerequisites**

* Bash 4.0+
* `sshpass`, `openssh-client`, `xargs` (GNU coreutils)

Install dependencies on Debian/Ubuntu:

```bash
apt install sshpass openssh-client
```

## **Usage**

First, create a text file (e.g. `hosts.txt`) containing the IP addresses or hostnames of your target devices, one per line. You can use `#` to comment out lines.

### **Example 1. Default — run `uptime` on all hosts**

```bash
./rcmd.sh --file hosts.txt --user admin
```

The script will prompt for the SSH password, then connect to each host and collect the `uptime` output into `uptime_output.csv`.

### **Example 2. Custom command**

```bash
./rcmd.sh --file hosts.txt --user admin --command "show version" --output results.csv
```

### **Example 3. Higher parallelism with a semicolon-separated CSV**

```bash
./rcmd.sh --file hosts.txt --user admin --command "df -h" --jobs 40 --sep ";"
```

## **Argument Description**

* `--file FILE` : *(Required)* Path to the text file containing target IP addresses or hostnames.
* `--user USER` : *(Required)* SSH username to use for all connections.
* `--command CMD` : Remote command to execute on each host. (Default: `uptime`)
* `--jobs N` : Number of parallel SSH connections. (Default: `20`)
* `--output FILE` : Output CSV filename. (Default: `<COMMAND>_output.csv`)
* `--sep S` : CSV field separator. (Default: `,`)
* `--version` : Print script version and exit.
* `--help` : Print usage information and exit.

## **Output Format**

The output CSV always starts with a header row matching the separator and command chosen:

```
IP,uptime
192.168.1.1," up 3 days,  2:14,  load average: 0.01, 0.05, 0.01"
192.168.1.2,"ERROR: TIMEOUT"
192.168.1.3,"ERROR: AUTH_FAILED"
```

## **⚠️ Security Disclaimer**

This script accepts a single SSH password for all target hosts. The password is held in a shell variable for the duration of execution and passed via `sshpass`. Use it only on trusted, isolated management networks. Avoid running it on hosts where process listings are visible to untrusted users (`ps aux`).

## **Known Limitations & Roadmap**

- **Single credential set:** All hosts in the list share the same username and password. Per-host credential files are not yet supported.
- **Password auth only:** Public-key authentication is not currently supported via CLI flag.
- **No output streaming:** Results are written to the CSV only after all parallel jobs finish; there is no live progress indicator.
- [ ] `--key FILE` flag to use an SSH identity file instead of a password
- [ ] Per-host credential support via an extended input file format
- [ ] Live progress bar (e.g. via `pv` or a counter written to stderr)
- [ ] `--timeout` flag to override the default `ConnectTimeout` of 6 seconds
- [ ] `--dry-run` mode to validate the host list and SSH reachability without running the command
- [ ] JSON output format alongside CSV
- [ ] Integration with Rundeck or Ansible inventory sources
