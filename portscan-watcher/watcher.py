import re
import sys
import time
import syslog

LOGFILE = "/var/log/snort/portscan.log"


def tail_lines(path, from_start=False):
    with open(path, "r") as f:
        if not from_start:
            f.seek(0, 2)  # jump to end of file
        while True:
            line = f.readline()
            if not line:
                if from_start:
                    return
                time.sleep(0.5)
                continue
            yield line


def main():
    from_start = "--from-start" in sys.argv

    syslog.openlog(ident="portscan-monitor", facility=syslog.LOG_LOCAL0)

    block = {}
    for raw_line in tail_lines(LOGFILE, from_start=from_start):
        line = raw_line.strip()

        if not line:
            if block.get("type") == "TCP Portscan":
                msg = (
                    f"PORTSCAN_DETECTED srcip={block.get('srcip')} "
                    f"dstip={block.get('dstip')} "
                    f"connections={block.get('connections')} "
                    f"port_count={block.get('port_count')}"
                )
                syslog.syslog(syslog.LOG_WARNING, msg)
                print("ALERTED:", msg)
            block = {}
            continue

        m = re.match(r"^(\S+) -> (\S+) \(portscan\) (.+)$", line)
        if m:
            block["srcip"] = m.group(1).split(":")[0]
            block["dstip"] = m.group(2).split(":")[0]
            block["type"] = m.group(3).strip()
            continue

        if line.startswith("Connection Count:"):
            block["connections"] = line.split(":", 1)[1].strip()
        elif line.startswith("Port/Proto Count:"):
            block["port_count"] = line.split(":", 1)[1].strip()


if __name__ == "__main__":
    main()
