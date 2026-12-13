import concurrent.futures
import csv
import os
import re
import time
from datetime import datetime, timezone
from netmiko import ConnectHandler
import yaml

CSV_COLUMNS = [
    "timestamp",
    "cycle",
    "device",
    "code",
    "item",
    "expected",
    "actual",
    "status",
    "action",
]


def load_yaml(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def check_hostname(conn, device_name, xyz):
    expected = f"{device_name}" if device_name.endswith(f"-{xyz}") else f"{device_name}-{xyz}"
    prompt = conn.find_prompt().strip()
    match = re.match(r"^([A-Za-z0-9_-]+)[>#]$", prompt)
    actual = match.group(1) if match else prompt
    status = "COMPLIANT" if actual == expected else "DRIFT"
    if status == "DRIFT":
        actual = f"renamed to {actual}"
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status,
    }


def check_syslog(running_cfg, nac_ip):
    expected = f"logging host {nac_ip}"
    found = expected in running_cfg
    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": expected if found else "missing",
        "status": "COMPLIANT" if found else "DRIFT",
    }


def check_loopback(running_cfg, policy, xyz):
    lb_name = policy.get("loopback_name", f"Loopback{xyz}")
    expected_ip = policy.get("loopback_ip", "")
    expected_desc = policy.get("loopback_desc", "")

    pattern = rf"^interface {re.escape(lb_name)}\r?\n(.*?)(?=^interface |\Z)"
    m = re.search(pattern, running_cfg, flags=re.MULTILINE | re.DOTALL)
    if not m:
        return {
            "code": "GS-03",
            "item": lb_name,
            "expected": f"{expected_ip} ({expected_desc})",
            "actual": "missing",
            "status": "DRIFT",
        }

    block = m.group(1)
    if re.search(r"^\s*shutdown\s*$", block, flags=re.MULTILINE):
        return {
            "code": "GS-03",
            "item": lb_name,
            "expected": f"{expected_ip} ({expected_desc})",
            "actual": "shutdown",
            "status": "DRIFT",
        }

    ip_match = re.search(r"^\s*ip address (\S+)", block, flags=re.MULTILINE)
    desc_match = re.search(r"^\s*description (.+?)\r?$", block, flags=re.MULTILINE)
    actual_ip = ip_match.group(1) if ip_match else "missing"
    actual_desc = desc_match.group(1).strip() if desc_match else "missing"

    ok = (actual_ip == expected_ip) and (actual_desc == expected_desc)
    actual_summary = "up" if ok else f"ip={actual_ip}, desc={actual_desc}"
    return {
        "code": "GS-03",
        "item": lb_name,
        "expected": f"{expected_ip} ({expected_desc})",
        "actual": actual_summary,
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def check_vlan(running_cfg, vlan_brief, policy, xyz):
    vlan_id = str(policy.get("vlan_id", ""))
    expected_name = f"GUARDIAN_{xyz}"

    cfg_match = re.search(
        rf"^vlan {re.escape(vlan_id)}\r?\n(.*?)(?=^vlan |\Z)",
        running_cfg,
        flags=re.MULTILINE | re.DOTALL,
    )
    actual_name = "missing"
    if cfg_match:
        name_m = re.search(r"^\s*name (\S+)", cfg_match.group(1), flags=re.MULTILINE)
        if name_m:
            actual_name = name_m.group(1).strip()

    brief_match = re.search(
        rf"^\s*{re.escape(vlan_id)}\s+(\S+)\s+(active|act/lshut|suspend|shutdown)",
        vlan_brief,
        flags=re.MULTILINE,
    )
    if brief_match:
        actual_name = brief_match.group(1).strip()
        state = brief_match.group(2).strip()
        if state != "active":
            actual_name = state

    ok = (actual_name == expected_name)
    return {
        "code": "GS-04",
        "item": f"VLAN {vlan_id}",
        "expected": expected_name,
        "actual": actual_name,
        "status": "COMPLIANT" if ok else "DRIFT",
    }


def poll_device(dev, policy, xyz, nac_ip):
    name = dev["name"]
    role = dev.get("role", "switch")
    conn_params = {
        "device_type": dev.get("device_type", "cisco_ios"),
        "host": dev["ip"],
        "username": dev["username"],
        "password": dev["password"],
        "secret": dev.get("secret", dev["password"]),
    }

    try:
        with ConnectHandler(**conn_params) as conn:
            if conn_params["secret"]:
                conn.enable()

            h_res = check_hostname(conn, name, xyz)
            running_cfg = conn.send_command("show running-config")
            s_res = check_syslog(running_cfg, nac_ip)

            if role == "router":
                r_res = check_loopback(running_cfg, policy, xyz)
            else:
                vlan_brief = conn.send_command("show vlan brief")
                r_res = check_vlan(running_cfg, vlan_brief, policy, xyz)

            checks = [h_res, s_res, r_res]
            overall = "DRIFT" if any(c["status"] != "COMPLIANT" for c in checks) else "OK"
            return {"device": name, "overall": overall, "checks": checks}
    except Exception as exc:
        return {
            "device": name,
            "overall": "UNREACHABLE",
            "checks": [
                {
                    "code": "GS-00",
                    "item": "ssh_session",
                    "expected": "reachable",
                    "actual": str(exc).splitlines()[0] if str(exc) else "unreachable",
                    "status": "UNREACHABLE",
                }
            ],
        }


def poll_all(devices, policy, xyz, nac_ip):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(devices) or 1) as executor:
        futures = [executor.submit(poll_device, d, policy, xyz, nac_ip) for d in devices]
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())
    return results


def main():
    policy = load_yaml("desired_state.yaml")
    inv = load_yaml("inventory.yaml")

    xyz = str(policy.get("xyz", "030"))
    nac_ip = str(policy.get("nac_ip", ""))
    poll_interval = int(policy.get("poll_interval", 15))
    devices = inv.get("devices", [])
    log_path = f"monitoring_log_{xyz}.csv"

    with open(log_path, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(CSV_COLUMNS)

    print(f"[GUARDIAN-{xyz}] monitoring {len(devices)} devices every {poll_interval}s")
    cycle = 0

    try:
        while True:
            cycle += 1
            t_start = time.time()
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{ts}] === cycle {cycle} ===")

            dev_results = poll_all(devices, policy, xyz, nac_ip)
            elapsed = time.time() - t_start

            rows_to_write = []
            for res in dev_results:
                dname = res["device"]
                for chk in res["checks"]:
                    tag = "OK" if chk["status"] == "COMPLIANT" else chk["status"]
                    print(f"  [{tag}] {dname} {chk['code']} {chk['item']}: {chk['actual']}")
                    rows_to_write.append([
                        ts,
                        cycle,
                        dname,
                        chk["code"],
                        chk["item"],
                        chk["expected"],
                        chk["actual"],
                        chk["status"],
                        "NONE",
                    ])

            with open(log_path, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerows(rows_to_write)
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")
            time.sleep(max(0.0, poll_interval - elapsed))
    except KeyboardInterrupt:
        print("\nStopped by user.")


if __name__ == "__main__":

    main()
