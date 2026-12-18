import concurrent.futures
import csv
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from netmiko import ConnectHandler
import yaml

PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
DESIRED_STATE_FILE = "desired_state.yaml"
MAX_HEAL_ATTEMPTS = 3
ANSIBLE_TIMEOUT = 120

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


def check_hostname(conn, expected_hostname, xyz):
    output = conn.send_command("show running-config | include ^hostname ")
    match = re.search(r"^\s*hostname\s+(\S+)", output, flags=re.MULTILINE)
    actual = match.group(1).strip() if match else "missing"
    ok = actual == expected_hostname
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected_hostname,
        "actual": actual,
        "status": "COMPLIANT" if ok else "DRIFT",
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
    lb_cfg = (policy.get("router_policy") or {}).get("loopback") or {}
    lb_name = policy.get("loopback_name") or lb_cfg.get("name") or f"Loopback{xyz}"
    expected_ip = policy.get("loopback_ip") or lb_cfg.get("ip") or ""
    expected_desc = policy.get("loopback_desc") or lb_cfg.get("description") or ""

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
    vlan_cfg = (policy.get("switch_policy") or {}).get("critical_vlan") or {}
    vlan_id = str(policy.get("vlan_id") or vlan_cfg.get("id") or "")
    expected_name = vlan_cfg.get("name") or f"GUARDIAN_{xyz}"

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

    ok = actual_name == expected_name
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
        "host": dev.get("host") or dev.get("ip"),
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


def extract_devices_from_inventory(inv):
    if isinstance(inv, dict) and isinstance(inv.get("devices"), list):
        return inv["devices"]
    try:
        cisco_grp = inv["all"]["children"]["cisco_devices"]
    except (KeyError, TypeError):
        return []
    hosts = cisco_grp.get("hosts") or {}
    gvars = cisco_grp.get("vars") or {}
    user = gvars.get("ansible_user", "delya")
    pwd = gvars.get("ansible_password", "cisco")
    secret = gvars.get("ansible_become_pass", pwd)
    devices = []
    for name, hvars in hosts.items():
        hvars = hvars or {}
        ip = hvars.get("ansible_host") or hvars.get("host") or hvars.get("ip", "")
        role = hvars.get("role") or ("router" if str(name).lower().startswith("r") else "switch")
        devices.append({
            "name": name,
            "host": ip,
            "ip": ip,
            "username": hvars.get("ansible_user", user),
            "password": hvars.get("ansible_password", pwd),
            "secret": hvars.get("ansible_become_pass", secret),
            "role": role,
            "device_type": "cisco_ios",
        })
    return devices


def parse_play_recap(stdout_text):
    recap_lines = []
    in_recap = False
    for line in stdout_text.splitlines():
        if "PLAY RECAP" in line:
            in_recap = True
            recap_lines.append(line.strip())
            continue
        if in_recap:
            if not line.strip():
                break
            recap_lines.append(line.rstrip())
    return "\n".join(recap_lines)


def run_ansible(hosts, playbook=PLAYBOOK, inventory=INVENTORY_FILE, timeout=ANSIBLE_TIMEOUT):
    limit_str = ",".join(hosts)
    cmd = ["ansible-playbook", "-i", inventory, playbook, "--limit", limit_str]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        recap = parse_play_recap(proc.stdout)
        return {
            "cmd": " ".join(cmd),
            "returncode": proc.returncode,
            "recap": recap if recap else combined[-600:],
            "output": combined,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "cmd": " ".join(cmd),
            "returncode": 124,
            "recap": f"TIMEOUT after {timeout}s",
            "output": str(exc),
        }


def write_report(report_path, xyz, incidents, escalations):
    lines = [
        f"# Guardian Incident Report — {xyz}",
        "",
        f"Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Incidents",
        "",
    ]
    if not incidents:
        lines.append("No incidents recorded.")
    else:
        for inc in incidents:
            lines.append(f"### Incident #{inc['id']} — {inc['device']}")
            lines.append(f"- Opened cycle: {inc['opened_cycle']} ({inc['opened_at']})")
            lines.append(f"- Status: {inc['state']}")
            lines.append(f"- Heal attempts: {inc['attempts']}/{MAX_HEAL_ATTEMPTS}")
            lines.append(f"- Drifts detected: {', '.join(inc['drifts'])}")
            if inc.get("ansible_cmds"):
                lines.append(f"- Ansible command: `{inc['ansible_cmds'][-1]}`")
            if inc.get("last_recap"):
                lines.append("```text")
                lines.append(inc["last_recap"])
                lines.append("```")
            if inc.get("closed_cycle") is not None:
                lines.append(
                    f"- Closed cycle: {inc['closed_cycle']} (VERIFIED_RECOVERED, "
                    f"time to recover: {inc['ttr_seconds']:.1f}s)"
                )
            lines.append("")

    if escalations:
        lines.append("## Escalation")
        lines.append("")
        for esc in escalations:
            lines.append(f"- {esc}")
        lines.append("")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    policy = load_yaml(DESIRED_STATE_FILE)
    inv = load_yaml(INVENTORY_FILE)

    guard_cfg = policy.get("guardian") or {}
    xyz = str(policy.get("xyz") or policy.get("npm_xyz") or "030")
    nac_ip = str(policy.get("nac_ip") or policy.get("syslog_server") or "")
    poll_interval = int(policy.get("poll_interval") or guard_cfg.get("poll_interval") or 15)
    max_attempts = int(guard_cfg.get("max_heal_attempts") or MAX_HEAL_ATTEMPTS)
    devices = extract_devices_from_inventory(inv)

    log_path = f"monitoring_log_{xyz}.csv"
    report_path = f"incident_report_{xyz}.md"

    with open(log_path, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(CSV_COLUMNS)

    incidents_by_dev = {}
    all_incidents = []
    escalations = []
    next_incident_id = 1
    cycle = 0

    print(f"[GUARDIAN-{xyz}] monitoring {len(devices)} devices every {poll_interval}s")

    while True:
        cycle += 1
        start_ts = time.time()
        now_dt = datetime.now()
        now_iso = datetime.now(timezone.utc).isoformat()
        ts_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{ts_str}] === cycle {cycle} ===")

        results = poll_all(devices, policy, xyz, nac_ip)
        drifted_devs = []
        csv_rows_to_write = []

        for res in results:
            dev_name = res["device"]
            overall = res["overall"]
            dev_drifts = [c for c in res["checks"] if c["status"] == "DRIFT"]

            if overall == "UNREACHABLE":
                # Task 4 #3: Never call Ansible for an UNREACHABLE device
                for chk in res["checks"]:
                    print(f"[UNREACHABLE] {dev_name:10s} {chk['code']} {chk['item']} ({chk['actual']})")
                    csv_rows_to_write.append([
                        now_iso, cycle, dev_name, chk["code"], chk["item"],
                        chk["expected"], chk["actual"], "UNREACHABLE", "none",
                    ])
                continue

            if dev_drifts:
                drifted_devs.append(dev_name)
                inc = incidents_by_dev.get(dev_name)
                if inc is None or inc["state"] == "CLOSED":
                    inc = {
                        "id": next_incident_id,
                        "device": dev_name,
                        "opened_cycle": cycle,
                        "opened_ts": start_ts,
                        "opened_at": ts_str,
                        "state": "OPEN",
                        "attempts": 0,
                        "escalated_reported": False,
                        "drifts": [],
                        "ansible_cmds": [],
                        "last_recap": "",
                        "closed_cycle": None,
                        "ttr_seconds": None,
                    }
                    next_incident_id += 1
                    incidents_by_dev[dev_name] = inc
                    all_incidents.append(inc)

                for chk in res["checks"]:
                    chk_ok = chk["status"] == "COMPLIANT"
                    tag = "[OK]" if chk_ok else "[DRIFT]"
                    desc_txt = "" if chk_ok else f": expected {chk['expected']}, actual {chk['actual']}"
                    print(f"{tag:8s} {dev_name:10s} {chk['code']} {chk['item']}{desc_txt}")
                    drift_label = f"{chk['code']} {chk['item']}"
                    if not chk_ok and drift_label not in inc["drifts"]:
                        inc["drifts"].append(drift_label)
                    csv_rows_to_write.append([
                        now_iso, cycle, dev_name, chk["code"], chk["item"],
                        chk["expected"], chk["actual"], chk["status"],
                        "none" if chk_ok else "DRIFT",
                    ])
            else:
                for chk in res["checks"]:
                    print(f"[OK]     {dev_name:10s} {chk['code']} {chk['item']}")
                    csv_rows_to_write.append([
                        now_iso, cycle, dev_name, chk["code"], chk["item"],
                        chk["expected"], chk["actual"], "COMPLIANT", "none",
                    ])

                inc = incidents_by_dev.get(dev_name)
                if inc and inc["state"] in ("OPEN", "ESCALATED"):
                    ttr = time.time() - inc["opened_ts"]
                    inc["state"] = "CLOSED"
                    inc["closed_cycle"] = cycle
                    inc["ttr_seconds"] = ttr
                    print(f"[RECOVERED] incident #{inc['id']} ({dev_name}) closed, time to recover {ttr:.1f}s")
                    csv_rows_to_write.append([
                        now_iso, cycle, dev_name, "GS-RECOVER", "incident",
                        f"incident #{inc['id']} compliant", "compliant",
                        "VERIFIED_RECOVERED", "none",
                    ])

        # Decide heal vs escalate for drifted reachable devices
        heal_targets = []
        for dev_name in drifted_devs:
            inc = incidents_by_dev[dev_name]
            if inc["attempts"] < max_attempts:
                heal_targets.append(dev_name)
            else:
                print(f"[ESCALATE] {dev_name}: auto-heal limit ({max_attempts}) reached, waiting for a human")
                if not inc["escalated_reported"]:
                    inc["state"] = "ESCALATED"
                    inc["escalated_reported"] = True
                    esc_msg = (
                        f"Escalation ({ts_str}): Incident #{inc['id']} on {dev_name} "
                        f"still drifting after {max_attempts} remediation attempts "
                        f"({', '.join(inc['drifts'])})."
                    )
                    escalations.append(esc_msg)
                for row in csv_rows_to_write:
                    if row[2] == dev_name and row[7] == "DRIFT":
                        row[8] = "ESCALATE"

        if heal_targets:
            # All targets share attempt count or per-device attempt tracking
            attempt_num = min(incidents_by_dev[d]["attempts"] for d in heal_targets) + 1
            limit_arg = ",".join(heal_targets)
            print(f"[AUTO-HEAL] attempt {attempt_num}/{max_attempts}: {PLAYBOOK} --limit {limit_arg}")
            ans_res = run_ansible(heal_targets, playbook=PLAYBOOK)
            for d in heal_targets:
                incidents_by_dev[d]["attempts"] += 1
                incidents_by_dev[d]["ansible_cmds"].append(ans_res["cmd"])
                incidents_by_dev[d]["last_recap"] = ans_res["recap"]
            if ans_res["recap"]:
                print(ans_res["recap"])
            for row in csv_rows_to_write:
                if row[2] in heal_targets and row[7] == "DRIFT":
                    row[8] = "TRIGGER_ANSIBLE"

        with open(log_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerows(csv_rows_to_write)

        write_report(report_path, xyz, all_incidents, escalations)

        elapsed = time.time() - start_ts
        print(f"polled {len(devices)} devices in {elapsed:.1f}s")
        sleep_for = max(0.0, poll_interval - elapsed)
        if sleep_for > 0:
            time.sleep(sleep_for)


if __name__ == "__main__":
    main()
