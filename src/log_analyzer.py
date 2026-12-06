import re
from collections import Counter
from datetime import datetime, timedelta


def analyze_logs(file_path):

    logs = read_logs(file_path)

    failed_attempts_ip_targets = count_failed_attempts(logs)
    timestamp_ip_targets = analyze_attempted_timestamp(logs)
    target_logs_users = count_different_users_attempts(logs)
    target_logs_root = find_root_attempts(logs)

    alerts = determine_ip_alert_levels(
        target_logs_root,
        target_logs_users,
        timestamp_ip_targets,
        failed_attempts_ip_targets
    )

    return alerts


def read_logs(file_path):

    events = []

    with open(file_path, "r") as file:
        logs = file.readlines()

    for log in logs:
        event = parse_log(log)


        if event is not None:
            events.append(event)

    return events


#Recolhe as informações necessárias de um log e insere num dicionário
def parse_log(log):

    status = re.search(r"Failed password|Accepted password", log)
    timestamp = re.search(r"\d{4} [A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2}", log)
    ip = re.search(r"\d+\.\d+\.\d+\.\d+", log)
    user = re.search(r"password for (\w+)", log)

    if status is None or ip is None or user is None or timestamp is None:
        return None

    event = {
        "timestamp": timestamp.group(),
        "ip": ip.group(),
        "user": user.group(1),
        "status": status.group().split()[0].lower()
    }
    return event


#Recebe uma lista de dicionários e retorna o número de vezes de um ip com status rejected
def count_failed_attempts(logs):
    failed_attempts = []
    
    for log in logs:
        if log["status"] == "failed":
            failed_attempts.append(log["ip"])

    failed_attempts_counter = Counter(failed_attempts)

    return failed_attempts_counter


#Recebe uma lista de dicionários e retorna um dicionário com ips e número de tentativas superior a 15/60 segundos
def analyze_attempted_timestamp(logs):

    timestamps_by_ip = {}

    for log in logs:
        if log["status"] == "failed":
            ip = log["ip"]
            timestamp = log["timestamp"]

            if ip not in timestamps_by_ip:
                timestamps_by_ip[ip] = []

            timestamps_by_ip[ip].append(timestamp)


    target_ips = []

    for ip in timestamps_by_ip:
        timestamps = timestamps_by_ip[ip]
        timestamps.sort(key=lambda t: datetime.strptime(t, "%Y %b %d %H:%M:%S"))

        attempts = 0
        start_pointer = 0
        end_pointer = 0

        #Sliding window
        while end_pointer < len(timestamps):
            first_timestamp = datetime.strptime(timestamps[start_pointer], "%Y %b %d %H:%M:%S")
            current_timestamp = datetime.strptime(timestamps[end_pointer], "%Y %b %d %H:%M:%S")

            limit = first_timestamp + timedelta(minutes=1)

            if current_timestamp <= limit:
                attempts += 1
                end_pointer += 1
                if attempts >= 15:
                    target_ips.append(ip)
                    break
            else:
                start_pointer += 1
                attempts -= 1

    return target_ips


#Recebe uma lista de dicionários e retorna um dicionário com ips que tentaram 2+ users diferentes e ips que tentaram root
def count_different_users_attempts(logs):

    users_by_ip = {}

    for log in logs:
        ip = log["ip"]
        user = log["user"]
        status = log["status"]

        if status == "failed":
            if ip not in users_by_ip:
                users_by_ip[ip] = []

            if user not in users_by_ip[ip]:
                users_by_ip[ip].append(user)

    target_ips = []
    
    for ip in users_by_ip:
        if len(users_by_ip[ip]) >= 3:
            target_ips.append({
            "ip": ip,
            "users": users_by_ip[ip]
        })

    return target_ips


#Retorna os ips que tentaram/conseguiram entrar com root
def find_root_attempts(logs):
    target_ips = {}

    for log in logs:
        ip = log["ip"]
        user = log["user"]
        status = log["status"]

        if user == "root": 
            if ip not in target_ips:
                target_ips[ip] = 1
                
            else:
                target_ips[ip] += 1

    return target_ips
        

#Determina o nível de prioridade a dar a cada ip reconhecido pelas as funções de análise de logs
def determine_ip_alert_levels(root_ip_targets, different_users_ip_targets, timestamp_ip_targets, failed_attempts_ip_targets):

    alerts = []

    combined_alerts, already_detected_ips, already_detected_root_ips = is_ip_in_different_users_ip_targets_above_target_number(different_users_ip_targets, failed_attempts_ip_targets, root_ip_targets)

    alerts.extend(combined_alerts)

    #root attempt handler
    for ip in root_ip_targets:
        if ip not in already_detected_root_ips:
            alerts.append(generate_priority_alert(ip, "root attempt", "High", users=["root"]))


    #alerts.extend(is_ip_in_different_users_ip_targets_above_target_number(different_users_ip_targets, failed_attempts_ip_targets))

    #little timestamp between attempts handler
    for ip in timestamp_ip_targets:
        alerts.append(generate_priority_alert(ip, "15+ attempts in the last 60 seconds", "High",users=None))


    for ip, attempts in failed_attempts_ip_targets.items():
        if attempts >= 8 and ip not in already_detected_ips:
            alerts.append(generate_priority_alert(ip, "8+ failed attempts", "Medium", users=None))


    add_id_to_alerts(alerts)
    return alerts


def is_ip_in_different_users_ip_targets_above_target_number(different_users_ip_targets, failed_attempts_ip_targets, root_ip_targets):
    
    alerts = []

    # ips with 8+ attempts and 3+ different users
    detected_ips = []

    # ips with 8+ attempts and 3+ different users, included root
    detected_ips_root = []
    
    for target in different_users_ip_targets:
                    
                    ip = target["ip"]
                    users = target["users"]

                    attempts = failed_attempts_ip_targets.get(ip, 0)
                    
                    if attempts >= 8:
                        if ip in root_ip_targets:
                            alerts.append(generate_priority_alert(ip, "8+ failed attempts to 3+ different accounts attempt, root included", "High", users))
                            detected_ips.append(ip)
                            detected_ips_root.append(ip)
                        
                        else:
                            alerts.append(generate_priority_alert(ip, "8+ failed attempts to 3+ different accounts attempt", "High", users))
                            detected_ips.append(ip)
                    
                    else:
                        alerts.append(generate_priority_alert(ip, "3+ different accounts attempt", "Medium", users))

    return alerts, detected_ips, detected_ips_root


def generate_priority_alert(ip, reason, priority_level, users):
    return {
        "ip": ip,
        "reason": reason,
        "priority": priority_level,
        "status": "Open",
        "details": {
            "attempted_users": users
        }
    }


def add_id_to_alerts(alerts):
    for alert_id, alert in enumerate(alerts, start=1):
        alert["id"] = alert_id

    return alerts
