import re
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# Configuration
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)

log_file = "sample_auth.log"

pattern = r"(\S+ \S+) username=(\w+) ip=([\d.]+) status=(SUCCESS|FAILED)"

with open(log_file, "r") as file:
    logs = file.readlines()

success_count = 0
failed_count = 0
invalid_count = 0

ip_failures = defaultdict(list)
user_failures = defaultdict(list)

for line in logs:
    match = re.search(pattern, line)

    if not match:
        invalid_count += 1
        continue

    timestamp, username, ip, status = match.groups()
    event_time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

    if status == "SUCCESS":
        success_count += 1
    elif status == "FAILED":
        failed_count += 1
        ip_failures[ip].append(event_time)
        user_failures[username].append(event_time)

# Count failed logins per IP
ip_counts = Counter({
    ip: len(times) for ip, times in ip_failures.items()
})

print("\nTop 5 IPs with failed logins:")
for ip, count in ip_counts.most_common(5):
    print(ip, ":", count)

# Detect repeated failures within time window
def detect_suspicious(records):
    suspicious = []

    for key, times in records.items():
        times.sort()

        for i in range(len(times)):
            count = 0

            for j in range(i, len(times)):
                if times[j] - times[i] <= TIME_WINDOW:
                    count += 1
                else:
                    break

            if count >= THRESHOLD:
                suspicious.append(key)
                break

    return suspicious

suspicious_ips = detect_suspicious(ip_failures)
suspicious_users = detect_suspicious(user_failures)

print("\nSuspicious IP Addresses:")
for ip in suspicious_ips:
    print("ALERT:", ip, "has repeated failed logins!")

print("\nSuspicious User Accounts:")
for user in suspicious_users:
    print("ALERT:", user, "has repeated failed logins!")

print("\nLogin Summary")
print("Successful Logins:", success_count)
print("Failed Logins:", failed_count)
print("Invalid Log Lines:", invalid_count)
