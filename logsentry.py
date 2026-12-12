import re

log_file = "sample_auth.log"

with open(log_file, "r") as file:
    logs = file.readlines()

print("Total log records:", len(logs))

success_count = 0
failed_count = 0
invalid_count = 0

pattern = r"(\S+ \S+) username=(\w+) ip=([\d.]+) status=(SUCCESS|FAILED)"

for line in logs:
    match = re.search(pattern, line)

    if not match:
        invalid_count += 1
        continue

    timestamp, username, ip, status = match.groups()
    print(username, ip, status)

    if status == "SUCCESS":
        success_count += 1
    elif status == "FAILED":
        failed_count += 1

print("\nLogin Summary")
print("Successful Logins:", success_count)
print("Failed Logins:", failed_count)
print("Invalid log lines:", invalid_count)