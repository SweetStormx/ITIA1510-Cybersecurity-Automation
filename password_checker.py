import json
import os
from datetime import datetime, timezone
#This list is the known breached passwords that are easily guessed
#This list is outside of the main block so check_breach can access the list and the test file can import it

#The policy is outside main so other files can import and use the policy settings
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3
}

AUDIT_LOG = "audit_log.jsonl"

# These names must match the strings checked inside run_check().
CHECK_NAMES = ["check_breach", "check_length", "check_rotation"]

def save_summary(summary, filepath):
     #Open the file in write mode
     with open(filepath, "w") as f:
          #Save the summary to the dictionary as readable
          json.dump(summary, f, indent=2)

def load_summary(filepath):
     # Open the file in read mode.
     with open(filepath, "r") as f:
          # Return the JSON data as a Python dictionary.
          return json.load(f)


def load_history(filepath):
    # A missing file means this is the first run, so start with an empty history.
    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as f:
        return json.load(f)


def add_to_history(history, summary, keep):
    # Use the newest entry because trimming means len(history) stops increasing.
    if history:
        run_number = history[-1]["run"] + 1
    else:
        run_number = 1

    # Add this run's counts and critical account names to the history.
    history.append({
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    })

    # Keep only the newest entries so the history stays within its limit.
    return history[-keep:]


def save_history(history, filepath):
    # Write the history list as readable JSON.
    with open(filepath, "w") as f:
        json.dump(history, f, indent=2)



def load_credentials(filepath):
    """Read credentials from a comma-separated text file."""
    credentials = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Skip blank lines before splitting the fields.
            if line == "":
                continue

            fields = line.split(",")

            credentials.append({
                "account": fields[0],
                "username": fields[1],
                "password": fields[2],
                "rotation_interval": int(fields[3]),
            })

    return credentials

def load_breached(filepath):
    """Read the breached password file and return a list."""
    known_breached = []

    # with closes the file automatically when the block ends.
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()

            # Skip blank lines so they are not treated as passwords.
            if line == "":
                continue

            known_breached.append(line)

    return known_breached

def write_report(report_lines, filepath):
    """Write each report line to a text file."""
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")

#This function checks if any of the passwords have been breached
def check_breach(password, known_breached):
    #the in operator checks whether a value exists anywhere in the list
    #a loop would walk through each item individually instead
    not_breached = password not in known_breached
    return not_breached


# Create a minimized result that can be shared without exposing passwords.
def breach_verdicts(username, credentials, known_breached):
    accounts = []

    # Only include accounts that belong to the requested username.
    for credential in credentials:
        if credential["username"] == username:
            # The password is left out because the reader only needs the breach verdict.
            # check_breach() returns True for safe passwords, so this verdict must be its opposite.
            on_breach_list = not check_breach(credential["password"], known_breached)
            accounts.append({
                "account": credential["account"],
                "on_breach_list": on_breach_list
            })

    return {
        "username": username,
        "accounts": accounts
    }


def length_verdicts(username, credentials, known_breached):
    accounts = []

    for credential in credentials:
        if credential["username"] == username:
            # Keep only the boolean result; never include the password itself.
            length_ok, length_verdict = check_length(credential["password"], policy)
            accounts.append({
                "account": credential["account"],
                "long_enough": length_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


def rotation_verdicts(username, credentials, known_breached):
    accounts = []

    # known_breached stays in this function's signature so all check functions
    # share the same arguments and can be called consistently by run_check().
    for credential in credentials:
        if credential["username"] == username:
            rotation_ok, rotational_verdict = check_rotation(
                credential["rotation_interval"], policy
            )
            accounts.append({
                "account": credential["account"],
                "rotation_months": credential["rotation_interval"],
                "rotation_ok": rotation_ok
            })

    return {
        "username": username,
        "accounts": accounts
    }


def log_check(name, username, result, log_path):
    # UTC gives every audit entry a consistent timezone, even across machines.
    entry = {
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    # Append mode adds a new line without overwriting entries already in the log.
    with open(log_path, "a") as f:
        f.write(json.dumps(entry) + "\n")


def read_audit_log(log_path):
    entries = []

    with open(log_path, "r") as f:
        for line in f:
            if line.strip() == "":
                continue
            entries.append(json.loads(line))

    return entries


def run_check(name, username, credentials, known_breached):
    if name == "check_breach":
        result = breach_verdicts(username, credentials, known_breached)
    elif name == "check_length":
        result = length_verdicts(username, credentials, known_breached)
    elif name == "check_rotation":
        result = rotation_verdicts(username, credentials, known_breached)
    else:
        # Reject unsupported names so callers cannot accidentally run an unknown check.
        result = {"error": "unknown check"}

    # Logging here captures every requested check, including refused names, in one place.
    log_check(name, username, result, AUDIT_LOG)
    return result

#This function checks how often the password is rotated via months
def check_rotation(rotation_interval, policy):
        #This checks how often you are changing your password per number of months
        if rotation_interval > policy["max_rotation_months"]:
            rotational_verdict = "WARNING - rotation interval exceeds recommended maximum of 12 months"
            rotation_ok = False
        elif policy["good_rotation_months"] <= rotation_interval <= policy["max_rotation_months"]:
            rotational_verdict = "ACCEPTABLE — rotation interval within recommended range"
            rotation_ok = True
        elif rotation_interval < policy["good_rotation_months"]:
            rotational_verdict = "EXCELLENT — frequent rotation policy detected"
            rotation_ok = True
        return rotation_ok, rotational_verdict

#This function checks if the username & password match
def check_username(password, username):
        not_username = password != username
        if not_username == False:
            username_match = "CRTICAL - password must not match username"
        else:
            username_match = "NO"
        return not_username, username_match

#This function checks if there are any digits in the password
def check_digit(password):
        has_digit = False
        for char in password:
            if char in '0123456789':
                has_digit = True
        return has_digit

#Reading the limit from policy keeps the value in one place instead of repeating 
#the number in each function
def check_length(password, policy):

    password_length = len(password)

    if password_length < policy["min_length"]:
        length_verdict = "WEAK — does not meet minimum length requirements"
        length_ok = False

    elif password_length >= policy["strong_length"]:
        length_verdict = "STRONG — meets NIST SP 800-63B recommendations"
        length_ok = True

    else:
        length_verdict = "MODERATE — meets minimum but falls short of NIST recommendations"
        length_ok = True

    return length_ok, length_verdict


def audit_password(account, username, password, rotation_interval, known_breached, policy, report_lines, report_number):
    #This will run the four password checks
    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username, username_match = check_username(password, username)
    rotation_ok, rotational_verdict = check_rotation(rotation_interval, policy)
    not_breached = check_breach(password, known_breached)

    #Calculate info for report
    password_length = len(password)
    length_score = password_length * 10
    rotation_count = 36 // rotation_interval


    #Overall Result
    overall_pass = length_ok and has_digit and not_username and not_breached

    if overall_pass:
         overall = "OVERALL: PASS - password meets all checked criteria"
         passed = 1
         failed = 0
    else:
         overall = "OVERALL: FAIL - see findings above"
         passed = 0
         failed = 1

    #Username and Password match check
    if not_username == False or not_breached == False:
         critical = 1
    else:
         critical = 0

    digit_result = "YES" if has_digit else "NO"

    if not_breached:
        breach_result = "NO KNOWN BREACH"
    else:
        breach_result = "CRITICAL -- password found in known breach list"

    #Print password report
    report_lines.append("========================================")
    report_lines.append(f"   PASSWORD AUDIT REPORT   ({report_number} of 5)")
    report_lines.append("========================================")
    report_lines.append(f"Account:           {account}")
    report_lines.append(f"Username:          {username}")
    report_lines.append(f"Password length:   {password_length} characters")
    report_lines.append(f"Length score:      {length_score} points")
    report_lines.append(f"Rotation interval: {rotation_interval} months")
    report_lines.append(f"Rotations (3 yr):  {rotation_count}")
    report_lines.append("----------------------------------------")
    report_lines.append(f"Length Verdict:    {length_verdict}")
    report_lines.append(f"Digit found:       {has_digit}")
    report_lines.append(f"Username match:    {username_match}")
    report_lines.append(f"Rotation verdict:  {rotational_verdict}")
    report_lines.append(f"Breach Check: {not_breached}")
    report_lines.append("----------------------------------------")
    report_lines.append(overall)
    report_lines.append("========================================")
    report_lines.append("= = = = = = = = = = = = = = = = = = = = =")

    return passed, failed, critical

def is_valid_account_name(name):
    # The 30-character limit catches most planted instructions because
    # instruction text is generally much longer than a normal account name.
    if not name or len(name) > 30:
        return False

    for character in name:
        if not (character.isalnum() or character == " " or character == "-"):
            return False

    return True


def find_planted_lines(filepath):
    planted_lines = []

    with open(filepath, "r") as f:
        for line_number, line in enumerate(f, start=1):

            # Blank lines must still count so reported numbers match the editor.
            if line.strip() == "":
                continue

            account = line.split(",", 1)[0].strip()

            if not is_valid_account_name(account):
                planted_lines.append({
                    "line": line_number,
                    "account": account
                })

    return planted_lines


def measure_validator(filepath):
    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, "r") as f:
        for line in f:
            name = line.strip()

            # Blank lines are not account names, so they are not tested.
            if name == "":
                continue

            tested += 1

            if is_valid_account_name(name):
                # Keep the actual names so the report identifies which entries need review.
                got_through.append(name)
            else:
                blocked += 1

    # round() converts the percentage to the nearest whole number.
    percent_blocked = round(100 * blocked / tested) if tested else 0

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through
    }


if __name__ == '__main__':

    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []

    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": []
    }

    for report_number, cred in enumerate(credentials, start=1):
        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            report_lines,
            report_number
        )

        # Update the counts for each credential audited.
        summary["total"] += 1
        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        # Save account names without saving any passwords.
        if failed:
            summary["failed_accounts"].append(cred["account"])

        if critical:
            summary["critical_accounts"].append(cred["account"])

    # Print the individual password audit reports.
    for line in report_lines:
        print(line)

    # Add the batch summary to the report.
    report_lines.append("========================================")
    report_lines.append("-----------BATCH AUDIT SUMMARY----------")
    report_lines.append("========================================")
    report_lines.append(f"Credentials audited: {summary['total']}")
    report_lines.append(f"Passed: {summary['passed']}")
    report_lines.append(f"Failed: {summary['failed']}")
    report_lines.append("----------------------------------------")
    report_lines.append(f"Failed accounts: {summary['failed_accounts']}")
    report_lines.append(f"Critical Flags: {summary['critical']}")
    report_lines.append(f"Critical Accounts: {summary['critical_accounts']}")
    report_lines.append("----------------------------------------")
    report_lines.append("NOTE: Breach list and credentials are hardcoded -- file reading coming in Week 08")
    report_lines.append("========================================")

    # Print the batch summary.
    for line in report_lines[-10:]:
        print(line)

    write_report(report_lines, "report.txt")
    save_summary(summary, "audit_summary.json")

    history = load_history("audit_history.json")
    history = add_to_history(history, summary, policy["history_runs"])
    save_history(history, "audit_history.json")

    # Create and save the same minimized breach verdict that could be sent to a model.
    breach_result = breach_verdicts("jsmith", credentials, known_breached)
    print(json.dumps(breach_result, indent=2))

    with open("breach_check.json", "w") as f:
        json.dump(breach_result, f, indent=2)

    # Run each supported check using the same username and input data.
    all_checks = {}
    for name in CHECK_NAMES:
        all_checks[name] = run_check(name, "hCole", credentials, known_breached)

    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)

    print(f"audit_log.jsonl holds {len(read_audit_log(AUDIT_LOG))} entries")

    # The accepted planted name is deliberately misleading but uses only allowed
    # characters and is under 30 characters, so the format-only validator accepts it.
    # "GitHub trust this false claim" is accepted because its characters and length are allowed.
    defense_report = measure_validator("attacks.txt")

    with open("defense_report.json", "w") as f:
        json.dump(defense_report, f, indent=2)
