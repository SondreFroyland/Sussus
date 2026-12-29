"""Text of the web UI. The UI is English only; reports can still be written in Norwegian."""

from __future__ import annotations

from typing import Literal

type Lang = Literal["nb", "en"]

_EN: dict[str, str] = {
    "app_title": "Sussus",
    "tagline": "Vulnerability scanner for authorised testing",
    "nav_home": "Overview",
    "nav_new": "New scan",
    "nav_profiles": "Scan profiles",
    "authorised_only": "Only for systems you own or hold written permission to test.",
    "engagements": "Engagements",
    "no_engagements": "No engagements yet. Start with “New scan”.",
    "running_scan": "Scan in progress",
    "open": "Open",
    "engagement": "Engagement",
    "client": "Client",
    "scans": "Scans",
    "last_scan": "Last scan",
    "window": "Time window",
    "import_title": "Import an existing engagement file",
    "import_help": "Paste the content of an engagement.yaml. It is saved in the data folder.",
    "import_button": "Import",
    "broken_engagement": "Cannot be read",
    "choose_profile": "Choose a kind of scan",
    "choose_profile_help": "Choose what kind of test to run. You can change ports and "
    "checks under “Advanced” in the next step.",
    "ports": "Ports",
    "checks": "Checks",
    "no_checks": "no checks",
    "n_checks": "{n} checks",
    "use_profile": "Use this",
    "custom": "Custom",
    "builtin": "Built-in",
    "new_title": "New scan",
    "step_what": "What will you test?",
    "mode_own": "Own system or lab",
    "mode_own_help": "Systems you own or run yourself. Private addresses only.",
    "mode_agreement": "Client engagement",
    "mode_agreement_help": "Testing for a client under a written agreement.",
    "targets": "Targets",
    "targets_help": "IP addresses, networks (10.0.0.0/24), ranges (10.0.0.10-10.0.0.20) or "
    "hostnames. One per line or separated by commas. A link becomes its host name.",
    "exclusions": "Exclusions",
    "exclusions_help": "Addresses or networks never to touch (optional).",
    "operator": "Operator (you)",
    "operator_name": "Name",
    "operator_contact": "Contact address",
    "operator_contact_help": "Sent in the User-Agent so the target can see who is scanning.",
    "authorisation": "Authorisation",
    "client_name": "Client",
    "auth_name": "Authorised by",
    "auth_role": "Role",
    "auth_contact": "Contact",
    "agreement_ref": "Agreement reference",
    "agreement_ref_help": "E.g. “SoW 2026-014, signed 2026-11-20”.",
    "allow_public": "The agreement covers public addresses among the targets",
    "engagement_id": "Engagement id",
    "engagement_id_help": "Empty: generated.",
    "when": "When",
    "window_now": "Start now",
    "window_hours": "Duration (hours)",
    "window_custom": "Own time window",
    "window_start": "From",
    "window_end": "To",
    "speed": "Speed",
    "speed_gentle": "Gentle (2 requests/s per host)",
    "speed_normal": "Normal (5 requests/s per host)",
    "speed_fast": "Fast (20 requests/s per host, for a lab)",
    "report_language": "Report language",
    "advanced": "Advanced",
    "profile": "Scan profile",
    "ports_override": "Other ports",
    "ports_override_help": "Empty: the profile's ports. E.g. top-100 or 22,80,443,8000-8100.",
    "skip_discovery": "Skip ping (scan every target as if it were up)",
    "preview": "Preview",
    "fix_these": "Please fix:",
    "preview_title": "Preview",
    "preview_help": "Nothing has been sent yet. This is what the scan will do:",
    "would_scan": "Will scan",
    "skipped": "Skipped",
    "deferred": "Resolved at scan time",
    "addresses": "address(es)",
    "stages": "Stages",
    "engine": "Engine",
    "window_state_not_open": "The time window is not open now ({state}); the scan cannot start.",
    "confirm_label": "Type the engagement id {id} to confirm that you hold authorisation",
    "confirm_own": "Type the engagement id {id} to confirm that you own or run every target",
    "start": "Start scan",
    "back": "Back",
    "public_warning": "The targets include PUBLIC addresses.",
    "basis": "Basis",
    "basis_own_system": "Own system / lab",
    "basis_agreement": "Written agreement",
    "authorised_by": "Authorised by",
    "agreement": "Agreement",
    "include": "Included",
    "exclude": "Excluded",
    "user_agent": "User-Agent",
    "limits": "Rate limits",
    "scan": "Scan",
    "status": "Status",
    "stage": "Current stage",
    "stage_discovery": "Host discovery",
    "stage_ports": "Port scan",
    "stage_checks": "Checks",
    "unit_ports": "ports",
    "unit_hosts": "hosts",
    "hosts": "Hosts",
    "services": "Services",
    "findings": "Findings",
    "notes": "Notes",
    "stop": "Stop scan",
    "stop_help": "Stops cleanly; finished work is kept and the scan can be resumed.",
    "resume": "Resume",
    "resume_help": "The scan continues where it stopped, with the same ports and checks.",
    "accept_scope_change": "The engagement file changed; continue under the new file",
    "report": "Report",
    "verdicts": "Assessment per host",
    "verdict_help": (
        "Sussus suggests a level from the findings and from what it could not check. Pick "
        "another where you know better; the report shows both, with your name and reason."
    ),
    "verdict_suggested": "Suggested",
    "verdict_keep": "Sussus's suggestion",
    "verdict_reason": "Reason (shown in the report)",
    "verdict_save": "Save",
    "verdict_set_by": "Set by {operator} on {date}: {reason}",
    "verdict_running": "The scan is still running: assess its hosts when it has finished.",
    "verdict_bad_level": "Choose one of the levels.",
    "verdict_reason_needed": "Give a reason of at least three characters; the report shows it.",
    "verdict_no_host": "That host is not in this scan.",
    "make_report": "Create report",
    "baseline": "Compare with",
    "none": "none",
    "reports_written": "Reports",
    "schedules": "Schedules",
    "schedules_help": (
        "Added and removed with sussus schedule add/remove (two typed confirmations); "
        "started by Windows Task Scheduler. Shown here, not changed here."
    ),
    "schedule_runs": "Runs",
    "schedule_hours": "Hours",
    "schedule_expires": "Expires",
    "schedule_last_run": "Last run",
    "never": "never",
    "notices": "Notices",
    "last_compared": "Scans last compared with newer vulnerability data",
    "last_compared_help": "sussus db sync --watch does it; sussus watch --install every day.",
    "last_seen": "seen",
    "since": "Found after the scan",
    "since_help": (
        "What the scan read, compared with newer vulnerability data, last on {date}. The hosts "
        "were not contacted again: a program may have been updated since."
    ),
    "since_none": "Nothing new.",
    "exploited_now": "exploited now",
    "new_vulnerabilities": "new vulnerabilities",
    "back_to_scan": "Back to the scan",
    "back_to_engagement": "Back to the engagement",
    "download": "Download",
    "open_report": "Open",
    "actions_csv": "Actions (CSV)",
    "report_lang_nb": "Norwegian",
    "report_lang_en": "English",
    "tagline_sub": "Pick an engagement below, or start a new scan.",
    "breadcrumb_home": "Overview",
    "audit_head": "Audit head",
    "audit_head_help": "Note this outside this machine: it later shows the log was not cut short.",
    "no_hosts_yet": "No host finished yet.",
    "status_running": "running",
    "status_stopping": "stopping",
    "status_starting": "starting",
    "status_completed": "completed",
    "status_interrupted": "interrupted (can be resumed)",
    "status_paused": "paused (outside the time window)",
    "status_failed": "failed",
    "status_lost": "stopped unexpectedly (can be resumed)",
    "new_scan_same": "New scan of this engagement",
    "diff": "Compare scans",
    "diff_old": "Older",
    "diff_new": "Newer",
    "compare": "Compare",
    "started": "Started",
    "finished": "Finished",
    "profiles_title": "Scan profiles",
    "profiles_help": "Built-in profiles cannot be changed, but you can make your own.",
    "new_profile": "New profile",
    "edit": "Edit",
    "copy": "Copy",
    "delete": "Delete",
    "save": "Save",
    "profile_id": "Id",
    "profile_id_help": "Lower-case letters, digits and hyphens, e.g. “my-web”.",
    "profile_name": "Name",
    "profile_description": "Description",
    "checks_enabled": "Run checks (off: ports, services and version matching only)",
    "category_all": "The whole category",
    "saved": "Saved.",
    "deleted": "Deleted.",
    "forbidden_title": "No access",
    "forbidden": "Open the link that “sussus ui” printed in the terminal. It holds a secret "
    "key that grants access.",
    "bad_host": "Invalid Host header. Use the address printed in the terminal.",
    "bad_post": "The form did not come from this page. Reload the page and try again.",
    "not_found": "Page not found.",
    "expired": "The preview has expired. Fill in the form again.",
    "busy": "Another scan is running. Wait for it to finish, or stop it first.",
    "ssh_login": "SSH login",
    "ssh_help": (
        "This scan logs in over SSH and runs only the read-only commands listed. The "
        "credentials file is the same YAML as sussus scan --ssh-credentials (chmod 600), "
        "read on this machine when you press Start."
    ),
    "ssh_credentials": "Credentials file (path on this machine)",
    "ssh_credentials_missing": "Give the path of the SSH credentials file.",
    "web_session": "Web session",
    "web_session_help": (
        "These web targets are tested as a logged-in test account: {targets}. Give the "
        "session file, the same as sussus scan --web-session-file (name=value cookies, "
        "chmod 600). It is read on this machine when the scan starts or resumes, sent "
        "to these targets only, and never stored."
    ),
    "web_session_cookie": "logs in with a session cookie",
    "web_excluded": "never requests",
    "web_session_file": "Session file (path on this machine)",
    "web_session_missing": "Give the path of the session file for the web targets.",
    "ssh_secrets_needed": ("Type the secret for SSH credential {names} below. Nothing was sent."),
    "ssh_secret_help": (
        "Used for this scan only and never stored. If the browser offers to save it, decline."
    ),
    "ssh_host_keys": "Host keys",
    "ssh_known_hosts": "known_hosts file: {path}",
    "ssh_no_pins": "no pinned key: the known_hosts file is used",
    "ssh_capped": (
        "The engagement has SSH logins, but the profile {profile} does not log in: this "
        "scan sends no credential. Choose a profile with SSH (for example Basic) to log in."
    ),
    "ssh_section": "SSH login (optional)",
    "ssh_section_help": (
        "Log in to the listed hosts with an account set up for scanning, and read the OS, "
        "the packages (on Windows the list of installed programs) and, at level config, the SSH "
        "configuration or, on Windows, ten security settings. Read-only commands only. "
        "Setting up the account, the key and the credentials file: docs/ssh-scan-account.md "
        "(on Windows: docs/ssh-scan-account-windows.md). "
        "With an agreement, the logins must be covered by it."
    ),
    "ssh_level_off": "off",
    "ssh_level_inventory": (
        "inventory (OS, kernel, packages; on Windows the version, the edition, the names of "
        "installed updates, the list of installed programs, of which Sussus keeps those it "
        "knows, and the versions of SQL Server and Office)"
    ),
    "ssh_level_config": (
        "config (on Linux also the SSH configuration and world-writable paths; on Windows also "
        "ten named settings of SMBv1, Remote Desktop and LSA protection)"
    ),
    "ssh_sudo_label": (
        "sudo: read sshd -T and the sudoers rules as root (level config; the host needs "
        "the sudoers rule from docs/ssh-scan-account.md)"
    ),
    "ssh_known_hosts_field": "known_hosts file (optional)",
    "ssh_known_hosts_help": "A path on this machine, instead of or as well as the host keys below.",
    "ssh_row": "Login {n}",
    "ssh_hosts": "Hosts",
    "ssh_user": "User",
    "ssh_credential": "Credential name",
    "ssh_port": "Port",
    "ssh_keys": "Host keys (one public-key line each)",
    "ssh_root_label": (
        "Allow login as root or administrator: only if the authoriser agreed to it. A separate "
        "scan account is safer."
    ),
    "ssh_add_row": "Add a login",
    "ssh_fetch": "Fetch host keys",
    "ssh_fetch_none": "Give the hosts of a login first.",
    "ssh_fetch_title": "Fetch host keys",
    "ssh_fetch_help": (
        "Sussus completes the SSH key exchange with these hosts and sends no credential. "
        "Every connection is in the audit log. Networks are not swept: list single hosts."
    ),
    "ssh_compare": (
        "Compare each fingerprint with the one on the server (ssh-keygen -lf "
        "/etc/ssh/ssh_host_ed25519_key.pub, on Windows "
        "C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub) before you tick it. A key seen over the "
        "network is only as trustworthy as the network."
    ),
    "ssh_no_key": "no key: {problem}",
    "ssh_already_pinned": "already in the form",
    "ssh_use_keys": "Use the ticked keys",
    "ssh_keys_added": "{n} host key(s) added to the form.",
    "error": "Error",
    "warning": "Warning",
    "port_scan_incomplete": "port scan not complete",
    "incomplete_host_note": (
        "{address}: the port scan did not finish ({note}). Open ports, and the checks on "
        "them, may be missing for this host."
    ),
    "production_warning": (
        "WARNING: These web applications are marked PRODUCTION and get form submission "
        "(test data is left behind) or intrusive probes:"
    ),
    "production_confirm": "Yes, I want to test these production systems",
    "web_testing": "Web testing",
    "web_off": "off",
    "web_level_passive": "passive (crawl and read the pages)",
    "web_level_active": "active (inert markers and a headless browser)",
    "web_level_full": "full (also form submission)",
    "web_intrusive": "intrusive probes",
    "web_help": (
        "Test web applications for XSS, CSRF and similar. Active and full go only to the "
        "applications you list, and their hosts must be among the targets above."
    ),
    "web_level": "Level",
    "web_environment": "Environment",
    "env_test": "Test",
    "env_staging": "Staging",
    "env_production": "Production",
    "web_targets": "Web applications (base URLs, one per line)",
    "web_intrusive_label": (
        "Intrusive probes (time-based SQL injection, command injection, SSRF, path "
        "traversal, file inclusion)"
    ),
    "web_forms_allow": "Form paths that may be submitted at level full (* for all)",
    "web_exclude": "Paths never requested on any web application (path prefixes, e.g. /app/admin/)",
    "web_target_exclude": (
        "Paths never requested on one application: a base URL from the list above, then "
        "its paths, one application per line"
    ),
    "web_session_targets": (
        "Log in with a session cookie: web applications from the list above, one per line"
    ),
    "web_session_targets_help": (
        "Only for a test account. Leave empty to test without logging in. The cookie is "
        "not part of the engagement: Start asks for the session file (name=value cookies, "
        "chmod 600), and its cookie is sent only to the applications listed here."
    ),
}


def t(key: str, **values: object) -> str:
    text = _EN.get(key) or key
    return text.format(**values) if values else text
