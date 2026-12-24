from netshield import breach, integrity, logsummary
from netshield.base import BaseModule
from netshield.theme import ask, say


class IntegrityModule(BaseModule):
    name = "File Integrity Monitor"
    description = "Record a folder's files, later see what was added, removed or modified"

    def run(self):
        folder = ask("Folder:")
        if not folder:
            say("error", "[-] No folder given.")
            return
        baseline = ask("Baseline file [baseline.json]:") or "baseline.json"
        action = ask("1 create baseline, 2 check against it [2]:") or "2"
        try:
            if action == "1":
                snap = integrity.snapshot(folder, skip=[baseline])
                integrity.save_baseline(snap, baseline)
                say("ok", f"[+] Recorded {len(snap.files)} files in {baseline}")
                say("info", f"    fingerprint: {integrity.fingerprint(snap)}")
                return
            known = integrity.load_baseline(baseline)
            current = integrity.snapshot(folder, excludes=known.excludes, skip=[baseline])
            for role, text in integrity.report_lines(known, integrity.compare(known, current)):
                say(role, text)
        except (integrity.IntegrityError, OSError) as error:
            say("error", f"[-] {error}")


class LogSummaryModule(BaseModule):
    name = "Server Log Summary"
    description = "Busiest addresses, error rates and failed logins from web and SSH logs"

    def run(self):
        paths = [p.strip() for p in ask("Log file(s), comma separated:").split(",") if p.strip()]
        if not paths:
            say("error", "[-] No file given.")
            return
        try:
            for role, text in logsummary.report_lines(logsummary.summarize_files(paths)):
                say(role, text)
        except (OSError, ValueError) as error:
            say("error", f"[-] {error}")


class BreachModule(BaseModule):
    name = "Breached Password Check"
    description = "Has a password appeared in known breaches? The password never leaves this machine"

    def run(self):
        import getpass
        say("dim", "Only the first 5 characters of the password's SHA-1 hash are sent.")
        try:
            say(*breach.verdict(breach.breach_count(getpass.getpass("Password (hidden): "))))
        except breach.BreachError as error:
            say("error", f"[-] {error}")
