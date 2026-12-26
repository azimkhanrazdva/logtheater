"""Computers, people and processes. Everything they do becomes an event with the field names of Sysmon and Windows."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
SYSTEM = "System"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
_PROVIDERS = {
    SYSMON: "Microsoft-Windows-Sysmon",
    SECURITY: "Microsoft-Windows-Security-Auditing",
    SYSTEM: "Service Control Manager",
    POWERSHELL: "Microsoft-Windows-PowerShell",
}
DOMAIN = "CORP"
SUFFIX = "corp.example"
_WINDOWS = ("Microsoft Corporation", "Microsoft\u00ae Windows\u00ae Operating System")
_PROGRAMS = {  # file name: description, original name, company, product
    "cmd.exe": ("Windows Command Processor", "Cmd.Exe", *_WINDOWS),
    "powershell.exe": ("Windows PowerShell", "PowerShell.EXE", *_WINDOWS),
    "explorer.exe": ("Windows Explorer", "EXPLORER.EXE", *_WINDOWS),
    "svchost.exe": ("Host Process for Windows Services", "svchost.exe", *_WINDOWS),
    "services.exe": ("Services and Controller app", "services.exe", *_WINDOWS),
    "lsass.exe": ("Local Security Authority Process", "lsass.exe", *_WINDOWS),
    "schtasks.exe": ("Task Scheduler Configuration Tool", "schtasks.exe", *_WINDOWS),
    "vssadmin.exe": (
        "Command Line Interface for Microsoft\u00ae Volume Shadow Copy Service",
        "VSSADMIN.EXE",
        *_WINDOWS,
    ),
    "certutil.exe": ("CertUtil.exe", "CertUtil.exe", *_WINDOWS),
    "whoami.exe": ("whoami - displays logged on user information", "whoami.exe", *_WINDOWS),
    "net.exe": ("Net Command", "net.exe", *_WINDOWS),
    "nltest.exe": ("Microsoft\u00ae Logon Server Test Utility", "nltestrk.exe", *_WINDOWS),
    "ipconfig.exe": ("IP Configuration Utility", "ipconfig.exe", *_WINDOWS),
    "tasklist.exe": ("Lists the current running tasks", "tasklist.exe", *_WINDOWS),
    "rundll32.exe": ("Windows host process (Rundll32)", "RUNDLL32.EXE", *_WINDOWS),
    "reg.exe": ("Registry Console Tool", "reg.exe", *_WINDOWS),
    "wmiprvse.exe": ("WMI Provider Host", "Wmiprvse.exe", *_WINDOWS),
    "wevtutil.exe": ("Eventing Command Line Utility", "wevtutil.exe", *_WINDOWS),
    "bcdedit.exe": ("Boot Configuration Data Editor", "bcdedit.exe", *_WINDOWS),
    "robocopy.exe": ("Microsoft Robocopy", "robocopy.exe", *_WINDOWS),
    "mstsc.exe": ("Remote Desktop Connection", "mstsc.exe", *_WINDOWS),
    "ping.exe": ("TCP/IP Ping Command", "ping.exe", *_WINDOWS),
    "w3wp.exe": ("IIS Worker Process", "w3wp.exe", "Microsoft Corporation", "Internet Information Services"),
    "winword.exe": ("Microsoft Word", "WinWord.exe", "Microsoft Corporation", "Microsoft Office"),
    "excel.exe": ("Microsoft Excel", "Excel.exe", "Microsoft Corporation", "Microsoft Office"),
    "outlook.exe": ("Microsoft Outlook", "Outlook.exe", "Microsoft Corporation", "Microsoft Office"),
    "msedge.exe": ("Microsoft Edge", "msedge.exe", "Microsoft Corporation", "Microsoft Edge"),
    "teams.exe": ("Microsoft Teams", "Teams.exe", "Microsoft Corporation", "Microsoft Teams"),
    "code.exe": ("Visual Studio Code", "electron.exe", "Microsoft Corporation", "Visual Studio Code"),
    "7z.exe": ("7-Zip Console", "7z.exe", "Igor Pavlov", "7-Zip"),
    "git.exe": ("Git for Windows", "git.exe", "The Git Development Community", "Git"),
    "python.exe": ("Python", "python.exe", "Python Software Foundation", "Python"),
}
SYSTEM32 = "C:\\Windows\\System32\\"
POWERSHELL_EXE = SYSTEM32 + "WindowsPowerShell\\v1.0\\powershell.exe"


@dataclass(frozen=True)
class User:
    name: str
    role: str
    """office, developer, admin or service."""
    sid: str


@dataclass
class Host:
    name: str
    address: str
    role: str
    """workstation, or the job of a server."""
    owner: User | None = None
    pids: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class Session:
    host: Host
    user: User
    logon_id: str
    number: int
    """0 for services."""
    elevated: bool = False


@dataclass(frozen=True)
class Process:
    session: Session
    image: str
    command: str
    pid: int
    guid: str

    @property
    def host(self) -> Host:
        return self.session.host


@dataclass
class Record:
    time: datetime
    host: str
    channel: str
    event_id: int
    data: dict[str, Any]
    tag: str
    """Which part of the attack or which harmless coincidence it belongs to. Never written to the logs."""
    order: int


SYSTEM_USER = User("SYSTEM", "service", "S-1-5-18")


class World:
    def __init__(self, seed: int, start: datetime) -> None:
        self.random = random.Random(seed)  # noqa: S311
        self.start = start.astimezone(UTC)
        self.records: list[Record] = []
        self.hosts: list[Host] = []
        self.users: list[User] = []
        self._tag = ""
        self._domain_sid = "S-1-5-21-" + "-".join(str(self.random.randrange(10**8, 4 * 10**9)) for _ in range(3))
        self._outside: set[str] = set()

    # People and places

    def add_user(self, name: str, role: str) -> User:
        user = User(name, role, f"{self._domain_sid}-{1104 + len(self.users)}")
        self.users.append(user)
        return user

    def add_host(self, name: str, address: str, role: str, owner: User | None = None) -> Host:
        host = Host(name, address, role, owner)
        self.hosts.append(host)
        return host

    def host(self, role: str) -> Host:
        return next(host for host in self.hosts if host.role == role)

    def outside_address(self) -> str:
        """Addresses for documentation, the same ranges for good and bad."""
        while True:
            network = self.random.choice(("192.0.2", "198.51.100", "203.0.113"))
            address = f"{network}.{self.random.randrange(1, 255)}"
            if address not in self._outside:
                self._outside.add(address)
                return address

    def file_hash(self, name: str) -> str:
        """The same file has the same hash on every computer."""
        return hashlib.sha256(f"{self._domain_sid} {name.lower()}".encode()).hexdigest().upper()

    def between(self, low: float, high: float) -> timedelta:
        return timedelta(seconds=self.random.uniform(low, high))

    @contextmanager
    def tagged(self, tag: str) -> Iterator[None]:
        before, self._tag = self._tag, tag
        try:
            yield
        finally:
            self._tag = before

    # Events

    def emit(self, host: Host, time: datetime, channel: str, event_id: int, data: dict[str, Any]) -> None:
        if channel == SYSMON:
            data = {"RuleName": "-", "UtcTime": f"{time:%Y-%m-%d %H:%M:%S}.{time.microsecond // 1000:03}", **data}
        record = Record(time, host.name, channel, event_id, data, self._tag, len(self.records))
        self.records.append(record)

    def _guid(self) -> str:
        text = f"{self.random.getrandbits(128):032X}"
        return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"

    def _account(self, user: User) -> str:
        return "NT AUTHORITY\\SYSTEM" if user is SYSTEM_USER else f"{DOMAIN}\\{user.name}"

    def log_on(self, host: Host, user: User, time: datetime, kind: int, source: str = "-") -> Session:
        """Kinds: 2 at the keyboard, 3 over the network, 5 service, 7 unlock, 10 remote desktop."""
        elevated = user.role == "admin"
        logon_id = f"0x{self.random.randrange(0x10000, 0xFFFFFFF):x}"
        number = 0 if kind in (3, 5) else 1 if kind in (2, 7) else 2
        process = {2: "User32", 7: "User32", 10: "User32", 5: "Advapi"}.get(kind, "Kerberos")
        package = "Negotiate" if kind != 3 else "Kerberos"
        self.emit(host, time, SECURITY, 4624, {
            "SubjectUserSid": "S-1-5-18" if kind != 3 else "S-1-0-0",
            "SubjectUserName": f"{host.name}$" if kind != 3 else "-",
            "SubjectDomainName": DOMAIN if kind != 3 else "-",
            "SubjectLogonId": "0x3e7" if kind != 3 else "0x0",
            "TargetUserSid": user.sid,
            "TargetUserName": user.name,
            "TargetDomainName": DOMAIN,
            "TargetLogonId": logon_id,
            "LogonType": kind,
            "LogonProcessName": process,
            "AuthenticationPackageName": package,
            "WorkstationName": host.name if kind != 3 else "-",
            "IpAddress": "127.0.0.1" if kind in (2, 7) else source,
            "IpPort": "0" if source == "-" else str(self.random.randrange(49152, 65535)),
            "ElevatedToken": "%%1842" if elevated else "%%1843",
        })  # fmt: skip
        if elevated:
            rights = "SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege SeImpersonatePrivilege"
            subject = self._subject(user, logon_id)
            self.emit(host, time + timedelta(milliseconds=2), SECURITY, 4672, {**subject, "PrivilegeList": rights})
        return Session(host, user, logon_id, number, elevated)

    def log_on_failed(self, host: Host, name: str, time: datetime, kind: int, source: str, known: bool = True) -> None:
        self.emit(host, time, SECURITY, 4625, {
            "SubjectUserSid": "S-1-0-0",
            "SubjectUserName": "-",
            "SubjectDomainName": "-",
            "SubjectLogonId": "0x0",
            "TargetUserSid": "S-1-0-0",
            "TargetUserName": name,
            "TargetDomainName": DOMAIN,
            "Status": "0xc000006d",
            "SubStatus": "0xc000006a" if known else "0xc0000064",
            "FailureReason": "%%2313",
            "LogonType": kind,
            "LogonProcessName": "NtLmSsp" if kind == 3 else "User32",
            "AuthenticationPackageName": "NTLM" if kind == 3 else "Negotiate",
            "WorkstationName": "-",
            "IpAddress": source,
            "IpPort": str(self.random.randrange(49152, 65535)),
        })  # fmt: skip

    def log_off(self, session: Session, time: datetime) -> None:
        data = {
            "TargetUserSid": session.user.sid,
            "TargetUserName": session.user.name,
            "TargetDomainName": DOMAIN,
            "TargetLogonId": session.logon_id,
            "LogonType": 2 if session.number == 1 else 10 if session.number else 3,
        }
        self.emit(session.host, time, SECURITY, 4634, data)

    def _subject(self, user: User, logon_id: str) -> dict[str, Any]:
        domain = "NT AUTHORITY" if user is SYSTEM_USER else DOMAIN
        return {
            "SubjectUserSid": user.sid,
            "SubjectUserName": user.name,
            "SubjectDomainName": domain,
            "SubjectLogonId": logon_id,
        }

    def silent(self, session: Session, image: str, command: str = "") -> Process:
        """A process that started before the logs begin, or that nobody needs to see."""
        pid = self.random.randrange(1000, 15000) & ~3
        while pid in session.host.pids:
            pid += 4
        session.host.pids.add(pid)
        return Process(session, image, command or f'"{image}"', pid, self._guid())

    def run(
        self, parent: Process, time: datetime, image: str, command: str = "", *, session: Session | None = None,
        original: str | None = None, folder: str = "",
    ) -> Process:  # fmt: skip
        """Start a program. `original` is the name inside the file, for renamed programs."""
        session = session or parent.session
        process = self.silent(session, image, command)
        name = image.rsplit("\\", 1)[-1].lower()
        program = _PROGRAMS.get((original or name).lower(), ("-", "-", "-", "-"))
        system = session.user is SYSTEM_USER
        self.emit(session.host, time, SYSMON, 1, {
            "ProcessGuid": process.guid,
            "ProcessId": process.pid,
            "Image": image,
            "FileVersion": "-" if program[0] == "-" else "10.0.26100.1" if program[2:] == _WINDOWS else "16.0.1",
            "Description": program[0],
            "Product": program[3],
            "Company": program[2],
            "OriginalFileName": program[1],
            "CommandLine": process.command,
            "CurrentDirectory": folder or (SYSTEM32 if system else f"C:\\Users\\{session.user.name}\\"),
            "User": self._account(session.user),
            "LogonGuid": self._guid(),
            "LogonId": session.logon_id,
            "TerminalSessionId": session.number,
            "IntegrityLevel": "System" if system else "High" if session.elevated else "Medium",
            "Hashes": f"SHA256={self.file_hash(original or image if program[0] != '-' else image)}",
            "ParentProcessGuid": parent.guid,
            "ParentProcessId": parent.pid,
            "ParentImage": parent.image,
            "ParentCommandLine": parent.command,
            "ParentUser": self._account(parent.session.user),
        })  # fmt: skip
        return process

    def _who(self, process: Process) -> dict[str, Any]:
        return {
            "ProcessGuid": process.guid,
            "ProcessId": process.pid,
            "Image": process.image,
            "User": self._account(process.session.user),
        }

    def connect(self, process: Process, time: datetime, address: str, port: int, name: str = "-") -> None:
        self.emit(process.host, time, SYSMON, 3, {
            **self._who(process),
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIsIpv6": "false",
            "SourceIp": process.host.address,
            "SourceHostname": f"{process.host.name}.{SUFFIX}",
            "SourcePort": self.random.randrange(49152, 65535),
            "DestinationIsIpv6": "false",
            "DestinationIp": address,
            "DestinationHostname": name,
            "DestinationPort": port,
        })  # fmt: skip

    def look_up(self, process: Process, time: datetime, name: str, address: str) -> None:
        data = {**self._who(process), "QueryName": name, "QueryStatus": 0, "QueryResults": f"::ffff:{address};"}
        self.emit(process.host, time, SYSMON, 22, data)

    def visit(self, process: Process, time: datetime, name: str, address: str, port: int = 443) -> None:
        """Look a name up and connect."""
        self.look_up(process, time, name, address)
        self.connect(process, time + self.between(0.02, 0.3), address, port, name)

    def write(self, process: Process, time: datetime, path: str) -> None:
        data = {**self._who(process), "TargetFilename": path}
        data["CreationUtcTime"] = f"{time:%Y-%m-%d %H:%M:%S}.{time.microsecond // 1000:03}"
        self.emit(process.host, time, SYSMON, 11, data)

    def set_value(self, process: Process, time: datetime, key: str, details: str) -> None:
        data = {"EventType": "SetValue", **self._who(process), "TargetObject": key, "Details": details}
        self.emit(process.host, time, SYSMON, 13, data)

    def open_process(self, process: Process, time: datetime, target: Process, access: str, trace: str) -> None:
        self.emit(process.host, time, SYSMON, 10, {
            "SourceProcessGUID": process.guid,
            "SourceProcessId": process.pid,
            "SourceImage": process.image,
            "TargetProcessGUID": target.guid,
            "TargetProcessId": target.pid,
            "TargetImage": target.image,
            "GrantedAccess": access,
            "CallTrace": trace,
            "SourceUser": self._account(process.session.user),
            "TargetUser": self._account(target.session.user),
        })  # fmt: skip

    def script(self, process: Process, time: datetime, text: str) -> None:
        data = {
            "MessageNumber": 1,
            "MessageTotal": 1,
            "ScriptBlockText": text,
            "ScriptBlockId": self._guid().lower(),
            "Path": "",
        }
        self.emit(process.host, time, POWERSHELL, 4104, data)

    def install_service(self, host: Host, time: datetime, name: str, path: str) -> None:
        data = {
            "ServiceName": name,
            "ImagePath": path,
            "ServiceType": "user mode service",
            "StartType": "demand start",
            "AccountName": "LocalSystem",
        }
        self.emit(host, time, SYSTEM, 7045, data)

    def create_task(self, session: Session, time: datetime, name: str, command: str, arguments: str) -> None:
        content = (
            '<?xml version="1.0" encoding="UTF-16"?><Task version="1.2"><Actions><Exec>'
            f"<Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions></Task>"
        )
        data = {**self._subject(session.user, session.logon_id), "TaskName": name, "TaskContent": content}
        self.emit(session.host, time, SECURITY, 4698, data)

    def create_account(self, session: Session, time: datetime, name: str) -> User:
        user = self.add_user(name, "office")
        target = {"TargetUserName": name, "TargetDomainName": session.host.name, "TargetSid": user.sid}
        subject = self._subject(session.user, session.logon_id)
        self.emit(session.host, time, SECURITY, 4720, {**target, **subject, "SamAccountName": name})
        return user

    def add_to_administrators(self, session: Session, time: datetime, member: User) -> None:
        data = {
            "MemberName": "-",
            "MemberSid": member.sid,
            "TargetUserName": "Administrators",
            "TargetDomainName": "Builtin",
            "TargetSid": "S-1-5-32-544",
            **self._subject(session.user, session.logon_id),
        }
        self.emit(session.host, time, SECURITY, 4732, data)

    def clear_log(self, session: Session, time: datetime) -> None:
        self.emit(session.host, time, SECURITY, 1102, self._subject(session.user, session.logon_id))


def provider(channel: str) -> str:
    return _PROVIDERS[channel]
