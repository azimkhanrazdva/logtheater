"""An ordinary working day, with a few harmless things that look bad."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from logtheater.world import POWERSHELL_EXE, SUFFIX, SYSTEM32, SYSTEM_USER, Host, Process, Session, User, World

_NAMES = [
    "aigerim.s", "daniyar.k", "anna.v", "timur.a", "saule.n", "ivan.p", "madina.o", "yerlan.b", "olga.m", "nurlan.t",
    "dina.r", "ruslan.zh", "zhanna.e", "pavel.d", "aliya.i", "marat.g", "kamila.u", "sergey.l", "asel.h", "bolat.y",
]  # fmt: skip
_SITES = [
    "news", "mail", "maps", "video", "docs", "bank", "weather", "travel", "shop", "forum", "cdn", "search", "jobs",
    "cloud", "music", "photos", "wiki", "tickets", "learn", "status",
]  # fmt: skip
_ZONES = ["example.com", "example.net", "example.org"]
_DOCUMENTS = ["report", "budget", "contract", "minutes", "plan", "invoice", "offer", "schedule", "letter", "price-list"]
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\"
EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"


@dataclass
class Office:
    """Who is there today."""

    world: World
    sites: dict[str, str]
    shells: dict[str, Process]
    """The desktop of every person, by user name."""
    services: dict[str, Process]
    """services.exe of every host."""
    lsass: dict[str, Process]
    morning: datetime
    lookalikes: list[tuple[str, str, str]]
    """Tag, title and why it is harmless."""


def open_office(world: World, people: int) -> Office:
    names = [*_NAMES, *(f"user{number:03}" for number in range(len(_NAMES), people))]
    world.random.shuffle(names)
    for number, name in enumerate(names[:people]):
        role = "admin" if number == 0 else "developer" if number % 5 == 1 else "office"
        user = world.add_user(name, role)
        world.add_host(
            f"WS-{world.random.randrange(100, 999)}{number:02}", f"10.20.1.{20 + number}", "workstation", user
        )
    for number, (name, role) in enumerate((("DC01", "dc"), ("FS01", "files"), ("WEB01", "web"), ("BK01", "backup"))):
        world.add_host(name, f"10.20.0.{10 + number}", role)
    world.add_user("svc_backup", "admin")
    world.add_user("svc_deploy", "admin")
    sites = {f"{site}.{world.random.choice(_ZONES)}": world.outside_address() for site in _SITES}
    services, lsass = {}, {}
    for host in world.hosts:
        system = Session(host, SYSTEM_USER, "0x3e7", 0, True)
        services[host.name] = world.silent(system, SYSTEM32 + "services.exe", SYSTEM32 + "services.exe")
        lsass[host.name] = world.silent(system, SYSTEM32 + "lsass.exe", SYSTEM32 + "lsass.exe")
    return Office(world, sites, {}, services, lsass, world.start + timedelta(hours=8), [])


def work(office: Office) -> None:
    """Fill the day from 8 to about 18 o'clock, and the night with the jobs of the servers."""
    world = office.world
    for host in world.hosts:
        if host.owner:
            _day_of(office, host, host.owner)
        _housekeeping(office, host)
    _backups(office)
    chosen = world.random.sample(_COINCIDENCES, 4)
    for number, (title, reason, happen) in enumerate(chosen, 1):
        tag = f"harmless-{number}"
        with world.tagged(tag):
            happen(office)
        office.lookalikes.append((tag, title, reason))


def person(office: Office, role: str) -> tuple[User, Process]:
    """A random person with this role, and their desktop."""
    names = [user for user in office.world.users if user.role == role and user.name in office.shells]
    user = office.world.random.choice(names)
    return user, office.shells[user.name]


def _day_of(office: Office, host: Host, user: User) -> None:
    world = office.world
    time = office.morning + world.between(-1200, 4000)
    if world.random.random() < 0.3:
        world.log_on_failed(host, user.name, time - world.between(5, 20), 2, "127.0.0.1")
    session = world.log_on(host, user, time, 2)
    winlogon = world.silent(session, SYSTEM32 + "userinit.exe")
    shell = world.run(winlogon, time + world.between(1, 4), "C:\\Windows\\explorer.exe", "C:\\Windows\\Explorer.EXE")
    office.shells[user.name] = shell
    mail = world.run(shell, time + world.between(20, 90), OFFICE + "OUTLOOK.EXE")
    browser = world.run(shell, time + world.between(30, 200), EDGE, f'"{EDGE}" --profile-directory=Default')
    end = office.morning + timedelta(hours=9) + world.between(-1800, 5400)
    time += world.between(200, 600)
    files = world.host("files")
    while time < end:
        choice = world.random.random()
        if choice < 0.45:
            site = world.random.choice(list(office.sites))
            world.visit(browser, time, site, office.sites[site])
        elif choice < 0.6:
            world.visit(mail, time, f"outlook.{SUFFIX}", world.host("web").address)
        elif choice < 0.8:
            _document(world, shell, time)
        elif choice < 0.88:
            visit = world.log_on(files, user, time, 3, host.address)
            world.log_off(visit, time + world.between(5, 900))
        elif choice < 0.93:
            world.log_on(host, user, time, 7)
        elif user.role == "developer":
            _develop(world, shell, time)
        elif user.role == "admin":
            _administrate(world, shell, time)
        time += timedelta(seconds=world.random.expovariate(1 / 420))
    world.log_off(session, end + world.between(1, 300))


def _document(world: World, shell: Process, time: datetime) -> None:
    excel = world.random.random() < 0.4
    name = f"{world.random.choice(_DOCUMENTS)}-{world.random.randrange(1, 60)}.{'xlsx' if excel else 'docx'}"
    path = f"C:\\Users\\{shell.session.user.name}\\Documents\\{name}"
    program = OFFICE + ("EXCEL.EXE" if excel else "WINWORD.EXE")
    editor = world.run(shell, time, program, f'"{program}" "{path}"')
    world.write(editor, time + world.between(30, 400), path)


def _develop(world: World, shell: Process, time: datetime) -> None:
    folder = f"C:\\Users\\{shell.session.user.name}\\source\\shop\\"
    editor = world.silent(shell.session, "C:\\Program Files\\Microsoft VS Code\\Code.exe")
    console = world.run(editor, time, POWERSHELL_EXE, f"{POWERSHELL_EXE} -NoLogo", folder=folder)
    for command in world.random.sample(["git.exe pull", "git.exe status", "python.exe -m pytest", "git.exe push"], 2):
        time += world.between(3, 60)
        name, _, rest = command.partition(" ")
        place = "C:\\Program Files\\Git\\cmd\\" if name == "git.exe" else "C:\\Program Files\\Python313\\"
        world.run(console, time, place + name, f'"{place}{name}" {rest}', folder=folder)


def _administrate(world: World, shell: Process, time: datetime) -> None:
    server = world.random.choice([host for host in world.hosts if host.role != "workstation"])
    program = SYSTEM32 + "mstsc.exe"
    client = world.run(shell, time, program, f'"{program}" /v:{server.name}')
    world.connect(client, time + world.between(1, 3), server.address, 3389, f"{server.name}.{SUFFIX}")
    session = world.log_on(server, shell.session.user, time + world.between(3, 9), 10, shell.host.address)
    desktop = world.silent(session, "C:\\Windows\\explorer.exe")
    console = world.run(desktop, time + world.between(20, 60), SYSTEM32 + "cmd.exe")
    for command in world.random.sample(["ipconfig.exe /all", "tasklist.exe /svc", "ping.exe DC01"], 2):
        world.run(console, time + world.between(60, 300), SYSTEM32 + command.split()[0], command)
    world.log_off(session, time + world.between(400, 2400))


def _housekeeping(office: Office, host: Host) -> None:
    """What Windows does on its own."""
    world = office.world
    services = office.services[host.name]
    for _ in range(world.random.randrange(8, 16)):
        time = world.start + world.between(0, 86000)
        group = world.random.choice(
            ["netsvcs -p -s Schedule", "LocalService -p", "netsvcs -p -s wuauserv", "NetworkService"]
        )
        service = world.run(services, time, SYSTEM32 + "svchost.exe", f"{SYSTEM32}svchost.exe -k {group}")
        if "wuauserv" in group:
            address = office.sites.setdefault("updates.example.com", world.outside_address())
            world.visit(service, time + world.between(1, 9), "updates.example.com", address)
        elif "Schedule" in group:
            key = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\LastRun"
            world.set_value(service, time + world.between(1, 9), key, f"DWORD (0x{world.random.getrandbits(32):08x})")


def _backups(office: Office) -> None:
    """Every night the backup server copies the files."""
    world = office.world
    server, files = world.host("backup"), world.host("files")
    user = next(user for user in world.users if user.name == "svc_backup")
    time = world.start + timedelta(hours=1) + world.between(0, 60)
    session = world.log_on(server, user, time, 5)
    job = world.run(
        office.services[server.name], time, SYSTEM32 + "cmd.exe", 'cmd.exe /c "D:\\jobs\\nightly.cmd"', session=session
    )
    for share in ("finance", "sales", "projects"):
        time += world.between(200, 900)
        command = f"robocopy.exe \\\\FS01\\{share} D:\\backup\\{share} /MIR /R:2 /LOG:D:\\jobs\\{share}.log"
        copy = world.run(job, time, SYSTEM32 + "robocopy.exe", command)
        world.connect(copy, time + world.between(0.1, 1), files.address, 445, f"FS01.{SUFFIX}")
        world.log_on(files, user, time + world.between(1, 2), 3, server.address)


# Harmless things that look bad


def _new_password(office: Office) -> None:
    world = office.world
    user, shell = person(office, "office")
    time = office.morning + timedelta(hours=1) + world.between(0, 14000)
    for _ in range(world.random.randrange(11, 24)):
        world.log_on_failed(world.host("files"), user.name, time, 3, shell.host.address)
        time += world.between(1, 6)
    world.log_on(world.host("files"), user, time + world.between(40, 200), 3, shell.host.address)


def _shadow_copies(office: Office) -> None:
    world = office.world
    server = world.host("backup")
    user = next(user for user in world.users if user.name == "svc_backup")
    time = world.start + timedelta(hours=2) + world.between(0, 600)
    session = world.log_on(server, user, time, 5)
    job = world.run(
        office.services[server.name], time, SYSTEM32 + "cmd.exe", 'cmd.exe /c "D:\\jobs\\rotate.cmd"', session=session
    )
    world.run(job, time + world.between(1, 5), SYSTEM32 + "vssadmin.exe", "vssadmin list shadows")
    command = "vssadmin delete shadows /for=D: /oldest /quiet"
    world.run(job, time + world.between(6, 15), SYSTEM32 + "vssadmin.exe", command)


def _encoded_inventory(office: Office) -> None:
    world = office.world
    script = "Get-CimInstance Win32_OperatingSystem | Select-Object Version, LastBootUpTime"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    agent = "C:\\Program Files\\Inventory Agent\\agent.exe"
    time = office.morning + timedelta(hours=2) + world.between(0, 9000)
    for host in world.random.sample([host for host in world.hosts if host.owner], 4):
        service = world.silent(office.services[host.name].session, agent)
        command = f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}"
        shell = world.run(service, time, POWERSHELL_EXE, command)
        world.script(shell, time + world.between(0.3, 1), script)
        time += world.between(1, 30)


def _checksum(office: Office) -> None:
    world = office.world
    user, shell = person(office, "admin")
    time = office.morning + timedelta(hours=3) + world.between(0, 9000)
    console = world.run(shell, time, SYSTEM32 + "cmd.exe")
    path = f"C:\\Users\\{user.name}\\Downloads\\driver-setup.exe"
    world.run(console, time + world.between(8, 30), SYSTEM32 + "certutil.exe", f"certutil -hashfile {path} SHA256")


def _new_colleague(office: Office) -> None:
    world = office.world
    user, shell = person(office, "admin")
    time = office.morning + timedelta(hours=1) + world.between(0, 6000)
    server = world.host("dc")
    session = world.log_on(server, user, time, 10, shell.host.address)
    console = world.run(
        world.silent(session, "C:\\Windows\\explorer.exe"), time + world.between(9, 30), SYSTEM32 + "cmd.exe"
    )
    name = f"trainee{world.random.randrange(10, 99)}"
    time += world.between(40, 90)
    world.run(console, time, SYSTEM32 + "net.exe", f"net user {name} * /add /domain")
    world.create_account(session, time + world.between(0.2, 0.9), name)
    time += world.between(10, 30)
    world.run(console, time, SYSTEM32 + "net.exe", 'net group "Domain Users" /domain')


def _software_roll_out(office: Office) -> None:
    world = office.world
    user = next(user for user in world.users if user.name == "svc_deploy")
    time = office.morning + timedelta(hours=4) + world.between(0, 5000)
    for host in world.random.sample([host for host in world.hosts if host.owner], 5):
        session = world.log_on(host, user, time, 3, world.host("dc").address)
        world.install_service(host, time + world.between(0.5, 2), "DeployHelper", "C:\\Windows\\DeployHelper.exe")
        helper = world.run(office.services[host.name], time + world.between(2, 3), "C:\\Windows\\DeployHelper.exe")
        command = 'msiexec.exe /i "\\\\FS01\\software\\viewer-4.2.msi" /qn'
        world.run(helper, time + world.between(3, 5), SYSTEM32 + "msiexec.exe", command)
        world.log_off(session, time + world.between(30, 60))
        time += world.between(20, 90)


def _big_upload(office: Office) -> None:
    world = office.world
    user, shell = person(office, "office")
    time = office.morning + timedelta(hours=5) + world.between(0, 9000)
    archive = f"C:\\Users\\{user.name}\\Documents\\photos-office-party.zip"
    packer = "C:\\Program Files\\7-Zip\\7z.exe"
    program = world.run(shell, time, packer, f'"{packer}" a "{archive}" "C:\\Users\\{user.name}\\Pictures\\party"')
    world.write(program, time + world.between(5, 30), archive)
    browser = world.run(shell, time + world.between(40, 90), EDGE)
    site = next(name for name in office.sites if name.startswith("photos."))
    for _ in range(3):
        time += world.between(90, 160)
        world.visit(browser, time, site, office.sites[site])


_COINCIDENCES: list[tuple[str, str, Callable[[Office], None]]] = [
    ("Many failed logons", "An old password was saved after the person had changed it.", _new_password),
    ("Shadow copies deleted", "The backup job removes its oldest copy every night.", _shadow_copies),
    ("Encoded PowerShell", "The inventory agent asks for the Windows version that way.", _encoded_inventory),
    ("certutil", "An administrator checks the hash of a downloaded driver.", _checksum),
    ("New account", "An administrator creates the account of a trainee.", _new_colleague),
    ("A new service on many computers", "The deployment account installs a document viewer.", _software_roll_out),
    ("An archive goes to the internet", "Photos of the office party, to the usual photo site.", _big_upload),
]
