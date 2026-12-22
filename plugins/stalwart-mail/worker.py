CONTAINER = "dementia-stalwart"
JMAP = """set -eu
umask 077
IFS= read -r AUTH_B64
CFG=$(mktemp)
trap 'rm -f "$CFG"' EXIT
printf 'header = "Authorization: Basic %s"\\n' "$AUTH_B64" > "$CFG"
curl -qsSk -m 25 -X POST -H 'Content-Type: application/json' -K "$CFG" --data-binary @- -w '\\n%{http_code}' https://127.0.0.1/jmap/
"""

def managed():
    raw = subprocess.check_output(["docker", "container", "inspect", CONTAINER])
    cfg = json.loads(raw)[0]
    require(cfg["Config"]["Labels"]["io.dementia-panel.managed"] == "stalwart-mail")
    return cfg

def api(op, p):
    auth = p["auth"]
    require(isinstance(auth, str) and len(auth) < 8192 and b":" in base64.b64decode(auth, validate=True))
    if p["mode"] == "jmap":
        fields(p, "auth methodCalls")
        calls = p["methodCalls"]
        require(isinstance(calls, list) and len(calls) == 1)
        method, args, index = calls[0]
        require(isinstance(args, dict) and index == "0")
        require(method in {
            "inspect": ("x:Account/get", "x:Account/query", "x:Domain/get", "x:Domain/query",
                        "x:DkimSignature/get", "x:DkimSignature/query", "x:QueuedMessage/get",
                        "x:QueuedMessage/query", "x:SystemSettings/get", "x:AllowedIp/get", "x:BlockedIp/get"),
            "apply": ("x:Account/set", "x:Domain/set", "x:Certificate/set", "x:BlobStore/set",
                      "x:SystemSettings/set", "x:AllowedIp/set", "x:BlockedIp/set")
        }[op])
        managed()
        data = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"], "methodCalls": calls})
        subprocess.run(["docker", "exec", "-i", CONTAINER, "sh", "-c", JMAP],
                       input=(auth + "\n" + data).encode(), check=True)
    else:
        fields(p, "auth path adminPort")
        path = p["path"]
        require(op == "inspect" and (path == "/api/queue/messages?limit=100&page=1&values=1"
                or re.fullmatch(r"/api/dns/records/[a-zA-Z0-9.-]{1,253}", path)))
        admin = port(p["adminPort"], 1024)
        require(any(item["HostPort"] == admin for item in managed()["NetworkSettings"]["Ports"]["8080/tcp"]))
        subprocess.run(["curl", "-qsS", "--noproxy", "*", "-m", "30", "-H", "Content-Type: application/json",
                        "-K", "-", "-w", "\n%{http_code}", "http://127.0.0.1:" + admin + path],
                       input=('header = "Authorization: Basic ' + auth + '"\n').encode(), check=True)

def certificate(host):
    require("STALWART_HOSTNAME=" + host in managed()["Config"]["Env"])
    root = Path("/opt/dementia-caddy")
    pairs = [(root / "certs" / host / "fullchain.pem", root / "certs" / host / "privkey.pem", "dns01")]
    for directory in (root / "data/caddy/certificates").glob("*/" + host):
        pairs.append((directory / (host + ".crt"), directory / (host + ".key"), "acme"))
    best = None
    for cert, key, source in pairs:
        if cert.is_file() and key.is_file() and cert.resolve() == cert and key.resolve() == key:
            if b"BEGIN CERTIFICATE" in cert.read_bytes() and b"PRIVATE KEY" in key.read_bytes():
                if not best or cert.stat().st_mtime > best[0].stat().st_mtime:
                    best = (cert, key, source)
    print("---DEMENTIA_STALWART_CADDY_CERT---")
    if best:
        print("status=ok")
        print("source=" + best[2])
        print("cert_b64=" + base64.b64encode(best[0].read_bytes()).decode())
        print("key_b64=" + base64.b64encode(best[1].read_bytes()).decode())
    else:
        print("status=missing")
    print("---END_DEMENTIA_STALWART_CADDY_CERT---")

def execute(op, p):
    mode = p["mode"]
    if mode in ("jmap", "http"):
        return api(op, p)
    if mode == "logs":
        fields(p, "")
        require(op == "inspect")
        managed()
        subprocess.run(["docker", "logs", "--tail", "100", CONTAINER], stderr=subprocess.STDOUT, check=True)
        return
    host = p["mailHost"]
    if host or mode in ("install", "caddyCertificate"):
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", host) and ".." not in host)
    if mode == "caddyCertificate":
        fields(p, "mailHost")
        require(op == "apply")
        return certificate(host)
    fields(p, "adminPort webmail webmailPort webBindLocal behindCaddy mailHost")
    require(mode in {"install": ("install",), "update": ("install",), "remove": ("remove",),
                     "apply": ("restart",), "inspect": ("status", "check-port25")}[op])
    deploy(STALWART_MODE=mode, STALWART_MAIL_HOST=host, STALWART_ADMIN_PORT=port(p["adminPort"], 1024),
           STALWART_WEBMAIL=flag(p["webmail"]), STALWART_WEBMAIL_PORT=port(p["webmailPort"], 1024),
           STALWART_WEB_BIND_LOCAL=flag(p["webBindLocal"]), STALWART_BEHIND_CADDY=flag(p["behindCaddy"]))
