import tempfile

def encode(body):
    if body is None:
        return ""
    require(isinstance(body, dict))
    return base64.b64encode(json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()).decode()

def api(op, p):
    fields(p, "method path body")
    path, body = p["path"], p["body"]
    if op == "inspect":
        require(p["method"] == "GET" and body is None)
        require(path in ("/control/rewrite/list", "/control/filtering/status"))
    else:
        require(op == "apply" and p["method"] == "POST" and isinstance(body, dict))
        if path == "/control/filtering/add_url":
            require(body["url"] in [v["url"] for v in SCRIPTS["FILTER_PRESETS"].values()])
        elif path == "/control/tls/configure":
            require(body["certificate_path"] == "/opt/adguardhome/conf/certs/fullchain.pem")
            require(body["private_key_path"] == "/opt/adguardhome/conf/certs/privkey.pem")
        else:
            require(path in ("/control/rewrite/add", "/control/rewrite/delete"))
    deploy("ADGUARD_API_SCRIPT", ADGUARD_API_METHOD=p["method"], ADGUARD_API_PATH=path,
           ADGUARD_API_BODY_B64=encode(body))

def certificate(p):
    fields(p, "certPem keyPem")
    require(p["certPem"].startswith("-----BEGIN CERTIFICATE-----"))
    require(re.match(r"-----BEGIN (?:EC |RSA )?PRIVATE KEY-----", p["keyPem"]))
    target = Path("/opt/dementia-adguard-home/conf/certs")
    require(target.resolve() == target)
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(target)) as tmp:
        for name, value in (("fullchain.pem", p["certPem"]), ("privkey.pem", p["keyPem"])):
            file = Path(tmp) / name
            file.write_text(value.strip() + "\n", encoding="ascii")
            file.chmod(0o600)
            file.replace(target / name)

def execute(op, p):
    mode = p["mode"]
    if mode == "api":
        return api(op, p)
    if mode == "certificate":
        require(op == "apply")
        return certificate(p)
    if mode == "firewall":
        fields(p, "action ports")
        require(op == "apply" and p["action"] in ("open", "close"))
        require(isinstance(p["ports"], list) and 1 <= len(p["ports"]) <= 2)
        deploy("FIREWALL_SCRIPT", ADGUARD_FW_ACTION=p["action"],
               ADGUARD_FW_PORTS=",".join(port(v) for v in p["ports"]))
    if mode in ("clearCert", "restart", "logs"):
        fields(p, "")
        require(op == ("inspect" if mode == "logs" else "apply"))
        deploy({"clearCert": "CERT_CLEANUP_SCRIPT", "restart": "RESTART_SCRIPT", "logs": "LOGS_SCRIPT"}[mode])
    fields(p, "webPort webBindLocal protection access dohPort dotPort")
    require(mode in {"install": ("install",), "update": ("install",), "remove": ("remove",),
                     "apply": ("protection", "access"), "inspect": ("status",)}[op])
    require(p["protection"] in (("true", "false") if mode == "protection" else ("",)))
    if mode == "access":
        require(isinstance(p["access"], dict))
    if p["access"] is not None:
        require(mode in ("install", "access"))
        require(set(p["access"]) == {"allowed_clients", "disallowed_clients", "blocked_hosts"})
        require(all(isinstance(items, list) and all(isinstance(x, str) for x in items)
                    for items in p["access"].values()))
    deploy(ADGUARD_MODE=mode, ADGUARD_WEB_PORT=port(p["webPort"], 1024),
           ADGUARD_WEB_BIND_LOCAL=flag(p["webBindLocal"]), ADGUARD_PROTECTION=p["protection"],
           ADGUARD_ACCESS_JSON_B64=encode(p["access"]), ADGUARD_DOH_PORT=port(p["dohPort"], 0),
           ADGUARD_DOT_PORT=port(p["dotPort"], 0))
