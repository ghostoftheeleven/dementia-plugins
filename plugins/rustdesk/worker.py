def execute(op, p):
    fields(p, "relayHost encrypted_only always_use_relay enable_ws")
    mode = p["mode"]
    require(mode in {
        "inspect": ("status", "logs"),
        "apply": ("restart", "rotate-key"),
        "install": ("install",),
        "update": ("update",),
        "remove": ("remove",)
    }[op])
    require(re.fullmatch(r"(?:[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}|\[[0-9a-fA-F:.]{2,45}\])", p["relayHost"]))
    for key in ("encrypted_only", "always_use_relay", "enable_ws"):
        require(type(p[key]) is int and p[key] in (0, 1))
    deploy(RUSTDESK_MODE=mode, RUSTDESK_RELAY_HOST=p["relayHost"],
           RUSTDESK_ENCRYPTED_ONLY=str(p["encrypted_only"]),
           RUSTDESK_ALWAYS_USE_RELAY=str(p["always_use_relay"]),
           RUSTDESK_ENABLE_WS=str(p["enable_ws"]))
