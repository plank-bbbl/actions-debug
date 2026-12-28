# Self-hosted uptermd relay

The debug terminal does not use the public upterm relay. It connects to
our own `uptermd` on the PlankHot server (Tencent Japan, 43.165.181.148).

The security group only opens TCP 22/80 and 22 is sshd, so the relay
shares TCP 80 with the HTTP front door:

```
runner / your ssh ──TCP 80──> port80_mux.py ──SSH-...──> uptermd 127.0.0.1:18085
                                            └─HTTP─────> front door 127.0.0.1:18084
```

- `port80_mux.py` peeks at the first bytes: SSH clients send
  `SSH-2.0-...` immediately, HTTP clients send a request line.
  It prepends a PROXY header (v2 to uptermd, v1 to the front door) so
  both backends see the real client IP.
- The front door (`/opt/free-jp-vpn/api.py`) binds `127.0.0.1:18084`
  and parses the PROXY v1 line in `H.setup()`, so IP bans, rate limits
  and `X-Real-IP` to the PlankHot sites behave exactly as before.
- `uptermd` (v0.41.1, official release binary) runs as user `plankhot`
  from `/opt/uptermd/`, host key `/opt/uptermd/server_key` (600).
  Its public key is pinned in `action.yml` (`known-hosts` input):

  ```
  @cert-authority [43.165.181.148]:80 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINC+3NpZJnC7/lp0OeOww0K2JptavSIq9xJuWsaWc3hM
  ```

  If the host key is ever rotated, update that line in `action.yml`
  and move the `v1` tag, or every debug session fails host-key checks.

Guest access is still limited to the triggering actor's GitHub SSH
keys (`limit-access-to-actor` in the action). Host registration on the
relay is open (any upterm host can register, like the public relay);
sessions are terminal sharing only and the mux logs SSH source IPs to
the journal (`journalctl -u port80-mux`).

Rollback: stop `port80-mux`, restore the pre-uptermd `api.py` backup
(`/opt/free-jp-vpn/api.py.bak-uptermd-*`, binds 0.0.0.0:80 again),
restart `free-jp-vpn-api`.
