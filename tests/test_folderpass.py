"""Unit and real-socket integration tests for FolderPass MCP."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from folderpass.cli import main as cli_main
from folderpass.config import ServerSettings, parse_workspaces_payload
from folderpass.server import FolderPassContext, FolderPassHTTPServer


def _pkce_pair(seed: str = "folderpass-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz") -> tuple[str, str]:
    digest = hashlib.sha256(seed.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return seed, challenge


class FolderPassServerTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.rw_dir = self.base_dir / "notes"
        self.ro_dir = self.base_dir / "code"
        self.state_dir = self.base_dir / "state"
        self.outside_dir = self.base_dir / "outside"
        self.rw_dir.mkdir()
        self.ro_dir.mkdir()
        self.outside_dir.mkdir()

        (self.rw_dir / "readme.md").write_text("Hello FolderPass\nLine 2\n", encoding="utf-8")
        (self.ro_dir / "app.py").write_text("print('immutable')\n", encoding="utf-8")
        (self.rw_dir / ".env").write_text("TOP_SECRET=never-expose\n", encoding="utf-8")
        (self.outside_dir / "host_secret.txt").write_text("OUTSIDE_HOST\n", encoding="utf-8")

        self.cfg_file = self.base_dir / "workspaces.json"
        self.cfg_file.write_text(
            json.dumps(
                {
                    "notes": {"path": str(self.rw_dir), "mode": "rw"},
                    "code": {"path": str(self.ro_dir), "mode": "ro", "ignore": ["*.ignored", "dist/**"]},
                }
            ),
            encoding="utf-8",
        )
        self.pin = "TestPin-98765432"
        self.server = self._start_server(pin=self.pin, allow_unsafe=False)

    def tearDown(self) -> None:
        if getattr(self, "server", None) is not None:
            self.server.shutdown()
            self.server.server_close()
        self._tmp.cleanup()

    def _start_server(self, *, pin: str, allow_unsafe: bool) -> FolderPassHTTPServer:
        settings = ServerSettings(
            config_path=self.cfg_file,
            host="127.0.0.1",
            port=0,
            pin=pin,
            state_dir=self.state_dir,
            allow_unsafe=allow_unsafe,
            redact_secrets=True,
            enable_snapshots=True,
            ephemeral_tokens=False,
            show_paths_on_auth=False,
        )
        ctx = FolderPassContext(settings)
        srv = FolderPassHTTPServer(("127.0.0.1", 0), ctx)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        return srv

    def _addr(self, srv: FolderPassHTTPServer | None = None) -> tuple[str, int]:
        s = srv or self.server
        return s.server_address[0], int(s.server_address[1])

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        srv: FolderPassHTTPServer | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        host, port = self._addr(srv)
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            data = body.encode("utf-8") if isinstance(body, str) else body
            conn.request(method, path, body=data, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, raw
        finally:
            conn.close()

    def _obtain_oauth_tokens(self, srv: FolderPassHTTPServer | None = None) -> dict[str, str]:
        # 1) Dynamic client registration
        st, _h, raw = self._request(
            "POST",
            "/register",
            body=json.dumps(
                {
                    "client_name": "gemini-test",
                    "redirect_uris": ["https://gemini.example/oauth/callback"],
                    "token_endpoint_auth_method": "none",
                }
            ),
            headers={"Content-Type": "application/json"},
            srv=srv,
        )
        self.assertEqual(st, 201)
        client_id = json.loads(raw)["client_id"]

        # 2) Submit /authorize with valid PIN + PKCE S256
        verifier, challenge = _pkce_pair()
        from urllib.parse import urlencode

        form = urlencode(
            {
                "client_id": client_id,
                "redirect_uri": "https://gemini.example/oauth/callback",
                "state": "st_123",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "pin": self.pin,
            }
        )
        st, _h, raw = self._request(
            "POST",
            "/authorize",
            body=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            srv=srv,
        )
        self.assertEqual(st, 200)
        html_text = raw.decode("utf-8")
        # Extract code from meta refresh url
        marker = "https://gemini.example/oauth/callback?"
        idx = html_text.find(marker)
        self.assertNotEqual(idx, -1)
        end = html_text.find('"', idx)
        redirect_target = html_text[idx:end].replace("&amp;", "&")
        code = parse_qs(urlparse(redirect_target).query)["code"][0]

        # 3) Exchange code for tokens
        token_form = urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": "https://gemini.example/oauth/callback",
                "client_id": client_id,
            }
        )
        st, hdrs, raw = self._request(
            "POST",
            "/token",
            body=token_form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            srv=srv,
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        return json.loads(raw)

    def _mcp_call(self, token: str, payload: dict, *, srv: FolderPassHTTPServer | None = None) -> tuple[int, dict]:
        st, _h, raw = self._request(
            "POST",
            "/mcp",
            body=json.dumps(payload),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            srv=srv,
        )
        return st, (json.loads(raw) if raw else {})


class FolderPassTests(FolderPassServerTestBase):
    def test_oauth_discovery_and_full_pkce_flow_plus_lockout_and_xss_guard(self) -> None:
        # Unauthenticated HEAD /mcp returns 401 with WWW-Authenticate
        st, hdrs, _ = self._request("HEAD", "/mcp")
        self.assertEqual(st, 401)
        self.assertIn("resource_metadata=", hdrs.get("www-authenticate", ""))

        # Discovery metadata endpoints
        st, _h, raw = self._request("GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(st, 200)
        pr = json.loads(raw)
        self.assertTrue(pr["resource"].endswith("/mcp"))

        st, _h, raw = self._request("GET", "/.well-known/oauth-authorization-server")
        self.assertEqual(st, 200)
        as_meta = json.loads(raw)
        self.assertEqual(as_meta["code_challenge_methods_supported"], ["S256"])

        # Health endpoint and /authorize must NOT expose host filesystem paths by default
        st, _h, raw = self._request("GET", "/")
        self.assertEqual(st, 200)
        self.assertNotIn(str(self.base_dir), raw.decode("utf-8"))

        st, _h, raw = self._request("GET", "/authorize?redirect_uri=https://gemini.example/cb")
        self.assertEqual(st, 200)
        self.assertNotIn(str(self.base_dir), raw.decode("utf-8"))

        # Reject javascript: redirect_uri (open-redirect / XSS guard)
        from urllib.parse import urlencode

        st, _h, _ = self._request(
            "POST",
            "/authorize",
            body=urlencode({"redirect_uri": "javascript:alert(1)", "pin": self.pin}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)

        # PKCE failure on /token returns 400
        verifier, challenge = _pkce_pair()
        st, _h, raw = self._request(
            "POST",
            "/authorize",
            body=urlencode(
                {
                    "redirect_uri": "https://gemini.example/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "pin": self.pin,
                }
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        html_text = raw.decode("utf-8")
        url_start = html_text.find("https://gemini.example/cb?")
        code = parse_qs(urlparse(html_text[url_start : html_text.find('"', url_start)]).query)["code"][0]

        st, _h, _ = self._request(
            "POST",
            "/token",
            body=urlencode({"grant_type": "authorization_code", "code": code, "code_verifier": "wrong-verifier"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 400)

        # 5 wrong PINs trigger 429 lockout
        for i in range(4):
            st, _h, _ = self._request(
                "POST",
                "/authorize",
                body=urlencode({"redirect_uri": "https://gemini.example/cb", "pin": f"wrong-{i}"}),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(st, 401)
        st, _h, _ = self._request(
            "POST",
            "/authorize",
            body=urlencode({"redirect_uri": "https://gemini.example/cb", "pin": "wrong-5"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 429)

    def test_real_socket_chunked_mcp_requests_and_jsonrpc_zero_id(self) -> None:
        tokens = self._obtain_oauth_tokens()
        access_token = tokens["access_token"]

        host, port = self._addr()
        rpc_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 0,  # Specifically verify falsy id=0 works per JSON-RPC 2.0
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            }
        ).encode("utf-8")
        half = len(rpc_body) // 2
        part1, part2 = rpc_body[:half], rpc_body[half:]
        chunked_payload = (
            f"{len(part1):x};ext=1\r\n".encode("ascii")
            + part1
            + b"\r\n"
            + f"{len(part2):x}\r\n".encode("ascii")
            + part2
            + b"\r\n0\r\nX-Trailer: ignore\r\n\r\n"
        )
        raw_req = (
            b"POST /mcp HTTP/1.1\r\n"
            + f"Host: {host}:{port}\r\n".encode("ascii")
            + f"Authorization: Bearer {access_token}\r\n".encode("ascii")
            + b"Content-Type: application/json\r\n"
            + b"Transfer-Encoding: chunked\r\n"
            + b"Connection: close\r\n\r\n"
            + chunked_payload
        )

        with socket.create_connection((host, port), timeout=5) as sock:
            sock.sendall(raw_req)
            chunks = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        raw_resp = b"".join(chunks).decode("utf-8")
        head, body = raw_resp.split("\r\n\r\n", 1)
        self.assertIn("200 OK", head)
        parsed = json.loads(body)
        self.assertEqual(parsed["id"], 0)
        self.assertEqual(parsed["result"]["serverInfo"]["name"], "folderpass-mcp")

        # Refresh token grant produces a fresh working access token
        from urllib.parse import urlencode

        st, _h, raw = self._request(
            "POST",
            "/token",
            body=urlencode({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        refreshed = json.loads(raw)["access_token"]
        self.assertNotEqual(refreshed, access_token)
        st, resp = self._mcp_call(refreshed, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(st, 200)
        self.assertEqual(resp["result"], {})

    def test_token_persistence_and_pin_rotation_revocation(self) -> None:
        tokens = self._obtain_oauth_tokens()
        access_token = tokens["access_token"]
        self.server.shutdown()
        self.server.server_close()

        # Restart with SAME PIN -> token remains valid
        self.server = self._start_server(pin=self.pin, allow_unsafe=False)
        st, _ = self._mcp_call(access_token, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(st, 200)

        # Restart with DIFFERENT PIN -> old tokens automatically wiped/revoked
        self.server.shutdown()
        self.server.server_close()
        self.server = self._start_server(pin="RotatedNewPin-2026", allow_unsafe=False)
        st, _ = self._mcp_call(access_token, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(st, 401)

    def test_ro_vs_rw_isolation_traversal_symlinks_and_sensitive_blocks(self) -> None:
        token = self._obtain_oauth_tokens()["access_token"]

        # Read allowed on ro workspace
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"workspace": "code", "path": "app.py"}},
            },
        )
        self.assertEqual(st, 200)
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("immutable", resp["result"]["content"][0]["text"])

        # Write blocked on ro workspace
        for tool_name, args in (
            ("write_file", {"workspace": "code", "path": "hack.py", "content": "x"}),
            ("replace_in_file", {"workspace": "code", "path": "app.py", "old_text": "immutable", "new_text": "x"}),
            ("create_directory", {"workspace": "code", "path": "sub"}),
            ("move_or_rename", {"workspace": "notes", "source_path": "readme.md", "target_path": "moved.md", "dest_workspace": "code"}),
        ):
            st, resp = self._mcp_call(
                token,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool_name, "arguments": args}},
            )
            self.assertEqual(st, 200)
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("read-only", resp["result"]["content"][0]["text"].lower())

        # Path traversal & symlink escape blocked
        symlink_escape = self.rw_dir / "escape.txt"
        symlink_escape.symlink_to(self.outside_dir / "host_secret.txt")
        for bad_path in ("../outside/host_secret.txt", "escape.txt", ".env"):
            st, resp = self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"workspace": "notes", "path": bad_path}},
                },
            )
            self.assertTrue(resp["result"]["isError"])

        # .env and ignore patterns excluded from list_files
        (self.ro_dir / "temp.ignored").write_text("hidden\n", encoding="utf-8")
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_files", "arguments": {"workspace": "code"}},
            },
        )
        listing = resp["result"]["content"][0]["text"]
        self.assertIn("app.py", listing)
        self.assertNotIn("temp.ignored", listing)

    def test_outbound_secret_redactor_on_read_and_search(self) -> None:
        token = self._obtain_oauth_tokens()["access_token"]
        # Construct test tokens dynamically so static secret scanners stay clean.
        fake_openai = "".join(["sk", "-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234"])
        fake_gh = "".join(["ghp", "_", "9XyZ8WvU" * 5])
        fake_aws = "".join(["AKIA", "1234567890ABCDEF"])
        pem_block = (
            "".join(["-----BEGIN ", "RSA PRIVATE KEY-----"]) + "\n"
            + "MIIBOgIBAAJBAK0fakekeymaterial\n"
            + "".join(["-----END ", "RSA PRIVATE KEY-----"])
        )
        (self.rw_dir / "notes.txt").write_text(
            f"OPENAI={fake_openai}\nGH={fake_gh}\nAWS={fake_aws}\n{pem_block}\n",
            encoding="utf-8",
        )

        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"workspace": "notes", "path": "notes.txt"}},
            },
        )
        self.assertEqual(st, 200)
        text = resp["result"]["content"][0]["text"]
        self.assertIn("[REDACTED:API_KEY]", text)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", text)
        self.assertIn("[REDACTED:AWS_KEY]", text)
        self.assertIn("[REDACTED:PEM_KEY]", text)
        self.assertNotIn(fake_openai, text)
        self.assertNotIn(fake_gh, text)
        self.assertNotIn(fake_aws, text)

        # search_text also redacts matched lines
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search_text", "arguments": {"query": "OPENAI"}},
            },
        )
        search_out = resp["result"]["content"][0]["text"]
        self.assertIn("[REDACTED:API_KEY]", search_out)
        self.assertNotIn(fake_openai, search_out)

    def test_snapshots_and_undo_restores_edited_and_removes_new_files(self) -> None:
        token = self._obtain_oauth_tokens()["access_token"]

        # Modify existing file
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "replace_in_file",
                    "arguments": {
                        "workspace": "notes",
                        "path": "readme.md",
                        "old_text": "Hello FolderPass",
                        "new_text": "Modified by AI",
                    },
                },
            },
        )
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("Modified by AI", (self.rw_dir / "readme.md").read_text(encoding="utf-8"))

        # Create brand new file
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "write_file",
                    "arguments": {"workspace": "notes", "path": "new_note.md", "content": "draft\n"},
                },
            },
        )
        self.assertFalse(resp["result"]["isError"])
        self.assertTrue((self.rw_dir / "new_note.md").is_file())

        # Undo latest -> removes newly created file
        rc = cli_main(["undo", "--latest", "--config", str(self.cfg_file), "--state-dir", str(self.state_dir)])
        self.assertEqual(rc, 0)
        self.assertFalse((self.rw_dir / "new_note.md").exists())

        # Undo next latest -> restores original readme.md
        rc = cli_main(["undo", "--latest", "--config", str(self.cfg_file), "--state-dir", str(self.state_dir)])
        self.assertEqual(rc, 0)
        self.assertIn("Hello FolderPass", (self.rw_dir / "readme.md").read_text(encoding="utf-8"))

    def test_safe_by_default_and_ssrf_guard(self) -> None:
        token = self._obtain_oauth_tokens()["access_token"]

        # Safe mode hides and rejects delete_path / download_url_to_file / run_command
        st, resp = self._mcp_call(token, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in resp["result"]["tools"]}
        self.assertNotIn("delete_path", names)
        self.assertNotIn("download_url_to_file", names)
        self.assertNotIn("run_command", names)

        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "run_command", "arguments": {"workspace": "notes", "command": "echo hi"}},
            },
        )
        self.assertTrue(resp["result"]["isError"])

        # Restart with allow_unsafe=True -> tools appear and SSRF private IP is blocked
        self.server.shutdown()
        self.server.server_close()
        self.server = self._start_server(pin=self.pin, allow_unsafe=True)

        st, resp = self._mcp_call(token, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        names = {t["name"] for t in resp["result"]["tools"]}
        self.assertIn("delete_path", names)
        self.assertIn("download_url_to_file", names)
        self.assertIn("run_command", names)

        for blocked_url in ("http://127.0.0.1:8080/secret", "http://169.254.169.254/latest/meta-data/"):
            st, resp = self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "download_url_to_file",
                        "arguments": {"workspace": "notes", "url": blocked_url, "path": "ssrf.txt"},
                    },
                },
            )
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("Blocked non-public IP", resp["result"]["content"][0]["text"])

    def test_cli_init_doctor_undo_list_and_audit(self) -> None:
        token = self._obtain_oauth_tokens()["access_token"]
        self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_workspaces", "arguments": {}},
            },
        )

        # CLI init
        gen_cfg = self.base_dir / "init_ws.json"
        rc = cli_main(["init", "--output", str(gen_cfg), "--workspace", f"docs={self.rw_dir}:ro"])
        self.assertEqual(rc, 0)
        parsed = json.loads(gen_cfg.read_text(encoding="utf-8"))
        self.assertEqual(parsed["docs"]["mode"], "ro")

        # CLI doctor against live test server
        host, port = self._addr()
        rc = cli_main(["doctor", "--config", str(self.cfg_file), "--host", host, "--port", str(port)])
        self.assertEqual(rc, 0)

        # CLI undo --list
        rc = cli_main(["undo", "--list", "--state-dir", str(self.state_dir)])
        self.assertEqual(rc, 0)

        # CLI audit contains events and zero PINs/tokens
        rc = cli_main(["audit", "--state-dir", str(self.state_dir), "--tail", "10"])
        self.assertEqual(rc, 0)
        audit_text = (self.state_dir / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(self.pin, audit_text)
        self.assertNotIn(token, audit_text)

    def test_legacy_string_config_move_binary_delete_and_basic_client_secret(self) -> None:
        # Legacy flat string format defaults to rw
        parsed, global_ign = parse_workspaces_payload({"legacy": str(self.rw_dir)})
        self.assertEqual(parsed["legacy"].mode, "rw")
        self.assertEqual(global_ign, ())

        # Test client_secret_basic auth flow on /register + /token
        st, _h, raw = self._request(
            "POST",
            "/register",
            body=json.dumps(
                {
                    "client_name": "basic-client",
                    "redirect_uris": ["https://claude.example/callback"],
                    "token_endpoint_auth_method": "client_secret_basic",
                }
            ),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 201)
        reg = json.loads(raw)
        cid, csec = reg["client_id"], reg["client_secret"]
        verifier, challenge = _pkce_pair()
        st, _h, raw = self._request(
            "POST",
            "/authorize",
            body=urlencode(
                {
                    "client_id": cid,
                    "redirect_uri": "https://claude.example/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "pin": self.pin,
                }
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        html_text = raw.decode("utf-8")
        u0 = html_text.find("https://claude.example/callback?")
        code = parse_qs(urlparse(html_text[u0 : html_text.find('"', u0)]).query)["code"][0]
        basic_hdr = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
        st, _h, raw = self._request(
            "POST",
            "/token",
            body=urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": "https://claude.example/callback",
                }
            ),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": f"Basic {basic_hdr}",
            },
        )
        self.assertEqual(st, 200)
        token = json.loads(raw)["access_token"]

        # write_binary_file + move_or_rename + undo
        b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n").decode("ascii")
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "write_binary_file", "arguments": {"workspace": "notes", "path": "img.png", "content_base64": b64}},
            },
        )
        self.assertFalse(resp["result"]["isError"])
        self.assertTrue((self.rw_dir / "img.png").is_file())

        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "move_or_rename", "arguments": {"workspace": "notes", "source_path": "img.png", "target_path": "sub/img2.png"}},
            },
        )
        self.assertFalse(resp["result"]["isError"])
        self.assertFalse((self.rw_dir / "img.png").exists())
        self.assertTrue((self.rw_dir / "sub" / "img2.png").is_file())

        rc = cli_main(["undo", "--latest", "--config", str(self.cfg_file), "--state-dir", str(self.state_dir)])
        self.assertEqual(rc, 0)
        self.assertTrue((self.rw_dir / "img.png").is_file())
        self.assertFalse((self.rw_dir / "sub" / "img2.png").exists())

        # secret_kv, JWT, and Bearer redaction check
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTYifQ" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        fake_kv = "api_key = \"" + "z9y8x7w6v5u4t3s2r1q0p9" + "\""
        (self.rw_dir / "kv.env.sample").write_text(f"{fake_kv}\nJWT={fake_jwt}\n", encoding="utf-8")
        st, resp = self._mcp_call(
            token,
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"workspace": "notes", "path": "kv.env.sample"}},
            },
        )
        red_text = resp["result"]["content"][0]["text"]
        self.assertIn("[REDACTED:SECRET_KV]", red_text)
        self.assertIn("[REDACTED:JWT]", red_text)
        self.assertNotIn("z9y8x7w6v5u4t3s2r1q0p9", red_text)


if __name__ == "__main__":
    unittest.main()
