"""Exercise real Cognito tokens through the gateway, then delete all temporary test identities."""

import argparse
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--expected-account", required=True)
    parser.add_argument("--pool-id", required=True)
    parser.add_argument("--cadastro-url", required=True)
    args = parser.parse_args()
    if not os.environ.get("INTERNAL_SERVICE_TOKEN"):
        parser.error("INTERNAL_SERVICE_TOKEN must match the disposable Cadastro test instance")
    binary = Path(__file__).resolve().parents[1] / "target/debug/gateway-service"
    if not binary.is_file():
        parser.error("Run cargo build --locked first")

    def aws(service: str, operation: str, payload: dict | None = None) -> dict:
        command = ["aws", service, operation, "--profile", args.profile, "--no-cli-pager", "--output", "json"]
        with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8") as request_file:
            if payload is not None:
                json.dump(payload, request_file)
                request_file.flush()
                command += ["--cli-input-json", "file://" + request_file.name]
            result = subprocess.run(command, capture_output=True, text=True, timeout=45)
        if result.returncode:
            code = re.search(r"\((\w+)\)", result.stderr)
            reason = code.group(1) if code else "CLI error"
            raise RuntimeError(f"AWS {service}:{operation} failed ({reason}); credentials and response withheld")
        return json.loads(result.stdout) if result.stdout.strip() else {}

    account = aws("sts", "get-caller-identity")["Account"]
    if account != args.expected_account:
        raise RuntimeError("AWS account differs from --expected-account; no resources changed")
    region = subprocess.check_output(["aws", "configure", "get", "region", "--profile", args.profile], text=True).strip()
    if not args.pool_id.startswith(region + "_"):
        raise RuntimeError("Pool and profile regions differ; no resources changed")
    groups = aws("cognito-idp", "list-groups", {"UserPoolId": args.pool_id})["Groups"]
    if not any(group["GroupName"] == "User" for group in groups):
        raise RuntimeError("The administrator-managed User group must exist first")

    name = "gateway-auth-smoke-" + uuid.uuid4().hex
    username = name + "@example.invalid"
    password = "Aa1!" + secrets.token_urlsafe(24)
    client_id = None
    user_created = False
    gateway = None
    cleanup_errors = []
    with tempfile.TemporaryFile(mode="w+t") as logs:
        try:
            client = aws("cognito-idp", "create-user-pool-client", {
                "UserPoolId": args.pool_id, "ClientName": name, "GenerateSecret": False,
                "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
                "PreventUserExistenceErrors": "ENABLED", "EnableTokenRevocation": True,
                "AccessTokenValidity": 15, "IdTokenValidity": 15,
                "TokenValidityUnits": {"AccessToken": "minutes", "IdToken": "minutes"},
            })["UserPoolClient"]
            client_id = client["ClientId"]
            aws("cognito-idp", "admin-create-user", {"UserPoolId": args.pool_id, "Username": username,
                "MessageAction": "SUPPRESS", "TemporaryPassword": password,
                "UserAttributes": [{"Name": "email", "Value": username}]})
            user_created = True
            aws("cognito-idp", "admin-set-user-password", {"UserPoolId": args.pool_id,
                "Username": username, "Password": password, "Permanent": True})

            def authenticate() -> dict:
                result = aws("cognito-idp", "initiate-auth", {"ClientId": client_id,
                    "AuthFlow": "USER_PASSWORD_AUTH", "AuthParameters": {"USERNAME": username, "PASSWORD": password}})
                if "AuthenticationResult" not in result:
                    raise RuntimeError("Unexpected Cognito challenge; test identities will be cleaned up")
                return result["AuthenticationResult"]

            no_group = authenticate()
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            base = f"http://127.0.0.1:{port}"
            env = os.environ.copy()
            env.update({"GATEWAY_BIND_ADDR": f"127.0.0.1:{port}",
                "COGNITO_ISSUER": f"https://cognito-idp.{region}.amazonaws.com/{args.pool_id}",
                "COGNITO_APP_CLIENT_ID": client_id, "CADASTRO_SERVICE_URL": args.cadastro_url,
                "RUST_LOG": "info"})
            gateway = subprocess.Popen([str(binary)], env=env, stdout=logs, stderr=logs)

            def status(path: str, token: str | None = None, extra: dict | None = None) -> int:
                headers = {"Authorization": "Bearer " + token} if token else {}
                headers.update(extra or {})
                try:
                    with urllib.request.urlopen(urllib.request.Request(base + path, headers=headers), timeout=10) as response:
                        return response.status
                except urllib.error.HTTPError as error:
                    error.close()
                    return error.code

            deadline = time.monotonic() + 10
            while True:
                try:
                    assert status("/health") == 200
                    break
                except urllib.error.URLError:
                    if gateway.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Gateway did not become healthy; inspect local configuration") from None
                    time.sleep(0.1)
            assert status("/v1/propostas") == 401
            assert status("/v1/propostas", no_group["AccessToken"]) == 403
            aws("cognito-idp", "admin-add-user-to-group", {"UserPoolId": args.pool_id,
                "Username": username, "GroupName": "User"})
            tokens = authenticate()
            access = tokens["AccessToken"]
            assert status("/v1/propostas?limite=1", access,
                {"X-User-Id": "forged", "X-User-Role": "servico", "X-Internal-Token": "forged"}) == 200
            assert status("/v1/eventos", access, {"X-Service-Name": "worker-service"}) == 403
            assert status("/v1/propostas", tokens["IdToken"]) == 401
            prefix, signature = access.rsplit(".", 1)
            tampered = prefix + "." + ("B" if signature[0] == "A" else "A") + signature[1:]
            assert status("/v1/propostas", tampered) == 401
            aws("cognito-idp", "admin-remove-user-from-group", {"UserPoolId": args.pool_id,
                "Username": username, "GroupName": "User"})
            assert status("/v1/propostas", authenticate()["AccessToken"]) == 403
            assert status("/v1/propostas", access) == 200
            print("Live Cognito -> gateway -> Cadastro verified: User access, missing group, ID token, tampering, spoofing and machine isolation.")
            print("Confirmed offline-verification limitation: an already-issued access token survives group removal until expiry.")
        finally:
            if gateway is not None:
                gateway.terminate()
                try:
                    gateway.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait()
            for operation, payload in [
                ("admin-delete-user", {"UserPoolId": args.pool_id, "Username": username}) if user_created else (None, None),
                ("delete-user-pool-client", {"UserPoolId": args.pool_id, "ClientId": client_id}) if client_id else (None, None),
            ]:
                if operation:
                    try:
                        aws("cognito-idp", operation, payload)
                    except (RuntimeError, subprocess.TimeoutExpired):
                        cleanup_errors.append(operation)
            if cleanup_errors:
                raise RuntimeError("Temporary identity cleanup failed: " + ", ".join(cleanup_errors))
            print("Temporary Cognito user and client removed; gateway test process stopped.")


if __name__ == "__main__":
    main()
