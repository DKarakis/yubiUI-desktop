"""Rehearse SSH commit and tag signatures in a disposable, offline Git repository."""

import argparse
import os
import subprocess
import tempfile
import time
from pathlib import Path

EMAIL = "demo@example.invalid"


def split_signature(raw: bytes, kind: str) -> tuple[bytes, bytes]:
    """Extract the signed bytes of the two simple objects generated below."""
    if kind == "tag":
        payload, marker, rest = raw.partition(b"-----BEGIN SSH SIGNATURE-----")
        return payload, marker + rest
    headers, message = raw.split(b"\n\n", 1)
    retained, signature = [], []
    for line in headers.splitlines(keepends=True):
        if line.startswith(b"gpgsig "):
            signature.append(line[7:])
        elif line.startswith(b" ") and signature:
            signature.append(line[1:])
        else:
            retained.append(line)
    return b"".join(retained).rstrip(b"\n") + b"\n\n" + message, b"".join(
        signature
    ).rstrip(b"\n") + b"\n"


def rehearse(bin_dir: Path, algorithm: str):
    with tempfile.TemporaryDirectory(prefix="yubiui-git-") as temp:
        home = Path(temp)
        repo = home / "repo"
        repo.mkdir()
        sock = home / "agent.sock"
        kg = bin_dir / "ssh-keygen"
        public = home / "test.pub"
        trust = home / "allowed_signers"
        env = {
            "HOME": temp,
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
            "SSH_AUTH_SOCK": str(sock),
            "SSH_ASKPASS_REQUIRE": "never",
        }

        def run(*args, data=b"", reject=False):
            result = subprocess.run(
                args, env=env, cwd=repo, input=data, capture_output=True, timeout=25
            )
            if reject:
                if result.returncode == 0:
                    raise RuntimeError("Unexpected signature acceptance")
            else:
                result.check_returncode()
            return result.stdout

        run("git", "init", "--quiet", "--template=")
        config = (repo / ".git/config").read_bytes()
        options = {
            "user.name": "yubiUI signing demo",
            "user.email": EMAIL,
            "gpg.format": "ssh",
            "user.signingkey": str(public),
            "gpg.ssh.program": str(kg),
            "gpg.ssh.allowedSignersFile": str(trust),
        }
        git = ["git"]
        print(f"{algorithm} · temporary Git options", flush=True)
        for name, value in options.items():
            git.extend(["-c", f"{name}={value}"])
            print(name, "=", value.replace(temp, "<temporary directory>"), flush=True)
        run(kg, "-q", "-t", algorithm, "-C", "test", "-N", "", "-f", home / "test")
        trust.write_text(
            f'{EMAIL} namespaces="git" ' + public.read_text(), encoding="ascii"
        )
        agent = subprocess.Popen(
            [bin_dir / "ssh-agent", "-D", "-a", sock],
            env=env,
            cwd=home,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5
            while not sock.is_socket():
                if agent.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Temporary SSH agent unavailable")
                time.sleep(0.02)
            run(bin_dir / "ssh-add", home / "test")
            (home / "test").unlink()
            run(*git, "commit", "--allow-empty", "-S", "-m", "Temporary signing demo")
            run(*git, "tag", "-s", "demo", "-m", "Temporary signed tag")
        finally:
            agent.terminate()
            agent.wait(timeout=5)
        for kind, ref in (("commit", "HEAD"), ("tag", "demo")):
            run(*git, "verify-" + kind, ref)
            payload, signature = split_signature(
                run("git", "cat-file", kind, ref), kind
            )
            detached = home / (kind + ".sig")
            detached.write_bytes(signature)
            verify = [
                kg,
                "-Y",
                "verify",
                "-f",
                trust,
                "-I",
                EMAIL,
                "-s",
                detached,
                "-n",
            ]
            run(*verify, "git", data=payload)
            run(*verify, "git", data=payload + b"!", reject=True)
            run(*verify, "file", data=payload, reject=True)
            print(
                f"{kind} · Git and OpenSSH verification passed, changed bytes and wrong namespace rejected"
            )
        if (repo / ".git/config").read_bytes() != config:
            raise RuntimeError("Local configuration changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssh-bin", type=Path, default=Path("/usr/bin"))
    parser.add_argument("--hybrid", action="store_true")
    args = parser.parse_args()
    rehearse(
        args.openssh_bin.resolve(), "mldsa44-ed25519" if args.hybrid else "ed25519"
    )


if __name__ == "__main__":
    main()
