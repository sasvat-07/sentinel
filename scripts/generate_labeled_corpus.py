#!/usr/bin/env python3
"""Generate the labeled synthetic corpus used to score accuracy.

Unlike generate_corpus.py (built for timing), this mixes secrets with realistic decoys: UUIDs,
digests, lock files, placeholders, environment lookups and test data. All secrets are random.
Writes labels.csv (file,line,kind) next to the tree; every other line is not a secret.
"""

from __future__ import annotations

import argparse
import base64
import csv
import random
import string
import uuid
from pathlib import Path

LOWER, UPPER, DIGITS, HEX = string.ascii_lowercase, string.ascii_uppercase, string.digits, "0123456789abcdef"
ALNUM = string.ascii_letters + DIGITS
WORDS = """order invoice customer worker cache billing report session route handler buffer index
payment profile device region shard queue metric event stream filter window status""".split()


class Gen:
    def __init__(self, seed: int):
        self.r = random.Random(seed)

    def chars(self, alphabet: str, n: int) -> str:
        return "".join(self.r.choices(alphabet, k=n))

    def word(self) -> str:
        return self.r.choice(WORDS)

    def password(self) -> str:
        """Passwords people really choose: random, or words with digits and symbols."""
        style = self.r.randrange(3)
        if style == 0:
            return self.chars(ALNUM + "!#%*-_", self.r.randint(10, 20))
        if style == 1:
            return self.word().capitalize() + self.r.choice("!@#_-") + self.chars(DIGITS, 4)
        return f"{self.word()}-{self.word()}-{self.chars(DIGITS, 2)}"

    # (kind, value) for credentials with a recognizable format
    def provider(self) -> tuple[str, str]:
        c = self.chars
        return self.r.choice(
            [
                lambda: ("aws-id", "AKIA" + c(UPPER + "234567", 16)),
                lambda: ("github", "ghp_" + c(ALNUM, 36)),
                lambda: ("github", "github_pat_" + c(ALNUM, 22) + "_" + c(ALNUM, 59)),
                lambda: ("gitlab", "glpat-" + c(ALNUM + "-_", 20)),
                lambda: ("slack", f"xoxb-{c(DIGITS, 12)}-{c(DIGITS, 13)}-{c(ALNUM, 24)}"),
                lambda: ("stripe", "sk_live_" + c(ALNUM, self.r.choice([24, 99]))),
                lambda: ("google", "AIza" + c(ALNUM + "-_", 35)),
                lambda: ("sendgrid", f"SG.{c(ALNUM + '-_', 22)}.{c(ALNUM + '-_', 43)}"),
                lambda: ("npm", "npm_" + c(ALNUM, 36)),
                lambda: ("openai", f"sk-proj-{c(ALNUM + '-_', 74)}T3BlbkFJ{c(ALNUM + '-_', 74)}"),
                lambda: ("anthropic", f"sk-ant-api03-{c(ALNUM + '-_', 93)}AA"),
                lambda: ("telegram", f"{c('123456789', 1)}{c(DIGITS, 9)}:AA{c(ALNUM + '-_', 33)}"),
                lambda: ("digitalocean", "dop_v1_" + c(HEX, 64)),
                lambda: ("huggingface", "hf_" + c(string.ascii_letters, 34)),
                lambda: ("jwt", self.jwt()),
            ]
        )()

    def jwt(self) -> str:
        enc = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
        return ".".join(
            [
                enc('{"alg":"HS256","typ":"JWT"}'),
                enc(f'{{"sub":"{self.chars(DIGITS, 8)}","name":"{self.word()}","iat":17{self.chars(DIGITS, 8)}}}'),
                self.chars(ALNUM + "-_", 43),
            ]
        )

    def random_token(self) -> str:
        n = self.r.choice([24, 32, 40, 64])
        return self.r.choice([self.chars(ALNUM, n), self.chars(HEX, n), self.chars(ALNUM + "+/", 43) + "="])

    # ---- lines holding a secret
    def secret_line(self, ext: str) -> tuple[str, str]:
        roll = self.r.random()
        if roll < 0.40:
            kind, value = self.provider()
            name = self.r.choice(["token", "apiKey", "KEY", "client", "credentials", "x", "auth_value"])
        elif roll < 0.65:
            kind, value = "token", self.random_token()
            name = self.r.choice(["api_key", "secretKey", "AUTH_TOKEN", "client_secret", "accessToken",
                                  "SIGNING_KEY", "webhook_secret", "session_token"])
        elif roll < 0.88:
            kind, value = "password", self.password()
            name = self.r.choice(["password", "DB_PASSWORD", "smtpPassword", "admin_passwd", "db_pass",
                                  "userPwd", "passphrase"])
        else:
            return self.other_secret()
        return kind, self.assign(ext, name, value)

    def other_secret(self) -> tuple[str, str]:
        user, host = self.word(), f"{self.word()}.internal.net"
        pw = self.chars(ALNUM, 16)
        return self.r.choice(
            [
                ("private-key", "-----BEGIN " + self.r.choice(["RSA ", "EC ", "", "OPENSSH "]) + "PRIVATE KEY-----"),
                ("db-url", f"DATABASE_URL=postgres://{user}:{pw}@{host}:5432/app"),
                ("db-url", f'mongo = "mongodb+srv://{user}:{pw}@{host}/app"'),
                ("conn-string", f'conn = "Server={host};Database=app;User Id={user};Password={pw};"'),
                ("url", f"git clone https://{user}:{pw}@{host}/repo.git"),
                ("header", f'curl -H "Authorization: Bearer {self.chars(ALNUM, 40)}" https://{host}/v1'),
                ("cli-arg", f"mysql -h {host} -u {user} --password={pw} app"),
                ("bare", f'client.connect("{user}", "{self.chars(ALNUM, 32)}")'),
            ]
        )

    def assign(self, ext: str, name: str, value: str) -> str:
        forms = {
            ".py": [f'{name} = "{value}"', f"{name} = '{value}'", f'config["{name}"] = "{value}"',
                    f'{name}: str = "{value}"', f'client = Client({name}="{value}")'],
            ".js": [f'const {name} = "{value}";', f"  {name}: '{value}',", f'  "{name}": "{value}",',
                    f"process.env.{name} = `{value}`;"],
            ".java": [f'private static final String {name} = "{value}";', f'props.put("{name}", "{value}");'],
            ".go": [f'{name} := "{value}"', f'\t{name}: "{value}",'],
            ".yaml": [f"  {name}: {value}", f'  {name}: "{value}"'],
            ".env": [f"{name.upper()}={value}", f'export {name}="{value}"'],
            ".json": [f'  "{name}": "{value}",'],
            ".properties": [f"app.{name}={value}", f"{name} = {value}"],
            ".tf": [f'  {name} = "{value}"'],
        }[ext]
        line = self.r.choice(forms)
        if ext in (".py", ".yaml") and self.r.random() < 0.08:
            return "# " + line.strip()
        return line

    # ---- lines that only look like secrets
    def decoy_line(self, ext: str) -> str:
        c, w = self.chars, self.word()
        secretish = self.r.choice(["password", "apiKey", "secret", "auth_token", "DB_PASS"])
        env = {".py": f'os.environ["{secretish.upper()}"]', ".js": f"process.env.{secretish.upper()}",
               ".java": f'System.getenv("{secretish}")', ".go": f'os.Getenv("{secretish}")'}
        options = [
            self.assign(ext, f"{w}_id", str(uuid.UUID(int=self.r.getrandbits(128)))),
            self.assign(ext, "commit", c(HEX, 40)),
            self.assign(ext, "sha256", c(HEX, 64)),
            self.assign(ext, f"{w}_etag", c(HEX, 32)),
            self.assign(ext, "integrity", "sha512-" + c(ALNUM + "+/", 86) + "=="),
            self.assign(ext, "image", f"registry.example.net/{w}@sha256:{c(HEX, 64)}"),
            self.assign(ext, "icon", "data:image/png;base64," + c(ALNUM + "+/", 120)),
            self.assign(ext, "url", f"https://files.example.net/packages/{c(HEX, 2)}/{c(HEX, 2)}/{c(HEX, 60)}/{w}.whl"),
            self.assign(ext, secretish, self.r.choice(["changeme", "<your-token>", "xxxxxxxxxxxxxxxx", "YOUR_API_KEY",
                                                       "********", "${" + secretish.upper() + "}", "example-value"])),
            self.assign(ext, secretish + "_field", w),
            self.assign(ext, "tokenizer", f"{w}-base-uncased"),
            self.assign(ext, "max_tokens", str(self.r.randint(100, 9000))),
            self.assign(ext, "public_key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB" + c(ALNUM + "+/", 60)),
            self.assign(ext, "password_reset_url", f"/account/{w}/reset"),
            self.assign(ext, "alphabet", string.ascii_letters + DIGITS),
        ]
        if ext in env:
            options += [f"{secretish} = {env[ext]}", f"{secretish} = config.{w}.{secretish}",
                        f"{secretish} = get_{w}_{secretish}(user)", f"if ({secretish} == null) return;"]
        return self.r.choice(options)

    def plain_line(self, ext: str) -> str:
        a, b = self.word(), self.word()
        return self.r.choice(
            [f"{a}_{b} = {self.r.randint(0, 999)}", "", f"# {a} {b}" if ext in (".py", ".yaml", ".env") else f"// {a} {b}",
             self.assign(ext, f"{a}_name", b), self.assign(ext, "timeout", str(self.r.randint(1, 60)))])


EXTS = [".py", ".js", ".java", ".go", ".yaml", ".env", ".json", ".properties", ".tf"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--files", type=int, default=600)
    args = ap.parse_args()

    g = Gen(args.seed)
    labels = []
    for i in range(args.files):
        ext = g.r.choice(EXTS)
        in_tests = g.r.random() < 0.15
        rel = Path("tests" if in_tests else g.r.choice(["src", "config", "deploy", "services/api"]))
        rel /= f"{g.word()}_{i:04d}{ext}"
        lines = []
        for _ in range(g.r.randint(30, 90)):
            roll = g.r.random()
            if roll < 0.02:
                if in_tests:
                    # Made-up passwords in tests are not leaks.
                    lines.append(g.assign(ext, "password", g.password()))
                else:
                    kind, line = g.secret_line(ext)
                    lines.append(line)
                    labels.append((rel.as_posix(), len(lines), kind))
            else:
                lines.append(g.decoy_line(ext) if roll < 0.17 else g.plain_line(ext))
        path = args.out / "tree" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with open(args.out / "labels.csv", "w", newline="", encoding="utf-8") as f:
        out = csv.writer(f, lineterminator="\n")
        out.writerow(["file", "line", "kind"])
        out.writerows(labels)
    print(f"{args.files} files, {len(labels)} secrets -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
