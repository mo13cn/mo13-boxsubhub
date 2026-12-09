# -*- coding: utf-8 -*-
"""发布前自检 —— 提交 / push 之前跑一遍。

用法：
    python _deploy/preflight.py

它做什么：
  1. 从 .env 读出你本机的真实敏感值（密码、账号、内网 IP），
     然后在整个项目里搜这些值有没有漏进"会被提交的文件"。
  2. 扫通用敏感模式：私网 IP、外部订阅地址、密钥形态。
  3. 如果目录已是 git 仓库，检查 .env / data/ 等有没有被误跟踪。

脚本自身不含任何秘密（值都从 .env 读），所以可以安全入库。

退出码：0 = 干净可发布；1 = 有命中，先处理。
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEXT_EXT = {".js", ".mjs", ".json", ".md", ".yml", ".yaml", ".py", ".html", ".css",
            ".txt", ".example", ".sh", ".conf", ""}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".idea", ".vscode", "data"}
SKIP_FILES = {".env", "_state.json", "_merged.json", "_m.json", "_dev.json", "_devices.json"}
SKIP_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".apk", ".jar", ".zip", ".pyc")

# 公认的占位地址，出现在模板/文档里属正常
IP_WHITELIST = {"192.168.1.100", "192.168.1.1", "192.168.0.1", "10.0.0.1", "127.0.0.1"}

# 通用敏感模式（不含具体值）
PATTERNS = [
    (re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
                r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"), "私网 IP"),
    (re.compile(r"https?://[^\s\"')]*\.(?:top|xyz|cyou|icu|buzz|cf|ml|ga)\b"), "疑似外部资源站域名"),
    (re.compile(r"(?:ghp_|github_pat_|gho_)[A-Za-z0-9_]{20,}"), "GitHub token"),
    (re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*[\"'][^\"']{6,}[\"']"),
     "疑似硬编码口令"),
]


def load_env(path):
    env = {}
    if not os.path.exists(path):
        return env
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            env[k] = v
    return env


def walk_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name in SKIP_FILES or name.startswith(".env"):
                continue
            if name.lower().endswith(SKIP_SUFFIX):
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_EXT:
                continue
            yield os.path.join(dirpath, name)


def main():
    env = load_env(os.path.join(ROOT, ".env"))
    if not env:
        print("⚠ 没找到 .env —— 无法比对真实值。先 cp .env.example .env 并填上。\n")

    # 要搜的真实值：跳过太短或太通用的（如 PORT=8899 会到处误报）
    secrets = {}
    for k in ("NAS_HOST", "NAS_USER", "NAS_PASS", "HOST_IP", "DEVICE_IP"):
        v = env.get(k, "")
        if v and len(v) >= 4:
            secrets[k] = v

    hits = []
    scanned = 0
    for path in walk_files():
        rel = os.path.relpath(path, ROOT)
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for no, line in enumerate(lines, 1):
            for k, v in secrets.items():
                if v in line:
                    hits.append((rel, no, "真实值 %s" % k, line.strip()[:90]))
            for pat, label in PATTERNS:
                m = pat.search(line)
                if not m:
                    continue
                if label == "私网 IP" and m.group(0) in IP_WHITELIST:
                    continue
                hits.append((rel, no, label, line.strip()[:90]))

    print("扫描 %d 个文本文件，比对 %d 项真实凭据\n" % (scanned, len(secrets)))

    # git 跟踪检查
    tracked_bad = []
    if os.path.isdir(os.path.join(ROOT, ".git")):
        try:
            out = subprocess.run(
                ["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, timeout=30
            ).stdout
            files = [x for x in out.splitlines() if x]
            print("git 已跟踪 %d 个文件" % len(files))
            for f in files:
                if f == ".env" or f.startswith("data/") or f.endswith((".png", ".jar", ".apk")):
                    tracked_bad.append(f)
            if not files:
                print("（空仓库，尚未提交任何文件）")
            print()
        except Exception as e:  # noqa: BLE001
            print("git 检查跳过：", e, "\n")
    else:
        print("目录还不是 git 仓库（尚未 git init）\n")

    if tracked_bad:
        print("❌ 以下敏感文件已被 git 跟踪，必须移出：")
        for f in tracked_bad:
            print("   ", f)
        print("   处理： git rm --cached <文件>\n")

    if hits:
        print("❌ 发现 %d 处可疑内容：" % len(hits))
        last = None
        for rel, no, label, text in hits:
            if rel != last:
                print("\n  %s" % rel)
                last = rel
            print("    L%-4d [%s] %s" % (no, label, text))
        print("\n处理原则：")
        print("  · 真实凭据 → 移到 .env，代码里改读环境变量")
        print("  · 内网 IP   → 换占位（如 IP_WHITELIST 里那几个）")
        print("  · 外部源域名 → 换 example.com")
        return 1

    if tracked_bad:
        return 1

    print("✅ 未发现泄露。可以提交。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
