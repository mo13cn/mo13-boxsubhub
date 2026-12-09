# -*- coding: utf-8 -*-
"""把 TV 订阅清单管家推到目标机并重建容器。

用法：
    python _deploy/deploy.py

所有真实凭据都从项目根目录的 .env 读取（该文件已被 .gitignore 排除）。
若 .env 不存在，先复制模板：cp .env.example .env
"""
import os
import sys
import time

import paramiko

LOCAL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 部署机上放代码的目录，**不在仓库里写死** —— 那是各人 NAS 的私有目录结构，
# 写进来别人 clone 下来会往一个自己不存在的路径传，同时也把自己的盘符结构
# 公开在仓库里。改成从 .env 的 REMOTE_DIR 读；不填就落到部署用户的 home 下。
REMOTE_DIR_KEY = "REMOTE_DIR"

# 要下发的文件（相对项目根目录）。目标路径在连上机器后再拼，
# 因为默认值依赖对端的 $HOME。
FILES = [
    "server.js",
    "public/index.html",
    "Dockerfile",
    "docker-compose.yml",
    "README.md",
]

# 只下发运行参数，NAS 凭据留在本机
REMOTE_ENV_KEYS = ["HOST_IP", "PORT", "DEVICE_IP", "DEVICE_PORT", "AUTO_CHECK_HOURS", "CHECK_UPDATE"]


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


def shq(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"


def scrub(text, secret):
    """把密码从任何回显里抹掉。

    sudo 走的是 pty（get_pty=True），pty 默认开着 echo，往 stdin 写的密码会被
    原样回显到 stdout，于是 `print(out)` 会把 NAS 密码明文刷到终端和日志里。
    与其指望每处 print 都小心，不如在唯一的出口处统一擦掉。
    """
    if secret and secret in text:
        text = text.replace(secret, "***")
    return text


def main():
    env_path = os.path.join(LOCAL, ".env")
    env = load_env(env_path)
    if not env:
        print("找不到 .env，请先执行： cp .env.example .env  然后填上真实值")
        return 2

    host = env.get("NAS_HOST", "")
    user = env.get("NAS_USER", "")
    pwd = env.get("NAS_PASS", "")
    port = int(env.get("NAS_PORT", "22") or 22)
    if not (host and user and pwd):
        print(".env 里缺少 NAS_HOST / NAS_USER / NAS_PASS")
        return 2

    def run(cli, cmd, sudo=False, timeout=240):
        real = "sudo -S -p '' bash -lc %s" % shq(cmd) if sudo else "bash -lc %s" % shq(cmd)
        stdin, stdout, stderr = cli.exec_command(real, timeout=timeout, get_pty=sudo)
        if sudo:
            stdin.write(pwd + "\n")
            stdin.flush()
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        return stdout.channel.recv_exit_status(), scrub(out, pwd), scrub(err, pwd)

    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    print("连接 %s ..." % host)
    cli.connect(host, port=port, username=user, password=pwd, timeout=20)
    print("已连接")

    # 目标目录：优先用 .env 里的 REMOTE_DIR，没配就落到对端 $HOME/mo13-boxsubhub。
    # 一定要在对端解出 $HOME —— 在本地 expanduser 得到的是本机的家目录，不是 NAS 的。
    remote = env.get(REMOTE_DIR_KEY, "").strip()
    if remote:
        print("目标目录 %s（来自 .env 的 %s）" % (remote, REMOTE_DIR_KEY))
    else:
        code, oh, eh = run(cli, 'printf %s "$HOME"', sudo=False)
        home = (oh or "").strip()
        if code or not home:
            print("读不到对端 $HOME，请在 .env 里加一行 %s=<目标目录>" % REMOTE_DIR_KEY)
            return 2
        remote = home + "/mo13-boxsubhub"
        print("目标目录 %s（.env 没配 %s，用对端家目录）" % (remote, REMOTE_DIR_KEY))

    code, out, err = run(cli, "mkdir -p %s/public %s/data" % (remote, remote), sudo=True)
    if code:
        print("建目录失败", out, err)
        return 1

    sftp = cli.open_sftp()
    for src in FILES:
        dst = remote + "/" + src
        lp = os.path.join(LOCAL, src.replace("/", os.sep))
        print("上传 %-22s %6d B" % (src, os.path.getsize(lp)))
        sftp.put(lp, dst)

    # 只把运行参数写到目标机的 .env（不含 NAS 账号密码）
    lines = ["# 由 deploy.py 自动生成，只含运行参数"] + [
        "%s=%s" % (k, env[k]) for k in REMOTE_ENV_KEYS if env.get(k) not in (None, "")
    ]
    with sftp.open(remote + "/.env", "w") as f:
        f.write("\n".join(lines) + "\n")
    print("上传 %-22s %6d B（不含 NAS 凭据）" % (".env", len("\n".join(lines))))
    sftp.close()

    print("--- 重建容器 ---")
    code, out, err = run(
        cli, "cd %s && docker compose up -d --build 2>&1 | tail -30" % remote, sudo=True, timeout=600
    )
    print(out.strip() or err.strip())

    time.sleep(3)
    # 健康检查不能打 127.0.0.1：compose 里端口绑的是 ${HOST_IP}，
    # 回环地址根本没人监听，会误报「无响应」。先试 HOST_IP，不行再退回回环。
    probe_host = env.get("HOST_IP", "").strip() or "127.0.0.1"
    code, out, err = run(
        cli,
        "docker ps --filter name=mo13-boxsubhub --format '{{.Names}}  {{.Status}}  {{.Image}}'; "
        "echo '--- 端口监听 ---'; ss -lntp 2>/dev/null | grep ':%s ' || echo '没在监听！'; "
        "echo '--- health ---'; curl -s -m 5 http://%s:%s/health || echo 'health 无响应'"
        % (env.get("PORT", "8899"), probe_host, env.get("PORT", "8899")),
        sudo=True,
    )
    print(out.strip() or err.strip())
    cli.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
