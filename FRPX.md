# MoeNetSSH

MoeNetSSH 基于 Portable OpenSSH 10.6p2，配合 FrpX 1.3.0 使用。Linux 软件包面向 Ubuntu 24.04，另提供 Ubuntu 22.04 amd64 版本，启用 Linux Audit 和 SELinux，需要系统账户 `sshd` 和目录 `/run/sshd`。macOS 软件包使用 Homebrew 的 `openssl@3` 和系统账户 `_sshd`。

两个平台均编译 OpenSSL、zlib、PAM、Kerberos 5、GSSAPI、PKCS#11、内置和独立 FIDO2 提供程序、libedit 与 ldns。请安装相应的运行库。

## 配置专用监听端口

将压缩包解压到暂存目录，检查配置后，将其中的 `opt/moenetssh` 和 `etc/moenetssh` 分别安装到对应目录。请保留原有 SSH 管理入口。压缩包不含主机密钥。请生成专用主机密钥，在独立的 sshd 配置中指定以下选项。

```text
ListenAddress 127.0.0.1
Port 22222
FrpcSocket /run/frpc/report.sock
FrpcKeyFile /etc/moenetssh/frpc.key
HostKey /etc/moenetssh/ssh_host_ed25519_key
PidFile /var/run/sshd-frpc.pid
PasswordAuthentication no
KbdInteractiveAuthentication no
PerSourcePenalties authfail:5s invaliduser:5s min:15s max:10m
```

在 frpc 配置中添加 TCP 代理。请保持 PROXY protocol 关闭。

```toml
[[proxies]]
name = "ssh-office"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22222
remotePort = 2222
```

为各服务设置环境变量，然后重新启动服务。请准备两把独立的随机密钥，每把包含 32 至 128 个非空白可打印 ASCII 字符。密钥文件权限设为 0600。将本机密钥分别保存到 sshd 配置中的 FrpcKeyFile 和 frpc 的 local.key，将上报密钥分别保存到 frpc 和 frps 的 report.key。

| 进程 | 环境变量 |
| --- | --- |
| frps | `FRPX_REPORT_KEY_FILE=/etc/frp/report.key` |
| frpc | `FRPX_BAN_SOCKET=/run/frpc/report.sock` |
| frpc | `FRPX_LOCAL_KEY_FILE=/etc/frp/local.key` |
| frpc | `FRPX_REPORT_KEY_FILE=/etc/frp/report.key` |

请让 frpc 独占套接字目录的写权限。sshd 需要访问套接字，通常由 root 启动。用 `/opt/moenetssh/sbin/sshd -t -f /etc/moenetssh/sshd_config` 检查配置，启动时使用同一路径和配置文件。请同时使用随包提供的 sshd-session 和 sshd-auth。

## 地址与处罚

设置 FrpcSocket 后，sshd 仅接收来自 127.0.0.1 或 ::1 的连接。sshd 根据连接两端的地址和端口向本机 frpc 查询来源。查询失败时关闭该连接。日志、来源地址限制和身份验证使用查询到的地址。未设置该变量时，sshd 使用系统提供的对端地址。

OpenSSH 根据 PerSourcePenalties 累计处罚时间，遵循 PerSourcePenaltyExemptList。处罚生效时，sshd 向 frpc 上报该 IP。frps 验证消息认证码、会话、时间戳和随机数后封禁一小时。请使用默认的单个地址掩码，避免多名访客共用处罚计数。SSH 的本地处罚时间和 frps 的封禁时间分别计算。上报失败不影响本地处罚。
