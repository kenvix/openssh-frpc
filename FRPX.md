# MoeNetSSH

MoeNetSSH 基于 Portable OpenSSH 10.6p2，配合 FrpX 1.3.0 使用。Linux 软件包启用 Linux Audit 和 SELinux，需要系统账户 `sshd` 和目录 `/run/sshd`。macOS 软件包使用 Homebrew 的 `openssl@3` 和系统账户 `_sshd`。

两个平台均编译 OpenSSL、zlib、PAM、Kerberos 5、GSSAPI、PKCS#11、内置和独立 FIDO2 提供程序、libedit 与 ldns。请安装相应的运行库。

## Debian 和 Ubuntu 安装与升级

| 发行版 | 架构 |
| --- | --- |
| Debian 12、13 | amd64、arm64 |
| Ubuntu 22.04 | amd64 |
| Ubuntu 24.04、26.04 | amd64、arm64 |

从 Release 选择匹配发行版、系统版本和 CPU 架构的 `.deb`。在文件所在目录执行 `sudo apt install ./moenetssh_版本_架构.deb`。升级时指定新版本的文件即可。可用 `dpkg-query -W moenetssh` 查看已安装的版本。

软件包将程序安装到 `/opt/moenetssh`，服务单元安装到 `/usr/lib/systemd/system`。系统的 openssh-server 提供 PAM 配置和特权分离账户。管理员在 `/etc/moenetssh` 维护本站配置，示例位于 `/usr/share/doc/moenetssh/examples`。安装时保留原 SSH 服务，不自动启用新监听端口。升级时仅重新加载正在运行的 MoeNetSSH 服务。

| 服务 | 配置 | 用途 |
| --- | --- | --- |
| moenetssh-direct.service | /etc/moenetssh/direct.conf | 使用系统提供的对端地址 |
| moenetssh.service | /etc/moenetssh/sshd_config | 查询 frpc 转发连接的来源地址 |

替换直连服务前，先在独立端口验证主机密钥、用户权限和登录，并准备定时回退。确认原管理端口可以重新登录后，再停用原有的 ssh.service 和 ssh.socket。卸载前请先恢复可用的管理入口。

## 配置专用监听端口

如使用 tar.gz 发行包，请将压缩包解压到暂存目录，检查配置后，将其中的 `opt/moenetssh` 和 `etc/moenetssh` 分别安装到对应目录。请保留原有 SSH 管理入口。压缩包不含主机密钥。请生成专用主机密钥，在独立的 sshd 配置中指定以下选项。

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
