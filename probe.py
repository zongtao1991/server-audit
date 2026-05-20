"""SSH 远程探测模块 — 连接目标服务器采集系统信息"""

import logging
import os
from typing import Any

import paramiko

logger = logging.getLogger(__name__)


class ServerProbe:
    """SSH 远程探测器"""

    def __init__(self, host: str, port: int = 22, username: str = "root",
                 password: str | None = None, key_file: str | None = None,
                 timeout: int = 30, name: str = ""):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_file = key_file
        self.timeout = timeout
        self.name = name or host
        self.client: paramiko.SSHClient | None = None
        self.distro: str = ""  # centos/rocky/ubuntu/debian

    def connect(self) -> bool:
        """建立 SSH 连接"""
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs: dict[str, Any] = {
                "hostname": self.host,
                "port": self.port,
                "username": self.username,
                "timeout": self.timeout,
            }
            if self.key_file and os.path.exists(os.path.expanduser(self.key_file)):
                kwargs["key_filename"] = os.path.expanduser(self.key_file)
            elif self.password:
                kwargs["password"] = self.password
            self.client.connect(**kwargs)
            logger.info(f"[{self.name}] SSH 连接成功")
            return True
        except Exception as e:
            logger.error(f"[{self.name}] SSH 连接失败: {e}")
            return False

    def close(self):
        if self.client:
            self.client.close()

    def exec_cmd(self, cmd: str, timeout: int = 15) -> str:
        """执行远程命令，返回 stdout"""
        if not self.client:
            return ""
        try:
            _, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
            return stdout.read().decode("utf-8", errors="replace").strip()
        except Exception as e:
            logger.debug(f"[{self.name}] 命令执行失败 [{cmd}]: {e}")
            return ""

    def detect_distro(self) -> str:
        """检测 Linux 发行版"""
        release = self.exec_cmd("cat /etc/os-release 2>/dev/null")
        release_lower = release.lower()
        if "centos" in release_lower:
            self.distro = "centos"
        elif "rocky" in release_lower:
            self.distro = "rocky"
        elif "ubuntu" in release_lower:
            self.distro = "ubuntu"
        elif "debian" in release_lower:
            self.distro = "debian"
        elif "red hat" in release_lower or "rhel" in release_lower:
            self.distro = "rhel"
        elif "alma" in release_lower:
            self.distro = "alma"
        else:
            self.distro = "unknown"
        return self.distro

    def probe_all(self) -> dict[str, Any]:
        """采集所有信息"""
        if not self.connect():
            return {"error": f"SSH 连接失败: {self.host}", "host": self.host, "name": self.name}

        try:
            self.detect_distro()
            data: dict[str, Any] = {
                "host": self.host,
                "port": self.port,
                "name": self.name,
                "distro": self.distro,
                "system": self._probe_system(),
                "users": self._probe_users(),
                "ssh": self._probe_ssh(),
                "network": self._probe_network(),
                "services": self._probe_services(),
                "security": self._probe_security(),
                "files": self._probe_file_permissions(),
                "password_policy": self._probe_password_policy(),
                "logging": self._probe_logging(),
                "patches": self._probe_patches(),
            }
            return data
        finally:
            self.close()

    def _probe_system(self) -> dict[str, str]:
        return {
            "hostname": self.exec_cmd("hostname"),
            "os_release": self.exec_cmd("cat /etc/os-release 2>/dev/null"),
            "kernel": self.exec_cmd("uname -r"),
            "arch": self.exec_cmd("uname -m"),
            "uptime": self.exec_cmd("uptime -p 2>/dev/null || uptime"),
            "cpu": self.exec_cmd("lscpu | head -20"),
            "memory": self.exec_cmd("free -h"),
            "disk": self.exec_cmd("df -h"),
            "ip_addr": self.exec_cmd("hostname -I 2>/dev/null || ip addr show | grep 'inet ' | awk '{print $2}'"),
        }

    def _probe_users(self) -> dict[str, str]:
        return {
            "passwd": self.exec_cmd("cat /etc/passwd"),
            "shadow_perms": self.exec_cmd("ls -la /etc/shadow 2>/dev/null"),
            "shadow_content": self.exec_cmd("cat /etc/shadow 2>/dev/null"),
            "group": self.exec_cmd("cat /etc/group"),
            "sudoers": self.exec_cmd("cat /etc/sudoers 2>/dev/null"),
            "sudoers_d": self.exec_cmd("cat /etc/sudoers.d/* 2>/dev/null"),
            "login_defs": self.exec_cmd("cat /etc/login.defs"),
            "uid0_users": self.exec_cmd("awk -F: '$3==0{print $1}' /etc/passwd"),
            "empty_passwd": self.exec_cmd("awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null"),
            "nologin_check": self.exec_cmd("grep -v '/nologin\\|/false\\|/sync\\|/shutdown\\|/halt' /etc/passwd | grep -v '^root:'"),
        }

    def _probe_ssh(self) -> dict[str, str]:
        return {
            "sshd_config": self.exec_cmd("cat /etc/ssh/sshd_config 2>/dev/null"),
            "sshd_config_d": self.exec_cmd("cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null"),
            "ssh_version": self.exec_cmd("ssh -V 2>&1"),
            "sshd_status": self.exec_cmd("systemctl is-active sshd 2>/dev/null || systemctl is-active ssh 2>/dev/null"),
        }

    def _probe_network(self) -> dict[str, str]:
        return {
            "listening_ports": self.exec_cmd("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null"),
            "iptables": self.exec_cmd("iptables -L -n 2>/dev/null"),
            "iptables_policy": self.exec_cmd("iptables -S 2>/dev/null | head -5"),
            "firewalld_status": self.exec_cmd("systemctl is-active firewalld 2>/dev/null"),
            "firewalld_zones": self.exec_cmd("firewall-cmd --list-all 2>/dev/null"),
            "ufw_status": self.exec_cmd("ufw status verbose 2>/dev/null"),
            "tcp_syncookies": self.exec_cmd("sysctl net.ipv4.tcp_syncookies 2>/dev/null"),
            "ip_forward": self.exec_cmd("sysctl net.ipv4.ip_forward 2>/dev/null"),
            "icmp_redirect": self.exec_cmd("sysctl net.ipv4.conf.all.accept_redirects 2>/dev/null"),
            "source_route": self.exec_cmd("sysctl net.ipv4.conf.all.accept_source_route 2>/dev/null"),
            "rp_filter": self.exec_cmd("sysctl net.ipv4.conf.all.rp_filter 2>/dev/null"),
            "send_redirects": self.exec_cmd("sysctl net.ipv4.conf.all.send_redirects 2>/dev/null"),
        }

    def _probe_services(self) -> dict[str, str]:
        return {
            "running_services": self.exec_cmd("systemctl list-units --type=service --state=running --no-pager 2>/dev/null"),
            "enabled_services": self.exec_cmd("systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null"),
            "telnet_check": self.exec_cmd("systemctl is-active telnet.socket xinetd 2>/dev/null; rpm -q telnet-server 2>/dev/null; dpkg -l telnetd 2>/dev/null"),
            "rsh_check": self.exec_cmd("rpm -q rsh-server 2>/dev/null; dpkg -l rsh-server 2>/dev/null"),
            "tftp_check": self.exec_cmd("rpm -q tftp-server 2>/dev/null; dpkg -l tftpd 2>/dev/null"),
            "rlogin_check": self.exec_cmd("rpm -q rsh-server 2>/dev/null | grep rlogin; which rlogin 2>/dev/null"),
        }

    def _probe_security(self) -> dict[str, str]:
        return {
            "selinux_status": self.exec_cmd("getenforce 2>/dev/null"),
            "selinux_config": self.exec_cmd("cat /etc/selinux/config 2>/dev/null"),
            "apparmor_status": self.exec_cmd("apparmor_status 2>/dev/null | head -5"),
            "auditd_status": self.exec_cmd("systemctl is-active auditd 2>/dev/null"),
            "auditd_rules": self.exec_cmd("auditctl -l 2>/dev/null"),
            "auditd_conf": self.exec_cmd("cat /etc/audit/auditd.conf 2>/dev/null"),
            "audit_rules_file": self.exec_cmd("cat /etc/audit/rules.d/*.rules 2>/dev/null; cat /etc/audit/audit.rules 2>/dev/null"),
            "clamav_check": self.exec_cmd("clamd --version 2>/dev/null; clamscan --version 2>/dev/null; rpm -q clamav 2>/dev/null; dpkg -l clamav 2>/dev/null"),
            "clamav_freshclam": self.exec_cmd("ls -la /var/lib/clamav/daily.* 2>/dev/null | head -3"),
            "clamav_cron": self.exec_cmd("crontab -l 2>/dev/null | grep -i clam; cat /etc/cron.d/*clam* 2>/dev/null"),
            "aide_check": self.exec_cmd("which aide 2>/dev/null; rpm -q aide 2>/dev/null; dpkg -l aide 2>/dev/null"),
            "tripwire_check": self.exec_cmd("which tripwire 2>/dev/null; rpm -q tripwire 2>/dev/null"),
        }

    def _probe_file_permissions(self) -> dict[str, str]:
        files = ["/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group",
                 "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/crontab",
                 "/var/log/messages", "/var/log/syslog", "/var/log/auth.log", "/var/log/secure"]
        perms = {}
        for f in files:
            perms[f] = self.exec_cmd(f"stat -c '%a %U %G' {f} 2>/dev/null")
        perms["suid_files"] = self.exec_cmd(
            "find / -perm -4000 -type f 2>/dev/null | head -30")
        perms["sgid_files"] = self.exec_cmd(
            "find / -perm -2000 -type f 2>/dev/null | head -30")
        perms["tmp_sticky"] = self.exec_cmd("stat -c '%a' /tmp 2>/dev/null")
        perms["umask"] = self.exec_cmd(
            "grep -E '^\\s*umask' /etc/profile /etc/bashrc /etc/login.defs 2>/dev/null")
        return perms

    def _probe_password_policy(self) -> dict[str, str]:
        return {
            "login_defs": self.exec_cmd("cat /etc/login.defs"),
            "pam_pwquality": self.exec_cmd(
                "cat /etc/security/pwquality.conf 2>/dev/null"),
            "pam_system_auth": self.exec_cmd(
                "cat /etc/pam.d/system-auth 2>/dev/null"),
            "pam_common_password": self.exec_cmd(
                "cat /etc/pam.d/common-password 2>/dev/null"),
            "pam_common_auth": self.exec_cmd(
                "cat /etc/pam.d/common-auth 2>/dev/null"),
            "pam_password_auth": self.exec_cmd(
                "cat /etc/pam.d/password-auth 2>/dev/null"),
            "pam_faillock": self.exec_cmd(
                "grep -r faillock /etc/pam.d/ 2>/dev/null"),
            "pam_tally2": self.exec_cmd(
                "grep -r pam_tally2 /etc/pam.d/ 2>/dev/null"),
            "faillock_conf": self.exec_cmd(
                "cat /etc/security/faillock.conf 2>/dev/null"),
        }

    def _probe_logging(self) -> dict[str, str]:
        return {
            "rsyslog_status": self.exec_cmd(
                "systemctl is-active rsyslog 2>/dev/null"),
            "rsyslog_conf": self.exec_cmd("cat /etc/rsyslog.conf 2>/dev/null"),
            "rsyslog_remote": self.exec_cmd(
                "grep -E '^\\s*\\*\\.\\*|^\\s*@@?' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null"),
            "logrotate_conf": self.exec_cmd("cat /etc/logrotate.conf 2>/dev/null"),
            "history_timestamp": self.exec_cmd(
                "grep HISTTIMEFORMAT /etc/profile /etc/bashrc ~/.bashrc 2>/dev/null"),
            "log_permissions": self.exec_cmd("ls -la /var/log/ | head -30"),
        }

    def _probe_patches(self) -> dict[str, str]:
        data: dict[str, str] = {}
        if self.distro in ("centos", "rocky", "rhel", "alma"):
            data["last_update"] = self.exec_cmd(
                "rpm -qa --last | head -1")
            data["available_updates"] = self.exec_cmd(
                "yum check-update --quiet 2>/dev/null | wc -l")
            data["security_updates"] = self.exec_cmd(
                "yum updateinfo list security 2>/dev/null | wc -l")
        elif self.distro in ("ubuntu", "debian"):
            data["last_update"] = self.exec_cmd(
                "stat -c '%y' /var/cache/apt/pkgcache.bin 2>/dev/null")
            data["available_updates"] = self.exec_cmd(
                "apt list --upgradable 2>/dev/null | wc -l")
            data["security_updates"] = self.exec_cmd(
                "apt list --upgradable 2>/dev/null | grep -i security | wc -l")
        data["needs_reboot"] = self.exec_cmd(
            "[ -f /var/run/reboot-required ] && echo 'YES' || echo 'NO'")
        return data
