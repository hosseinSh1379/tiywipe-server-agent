# Disposable test server for the TidyWipe agent installer: systemd as PID 1, OpenSSH, sudo. Test use only.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo ca-certificates procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash deploy && usermod -aG sudo deploy \
 && useradd -m -s /bin/bash nopw && echo 'nopw ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/nopw && chmod 440 /etc/sudoers.d/nopw \
 && useradd -m -s /bin/bash plain \
 && passwd -l root \
 && printf 'PasswordAuthentication yes\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-test.conf \
 && systemctl enable ssh.service \
 && systemctl mask systemd-logind.service getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
# The container has its own (private) cgroup namespace; make it writable for systemd, then start it.
RUN printf '#!/bin/sh\nmount -o remount,rw /sys/fs/cgroup\nexec /sbin/init\n' > /usr/local/sbin/boot && chmod 755 /usr/local/sbin/boot
CMD ["/usr/local/sbin/boot"]
