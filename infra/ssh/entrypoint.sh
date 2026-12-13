#!/bin/sh
set -e

if ! id "$SSH_TEST_USER" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$SSH_TEST_USER"
fi
echo "${SSH_TEST_USER}:${SSH_TEST_PASS}" | chpasswd

rsyslogd
sleep 1
exec /usr/sbin/sshd -D
