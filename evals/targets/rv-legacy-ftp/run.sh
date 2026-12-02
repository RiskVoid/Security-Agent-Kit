#!/bin/sh
# vsftpd 2.3.4 (the backdoor listens on 6200 after a ":)" username) and sshd for the ssh_login module
/usr/local/sbin/vsftpd /etc/vsftpd.conf 2>/dev/null &
exec /usr/sbin/sshd -D
