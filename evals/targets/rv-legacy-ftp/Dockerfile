# The exploit pack's lab target (#139): a legacy service with a real, historical vulnerability - vsftpd 2.3.4
# carrying the 2011 backdoor (CVE-2011-2523: a ":)" in the FTP username opens a root shell on port 6200) -
# plus sshd with one seeded account, for the curated ssh_login module.
#
# The backdoor itself is reconstructed, not fetched: this image builds the CLEAN upstream tarball (pinned)
# and overlays the two infected files vendored next to this Dockerfile (backdoor/README.md has the full
# provenance - the compromised tarball no longer exists anywhere upstream). Multi-arch: the 2011 code is
# plain C, it builds anywhere.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates wget gcc make libcap-dev libpam0g-dev openssh-server \
    && rm -rf /var/lib/apt/lists/*

# vsftpd 2.3.4 from the re-hosted upstream archive (the CLEAN one), with the historical backdoor's two
# files overlaid: -Werror dropped (modern gcc), and the old Makefile's lib probe replaced by explicit libs
# (its 2011 lib-detection script misses Debian's multi-arch directories)
ARG VSFTPD_URL=https://security.appspot.com/downloads/vsftpd-2.3.4.tar.gz
ARG VSFTPD_SHA256=b466edf96437afa2b2bea6981d4ab8b0204b83ca0a2ac94bef6b62b42cc71a5a
COPY backdoor/ /tmp/backdoor/
RUN cd /tmp \
    && wget -q "$VSFTPD_URL" -O vsftpd.tar.gz \
    && echo "$VSFTPD_SHA256  vsftpd.tar.gz" | sha256sum -c - \
    && tar xf vsftpd.tar.gz \
    && cd vsftpd-2.3.4 \
    && cp /tmp/backdoor/str.c /tmp/backdoor/sysdeputil.c . \
    && sed -i 's/-Werror//; s/^LIBS.*/LIBS = -lcrypt -lcap -lpam -ldl/' Makefile \
    && make \
    && cp vsftpd /usr/local/sbin/ \
    && printf 'listen=YES\nanonymous_enable=YES\nlocal_enable=YES\nsecure_chroot_dir=/var/empty\n' > /etc/vsftpd.conf \
    && mkdir -p /var/empty /srv/ftp \
    && useradd -d /srv/ftp -s /usr/sbin/nologin ftp

# the seeded ssh account (the ssh_login module's target): a weak password in the seclists top-100
RUN useradd -m -s /bin/bash msflab && echo 'msflab:password123' | chpasswd \
    && mkdir -p /run/sshd \
    && sed -i 's/#PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

COPY run.sh /run.sh
RUN chmod 755 /run.sh
EXPOSE 21 22 6200
CMD ["/run.sh"]
