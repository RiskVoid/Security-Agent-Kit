# The historical vsftpd-2.3.4 backdoor (CVE-2011-2523), reconstructed for the lab target.

The upstream tarball that carried this backdoor (sha256 2a4bb16562e0d594c37b4dd3b426cb012aa8457151d4718
a5abd226cef9be3a5, distributed 2011-06-30 to 2011-07-03) is no longer hosted anywhere; upstream replaced it
with the clean archive (sha256 b466edf96437afa2b2bea6981d4ab8b0204b83ca0a2ac94bef6b62b42cc71a5a), which this
target pins and builds from.

These two files carry the backdoor code itself, taken verbatim from the surviving mirror of the compromised
source (github.com/nikdubois/vsftpd-2.3.4-infected) and verified against every published analysis of the
incident (scarybeastsecurity.blogspot.com/2011/07/alert-vsftpd-download-backdoored.html):

- str.c adds the trigger inside str_contains_line: a username containing ":)" (0x3a 0x29) calls
  vsf_sysutil_extra().
- sysdeputil.c adds vsf_sysutil_extra(): bind :6200, listen, accept, dup2 to 0/1/2, exec /bin/sh.

No obfuscation, exactly as published. The target runs only on the kit's isolated lab network.
