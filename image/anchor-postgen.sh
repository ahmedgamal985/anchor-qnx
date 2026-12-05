#!/bin/sh
# mkqnximage post-generate hook (registered by local/snippets/options.anchor):
# runs after mkqnximage writes output/build/*, before it builds the partitions.
#
# QNX 8.0's x86_64 sshd dies with SIGSEGV whenever it loads an RSA host key, so on
# a default x86_64 image sshd never starts ("Memory fault (core dumped)" at boot).
# The 64-bit Arm sshd is fine. Dropping the RSA host key from sshd_config lets sshd
# start on both architectures with its ed25519 key; every other setting is QNX's.
[ "$1" = postgen ] || exit 0
sed -i '\|^HostKey /data/var/ssh/ssh_host_rsa_key$|d' output/build/system.build
