#!/bin/bash
set -eux

hostnamectl set-hostname ns-ovh.sslip.io

dnf -y update

dnf -y install \
  '@development-tools' \
  bind-utils \
  btop \
  bzip2 \
  curl \
  file \
  git-lfs \
  golang \
  htop \
  iputils \
  jq \
  neovim \
  net-tools \
  netcat \
  python3 \
  python3-devel \
  python3-pip \
  python3-virtualenv \
  ripgrep \
  rsync \
  socat \
  sudo \
  tar \
  tcpdump \
  tmux \
  tree \
  unzip \
  zstd

useradd -m -s /bin/bash -G wheel -c 'Brian Cunnie' cunnie
echo 'cunnie ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/cunnie
install -d -m 700 -o cunnie -g cunnie /home/cunnie/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKoPHfGEM2RMBpcW2ZzKUmTNbweJbzfz6Y/EZ+WXJDVz' \
  > /home/cunnie/.ssh/authorized_keys
chmod 600 /home/cunnie/.ssh/authorized_keys
chown cunnie:cunnie /home/cunnie/.ssh/authorized_keys

cat > /etc/systemd/system/sslip.io-dns.service <<'EOF'
[Unit]
Description=sslip.io DNS server
Documentation=https://sslip.io/
After=network-online.target
Requires=network-online.target

[Service]
ExecStart=/usr/bin/sslip.io-dns-server \
  -ns=.=ns-00.nip.io. \
  -ns=.=ns-01.nip.io. \
  -ns=.=ns-ovh.sslip.io. \
  -a=nip.io=185.199.108.153 \
  -a=nip.io=185.199.109.153 \
  -a=nip.io=185.199.110.153 \
  -a=nip.io=185.199.111.153 \
  -aaaa=nip.io=2606:50c0:8000::153 \
  -aaaa=nip.io=2606:50c0:8001::153 \
  -aaaa=nip.io=2606:50c0:8002::153 \
  -aaaa=nip.io=2606:50c0:8003::153 \
  -a=sslip.io=64.176.22.9 \
  -aaaa=sslip.io=2001:19f0:c800:2315:: \
  -a=ns.nip.io=167.172.4.236 \
  -a=ns.nip.io=5.78.28.211 \
  -a=ns.nip.io=51.75.53.19 \
  -aaaa=ns.nip.io=2400:6180:0:d2:0:2:e3e7:0 \
  -aaaa=ns.nip.io=2a01:4ff:1f2:10d:: \
  -aaaa=ns.nip.io=2001:41d0:602:2313::1 \
  -a=ns.sslip.io=167.172.4.236 \
  -a=ns.sslip.io=5.78.28.211 \
  -a=ns.sslip.io=51.75.53.19 \
  -aaaa=ns.sslip.io=2400:6180:0:d2:0:2:e3e7:0 \
  -aaaa=ns.sslip.io=2a01:4ff:1f2:10d:: \
  -aaaa=ns.sslip.io=2001:41d0:602:2313::1 \
  -a=blocked.nip.io=64.176.22.9 \
  -aaaa=blocked.nip.io=2001:19f0:c800:2315:: \
  -a=ns-00.nip.io=167.172.4.236 \
  -aaaa=ns-00.nip.io=2400:6180:0:d2:0:2:e3e7:0 \
  -a=ns-01.nip.io=5.78.28.211 \
  -aaaa=ns-01.nip.io=2a01:4ff:1f2:10d:: \
  -a=ns-ovh.sslip.io=51.75.53.19 \
  -aaaa=ns-ovh.sslip.io=2001:41d0:602:2313::1 \
  -mx=nip.io=1,smtp.google.com. \
  -mx=sslip.io=1,smtp.google.com. \
  "-txt=nip.io=protonmail-verification=19b0837cc4d9daa1f49980071da231b00e90b313" \
  "-txt=nip.io=google-site-verification=_rU9xxYDxt3lM3PlF5-i5QLdP9TTHM5mghv41nH67AY" \
  "-txt=nip.io=v=spf1 include:_spf.google.com include:_spf.protonmail.ch mx -all" \
  "-txt=_github-pages-challenge-cunnie.nip.io=d171e62a74270f9c2be3aa402c8aa5" \
  "-txt=google._domainkey.nip.io=v=DKIM1;k=rsa;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0oVoc7ONG1ZTm7+9GYjiAAXPYG1mn+Z5ts7SYoUBFo1/WAAhIqnnEGjzJOSEA95YcxEFVoMo7BPf0/PKX2MyBX0TkhRn8O5SPqgFTvwF2+lQuQdQW1roQT8EMlKYmKkmGBab/B24Kr/N001Ez6JUGteljsNb5UiK6nltokh7y/SqMXOQwHaGrTZDNHT5YSrZJaV1tgNTHKkvICrpBI5KVkeEFpgoD/kznECG5dz4N2ogZWTFAInOmba1hGUIUGRXPM3yttRzcFxNS5Yh6VZoOYEMILMD1SzIruG4PyPX3QgM833BK6SDAwo2vNrre3Sr/DM6PIKaOhCuNw7bFyTCKwIDAQAB" \
  "-txt=google._domainkey.sslip.io=v=DKIM1;k=rsa;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArPfOvB1VlfOn3W7IeGbCVtKaTC4nlX4jrMKopUEpkaOS+ds3GMi7+rqzlo8Dt9QnJIgFFhPAUPAziyo5QDAh/8PENoqzWBve+oJtyrFwToRPA18aAZvU6p5GFKosXwwbQKu8Hgk3Ik40CgaBYz2jw3DLTXLfsSc0VATbNJW3bheb8tc/RWbgrkZHqSD9qZq8ZK1sDYEBvi3Ke3jK06Mxus2+6ezKdYS3bnox87Mi4NgTeVqmKBXEiw5rx/0WwT2KxmKDFj2I2yvmlzPv6ZrsEhhmSh2QV7urv+poItAXN0iCuBQGqlkIfFFhOYWV/1w41QOweQnCi5FLAxGkCCNznwIDAQAB" \
  "-txt=sslip.io=protonmail-verification=ce0ca3f5010aa7a2cf8bcc693778338ffde73e26" \
  "-txt=sslip.io=google-site-verification=LRGQmXQyPmYGjrNbHUH1dxOhbGrHfavSfsIQW6E-53Y" \
  "-txt=sslip.io=v=spf1 include:_spf.google.com include:_spf.protonmail.ch mx -all" \
  "-txt=_dmarc.nip.io=v=DMARC1; p=reject" \
  "-txt=_dmarc.sslip.io=v=DMARC1; p=reject" \
  -cname=www.nip.io=cunnie.github.io. \
  -cname=protonmail._domainkey.nip.io=protonmail.domainkey.di5fzneyjbxuzcqcrbw2f63m34itvf6lmjde2s4maty3hdt6664dq.domains.proton.ch. \
  -cname=protonmail2._domainkey.nip.io=protonmail2.domainkey.di5fzneyjbxuzcqcrbw2f63m34itvf6lmjde2s4maty3hdt6664dq.domains.proton.ch. \
  -cname=protonmail3._domainkey.nip.io=protonmail3.domainkey.di5fzneyjbxuzcqcrbw2f63m34itvf6lmjde2s4maty3hdt6664dq.domains.proton.ch. \
  -cname=protonmail._domainkey.sslip.io=protonmail.domainkey.dw4gykv5i2brtkjglrf34wf6kbxpa5hgtmg2xqopinhgxn5axo73a.domains.proton.ch. \
  -cname=protonmail2._domainkey.sslip.io=protonmail2.domainkey.dw4gykv5i2brtkjglrf34wf6kbxpa5hgtmg2xqopinhgxn5axo73a.domains.proton.ch. \
  -cname=protonmail3._domainkey.sslip.io=protonmail3.domainkey.dw4gykv5i2brtkjglrf34wf6kbxpa5hgtmg2xqopinhgxn5axo73a.domains.proton.ch. \
  -quiet \
  -dnstap dnstap.nono.io:6000
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/sslip.io-dns.service

curl -L -o /usr/bin/sslip.io-dns-server \
  https://github.com/cunnie/sslip.io/releases/download/6.2.1/sslip.io-dns-server-linux-amd64
chmod +x /usr/bin/sslip.io-dns-server

systemctl daemon-reload
systemctl enable sslip.io-dns.service
rm -fr ~fedora
userdel fedora

reboot
