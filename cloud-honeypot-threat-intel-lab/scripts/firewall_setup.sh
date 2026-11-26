#!/usr/bin/env bash
set -euo pipefail

sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22222/tcp comment 'Admin SSH'
sudo ufw allow 21/tcp comment 'OpenCanary FTP decoy'
sudo ufw allow 22/tcp comment 'Cowrie SSH decoy'
sudo ufw allow 23/tcp comment 'Cowrie Telnet decoy'
sudo ufw allow 80/tcp comment 'OpenCanary HTTP decoy'
sudo ufw --force enable
sudo ufw status verbose
