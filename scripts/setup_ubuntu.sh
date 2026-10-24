#!/usr/bin/env bash
# ==============================================================================
# Setup script for Ubuntu (Mininet + Ryu + Python 3.9 + ML Dependencies)
# ==============================================================================
set -e

echo "=== [1/5] Updating APT package repositories ==="
sudo apt-get update -y
sudo apt-get install -y software-properties-common

echo "=== [2/5] Installing Mininet, Open vSwitch, and Traffic Generation Tools ==="
sudo apt-get install -y \
    mininet \
    openvswitch-switch \
    openvswitch-testcontroller \
    iperf3 \
    hping3 \
    curl \
    net-tools \
    iproute2 \
    tcpdump \
    build-essential \
    libssl-dev \
    libffi-dev \
    git

# Ensure Open vSwitch service is running
sudo systemctl enable openvswitch-switch || sudo service openvswitch-switch start
sudo service openvswitch-switch restart

echo "=== [3/5] Setting up Python 3.9 Environment ==="
# Add deadsnakes PPA if Python 3.9 is not default (e.g., on Ubuntu 20.04/22.04)
if ! command -v python3.9 &> /dev/null; then
    sudo add-apt-repository -y ppa:deadsnakes/ppa
    sudo apt-get update -y
    sudo apt-get install -y python3.9 python3.9-venv python3.9-dev python3-pip
fi

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating Python 3.9 virtual environment..."
    python3.9 -m venv venv || python3 -m venv venv
fi

source venv/bin/activate
pip install --upgrade pip setuptools wheel

echo "=== [4/5] Installing ML Requirements from requirements.txt ==="
pip install -r requirements.txt

echo "=== [5/5] Installing Ryu SDN Controller & Dependencies ==="
# Pin eventlet & greenlet to avoid modern Python monkeypatch bugs in Ryu
pip install "eventlet==0.30.2" "greenlet==1.1.2"
pip install ryu

echo "=== [Verification] Checking Mininet and Ryu Installation ==="
sudo mn --test pingall
ryu-manager --version

echo "================================================================="
echo "Setup Complete! Activate your virtual environment with:"
echo "    source venv/bin/activate"
echo "================================================================="

