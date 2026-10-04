# ML-Based DDoS Detection for SDN (Ryu)

## Overview
This repository contains a complete pipeline for generating/processing DDoS traffic, training 10 Machine Learning models, and integrating the best-performing model (Decision Tree / Gradient Boosting) directly into a Ryu SDN controller to block attacks in real-time. (Note: SVM and MLP scripts are included but not run by default due to computational constraints).

The project features a **Dual-Pipeline Architecture**:
1. **Synthetic Dataset (DPI)**: Focused on Deep Packet Inspection features (`syn_ratio`, `src_ip_entropy`). 
2. **Kaggle SDN Dataset (OpenFlow)**: Focused on native OpenFlow switch statistics (`packetins`, `bytecount`). 

*The Kaggle OpenFlow pipeline is highly recommended for production, as it requires zero DPI overhead and plugs directly into Ryu's native `FlowStats` polling.*

## Windows Setup (Data Generation & Training)
You should run the heavy ML training and data preprocessing on your Windows host.

1. Ensure Python 3.12 is installed (Python 3.14 lacks pre-compiled wheels for some required ML dependencies).
2. Create and activate a virtual environment:
   ```powershell
   py -3.12 -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. Install requirements:
   ```powershell
   pip install -r requirements.txt
   ```
4. Generate the dataset and train models (Use `--dataset kaggle` for OpenFlow models, or `--dataset synthetic` for DPI models):
   ```powershell
   python traffic_gen/generate.py
   python scripts/preprocess_kaggle.py
   python create_and_run_models.py --dataset kaggle
   ```
   *This will export the best models to `artifacts/kaggle/` (OpenFlow) or `ml/models/results/` (DPI).*

## Copying to Ubuntu
To deploy the trained model onto your SDN controller, you need to copy the project to your Ubuntu machine.
Using PowerShell (replace `user` and `ubuntu-ip` with your actual Linux credentials):
```powershell
scp -r "C:\Users\Meetraj\Desktop\ddos python" user@ubuntu-ip:/home/user/ddos_project
```

## Ubuntu Setup (Ryu Controller Deployment)
Once copied to Ubuntu, set up the inference environment:

1. Navigate to the project directory:
   ```bash
   cd /home/user/ddos_project
   ```
2. Run the provided setup script:
   ```bash
   bash scripts/setup_ubuntu.sh
   ```
3. Create a fresh virtual environment and install dependencies (including Ryu):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   pip install ryu
   ```
4. Start the Ryu controller with your ML application (see `RYU_SNIPPET.md` for integration code):
   ```bash
   # Make sure PYTHONPATH is set so the controller can find the ml.inference module
   export PYTHONPATH=$(pwd)
   ryu-manager your_app_using_detector.py
   ```
