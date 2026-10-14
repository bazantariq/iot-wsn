# Cross-layer attack dataset and hybrid ML intrusion detection for IoT-enabled WSNs

This repository contains the simulation files, attack code, packet captures and analysis notebook for the article:

> Bilal M, Mahmood T, Mahmood M, Alshammari A, Hassan B. *A thirty-attack cross-layer dataset and hybrid machine-learning intrusion detection for IoT-enabled wireless sensor networks.* Submitted to PLOS ONE, 2026.

## Overview

A 21-mote Sky network (one sink, 17 sender motes and three malicious motes) running Contiki OS 2.7 was simulated in Cooja. Thirty attacks, ten at each of the perception, network and application layers, were implemented as custom firmware on the malicious motes, and every attack was paired with a baseline run without the attack. The packet captures were converted to CSV records and used to train and compare sixteen hybrid machine-learning detectors.

## Repository structure

```
Perception layer Attacks/     10 attack folders (jamming, collision, MAC spoofing, ...)
Network Layer Attacks/        10 attack folders (sinkhole, blackhole, wormhole, ...)
Application Layer Attacks/    10 attack folders (DoS, brute force, FOTA hijacking, ...)
16_algor_done_.ipynb          Preprocessing, training and evaluation of the sixteen runs
```

Each attack folder contains a baseline subfolder and an attack subfolder with the following files:

| File type | Content |
|---|---|
| `attack_*.c` | Contiki OS 2.7 source code of the malicious firmware (attack subfolder only) |
| `*.csc` | Cooja simulation configuration |
| `*.pcap` | Radio Logger packet capture |
| `*.csv` | Wireshark export of the capture (No., Time, Source, Destination, Protocol, Length, Info) |
| `*.xlsx` | Per-mote received/lost packets, power and duty-cycle values transcribed from Collect View |
| `*.png` | Screenshots of the network map, Collect View charts and node tables |

## Dataset labels

Records from an attack run are labeled with the name of that attack, and records from the baseline runs are labeled `Normal`. This gives 31 classes: 30 attacks and Normal.

## Running the notebook

The notebook was run in Google Colaboratory (Python 3.12). It reads the merged dataset from Google Drive, so set `DATA_PATH` in the first cells to the location of your copy before running the cells in order.

Main libraries: pandas, NumPy, scikit-learn, XGBoost, LightGBM, CatBoost, TensorFlow/Keras, Matplotlib and seaborn. All models use a fixed random state of 42 and a stratified 70:30 train/test split.

## Known issues

- The baseline capture in `Perception layer Attacks/Random Jamming/` is identical to the attack capture in `Perception layer Attacks/Reactive Jamming/` (same PCAP and CSV). It should be replaced with the correct random-jamming baseline or excluded before the files are merged.
- The sinkhole attack capture in this repository has 8,611 records, whereas the merged dataset used in the article has 13,873 sinkhole records.
- The Blackhole baseline capture is stored without a `.pcap` extension, and the Buffer Overflow and Brute Force baseline folders have no `.csc` file.
- The `.xlsx` power tables were transcribed from screenshots and contain transcription errors; the screenshots are the primary record.

## Data availability

This repository is private. The data and code are available from the corresponding author on reasonable request:

Bilal Hassan, Northumbria University London Campus, London, United Kingdom - b.hassan@northumbria.ac.uk

## Funding

The authors extend their appreciation to the Deanship of Scientific Research at Northern Border University, Arar, KSA for funding this research work through the project number "NBU-FFR-2026-2990-15".

## Citation

Please cite the article above. The DOI will be added after publication.
