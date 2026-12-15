# IoT-IDS
This repository is a prototype Intrusion Detection System (IDS) that is compatible with 4 different Machine Learning models, which were compared regarding their performance detecting Denial-of-Service and Distributed Denial-of-Service attacks on a network interface.

The live capture currently classifies traffic into one of two categories, benign and attack, though running the sytem in test mode will show performance metrics across binary, grouped, and multiclass data per the [CICIot2023 dataset](https://www.unb.ca/cic/datasets/iotdataset-2023.html) labels.

## Usage
```bash
python3 ./ids.py [OPTIONS]
```

### Parameters
---
**offline**: Turns off the live capture and runs the system off a file labeled "captured.pcap"

**interface**: Selects the interface that the packet capture will observe (i.e. eth0, lo, Wi-Fi)

**test**: Runs the model against the test dataset

**model**: The model of choice: *laya*, *xgboost*, *logistic-regression*, *isolation-forest*

## Project Tree

- [components/](./components/)
  - [alertsystem.py](./components/alertsystem.py): Generates and logs threat alerts
  - [detectionengine.py](./components/detectionengine.py): Contains class wrappers for specific model implementations
  - [packetcapture.py](./components/packetcapture.py): Continuously captures packets on a given network interface
  - [trafficanalyzer.py](./components/trafficanalyzer.py): Extracts features from captured network packets
- [dataset/](./dataset): Contains the Benign, DoS, and DDoS CSV files from the CICIoT2023 dataset
- [legacy/](./legacy/): Contains files useful for initial development but no longer necessary for the current implementation
- [models/](./models/)
  - [IF.py](./models/IF.py): Our Isolation Forest implementation
  - [Laya.py](./models/Laya.py): Our Laya implementation
  - [LR.py](./models/LR.py): Our Logistic Regression implementation
  - [XGB.py](./models/XGB.py): Our XGBoost implementation
- [results/](./results): Contains images and CSV files of performance-metric results for the models
- [ids.config](./ids.config): Contains configuration information for the IDS
- [ids.py](./ids.py): Our IntrusionDetectionSystem class; main runs the IDS code
- [README.md](./README.md): The file you're reading write now!
- [requirements.txt](./requirements.txt): Contains library requirements needed to run the project code


## Credits and AI Disclaimer

Developed by [Livium129](https://github.com/Livium129), [calistabrigham](https://github.com/calistabrigham), and [ccunni1530](https://github.com/ccunni1530).

Based on the [foundational IDS base code](https://www.freecodecamp.org/news/build-a-real-time-intrusion-detection-system-with-python/) by Chaitanya Rahalkar.

Aspects of this code, such as the base-ids system and the CSV dataset processing, were debugged with the assistance of AI tools. In particular, we used AI to rewrite the dataset authors' original `example.ipynb` file because it was replete with errors; the fixed version is `SGDClassifier.py`. We ended up using both as templates for our model implementations, and there is still a bit of AI code in use (specifically the `load_and_clean_csv()` and `extract_label_from_filename()` functions); but we wrote each model implementation ourselves without AI assistance. Also, any edits suggested by AI were confirmed for accuracy before manual implementation. Finally, we used AI to facilitate the learning process to understand the concepts behind the core systems of Machine Learning and Intrusion Detection Systems.