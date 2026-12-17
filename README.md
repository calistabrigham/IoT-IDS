# IoT-IDS
This repository is a prototype Intrusion Detection System (IDS) that is compatible with 4 different Machine Learning models, which were compared regarding their performance detecting Denial-of-Service and Distributed Denial-of-Service attacks on a network interface.

The live capture currently classifies traffic into one of two categories, benign and attack, though running the sytem in test mode will show performance metrics across binary, grouped, and multiclass data per the [CICIot2023 dataset](https://www.unb.ca/cic/datasets/iotdataset-2023.html) labels.

<p align="center">
<kbd>
<img src="https://media.geeksforgeeks.org/wp-content/uploads/20260411103037753853/IDS.webp" alt="IDS implementation diagram" width="100%"/>
</kbd>
</p>

## Usage
```bash
python3 ./ids.py [OPTIONS]
```

### Parameters
---
**offline**: Turns off the live capture and runs the system off a file labeled "captured.pcap"

**interface**: Selects the interface that the packet capture will observe (i.e. eth0, lo, Wi-Fi)

**test**: Runs the model against the test dataset. If "offline" not set, use Ctr-C to exit the live capture loop and begin the dataset test

**model**: The model of choice: *laya*, *xgboost*, *logistic-regression*, *isolation-forest*

## Project Tree

- [components/](./components/)
  - [alertsystem.py](./components/alertsystem.py): Generates and logs threat alerts
  - [detectionengine.py](./components/detectionengine.py): Contains class wrappers for specific model implementations
  - [packetcapture.py](./components/packetcapture.py): Continuously captures packets on a given network interface
  - [trafficanalyzer.py](./components/trafficanalyzer.py): Extracts features from captured network packets
- [dataset/](./dataset): Contains the Benign, DoS, and DDoS CSV files from the CICIoT2023 dataset
- [legacy/](./legacy/): Contains files useful for initial development but no longer necessary for the current implementation
- [models/](./models/): Model implementations for the IDS
  - [IF.py](./models/IF.py): Isolation Forest model
  - [Laya.py](./models/Laya.py): Laya LLM
  - [LR.py](./models/LR.py): Logistic Regression model
  - [XGB.py](./models/XGB.py): XGBoost model
- [results/](./results): Contains images and CSV files of performance-metric results for the models
- [ids.config](./ids.config): Contains configuration information for the IDS
- [ids.py](./ids.py): IDS class and system entry-point
- [README.md](./README.md): The file you're reading right now!
- [requirements.txt](./requirements.txt): Contains library requirements needed to run the project code

## Results

These are the results from the testing run on the CICIoT2023 dataset. The following graphs are broken down by model and classification strategy.
The raw data collected can be viewed in the [results/](./results) directory.

### Performance Summary

| Binary Classification | Grouped Classification | Multiclass Classification |
| --- | --- | --- |
| <img src="./results/Binary%20Classification.png" alt="Binary Classification" width="100%"/> | <img src="./results/Grouped%20Classification.png" alt="Grouped Classification" width="100%"/> | <img src="./results/Multiclass%20Classification.png" alt="Multiclass Classification" width="100%"/> |

### Per-Model Evaluation

| Isolation Forest | Logistic Regression |
| --- | --- |
| <img src="./results/Isolation%20Forest%20Accuracy,%20Precision,%20Recall%20and%20F1%20Score.png" alt="Isolation Forest" width="100%"/> | <img src="./results/Logistic%20Regression%20Accuracy,%20Precision,%20Recall%20and%20F1%20Score.png" alt="Logistic Regression" width="100%"/> |

| XGBoost | Laya |
| --- | --- |
| <img src="./results/XGBoost%20Accuracy,%20Precision,%20Recall%20and%20F1%20Score.png" alt="XGBoost" width="100%"/> | <img src="./results/Laya%20Accuracy,%20Precision,%20Recall,%20and%20F1%20Score.png" alt="Laya" width="100%"/> |

## Credits

Developed by [Livium129](https://github.com/Livium129), [calistabrigham](https://github.com/calistabrigham), and [ccunni1530](https://github.com/ccunni1530).

Based on the [foundational IDS base code](https://www.freecodecamp.org/news/build-a-real-time-intrusion-detection-system-with-python/) by Chaitanya Rahalkar.

## AI Disclaimer

Aspects of this code, such as the base-ids system and the CSV dataset processing, were debugged with the assistance of AI tools and verified by a human. In particular, it was used rewrite the dataset authors' original `example.ipynb` file because it was replete with errors: the fixed version is `SGDClassifier.py`. 

Both the original and the generated code were used as templates for the model implementations, and some AI code remains in use (specifically the `load_and_clean_csv()` and `extract_label_from_filename()` functions). However, each model's implementation was human-written without AI assistance. 

AI tools were also used to facilitate the learning process, aiding with the understanding of concepts behind the core systems of Machine Learning and Intrusion Detection Systems.
