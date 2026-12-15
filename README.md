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

* [components/](./components/)
|-- [detectionengine.py](./components/detectionengine.py)
|-- [trafficanalyzer.py](./components/trafficanalyzer.py)
* [dataset/](./dataset)
* [legacy/](./legacy/)
* [models/](./models/)
|-- [IF.py](./models/IF.py)
|-- [Laya.py](./models/Laya.py)
|-- [LR.py](./models/LR.py)
|-- [XGB.py](./models/XGB.py)
* [results/](./results)
* [ids.config](./ids.config)
* [ids.py](./ids.py)
* [README.md](./README.md)
* [requirements.txt](./requirements.txt)


## Credits and AI Disclaimer

Developed by [Livium129](https://github.com/Livium129), [calistabrigham](https://github.com/calistabrigham), and [ccunni1530](https://github.com/ccunni1530).

Based on the [foundational IDS base code](https://www.freecodecamp.org/news/build-a-real-time-intrusion-detection-system-with-python/) by Chaitanya Rahalkar.

Aspects of this code, such as the base-ids system and the CSV dataset processing, were debugged with the assistance of AI tools. In particular, we used AI to rewrite the dataset authors' original `example.ipynb` file because it was replete with errors; the fixed version is `SGDClassifier.py`. We ended up using both as templates for our model implementations, and there is still a bit of AI code in use (specifically the `load_and_clean_csv()` and `extract_label_from_filename()` functions); but we wrote each model implementation ourselves without AI assistance. Also, any edits suggested by AI were confirmed for accuracy before manual implementation. Finally, we used AI to facilitate the learning process to understand the concepts behind the core systems of Machine Learning and Intrusion Detection Systems.