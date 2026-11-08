# Dataset

The included CSV files are a portion of the CICIoT2023 dataset. We are using only the benign and DoS/DDoS attack files.

`example.ipynb` is the ML-training Jupyter Notebook provided by the authors of the dataset to "show" how to use the dataset for machine learning. However, this file was so full of errors that it did not even run. This file is NOT to be used!

`example-fixed.py` is an AI-generated (and human-tested and modified) version of `example.ipynb` that fixes all the problems with the original files and drastically improves its efficency and effectiveness. These are the main updates:
1. Revising the features (X_columns) and group labels (dict3_classes) to match the dataset files our project is actually using (just benign and DoS/DDoS).
2. Using SGDClassifier instead of the original Logistic Regression model to allow us to fit and train the model incrementally using partial_fit(), rather than all at once. Previously, the model had been using just fit(), which overwrote all previous fitting and training iterations.
3. Adding a function to clean the dataset files before use. This deals with any errors or invalid values (e.g., infinity) in the files that previously messed up all subsequent operations.
4. Adding a function to extract the label from each filename (e.g., "BenignTraffic" from "BenignTraffic.pcap.csv") and match it to one of the group labels in dict3_classes. This deals with the issue of multiple files of the same attack type but with different numbers (e.g., "DoS-UDP_Flood.pcap.csv" vs. "DoS-UDP_Flood16.pcap.csv").
5. Adding a function to perform a recursive file-discovery search to locate the CSV files in the given dataset directory. Previously, an error was thrown because the search was not recursive and therefore returned no CSV files.
6. Shuffling the dataset files together randomly before splitting them into training and testing sets. Previously, the file sorted the files alphabetically before splitting, which meant that the training and testing sets were not likely to include any overlaps, leading to meaningless testing results.
7. Implementing memory-aware practices to avoid memory exhaustion, including using a confusion matrix to compute the accuracy, precision, recall, and F1 scores. This stopped the running program from hanging because of paging issues.
