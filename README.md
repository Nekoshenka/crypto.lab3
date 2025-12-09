# Лабораторная 3 по криптографии
Требования:
- python 3.7
- reqs:
```
Pillow>=9.5.0
numpy>=1.21.6
```
Usage:
- Encrypt:
    ```
    python lab.py embed \
        --text <your_message.txt> \
        --password <"string"> \
        --image <img_to_put_text_in.png> \
        --output <output_name.png>
    ```
    output stego-image file will generate in results/embedded and metrics will be same name but .json and in results/analysis
- Decrypt:
    ```
    python lab.py extract \
        --image <stego-image.png> \
        --password <"string"> \
        --output <extracted_message.txt>
    ```
