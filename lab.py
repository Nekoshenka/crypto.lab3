import argparse
import os
import sys
import hashlib
import struct
import secrets
import json
import numpy as np
from PIL import Image
from src.stream import rc4_encrypt_decrypt, password_to_key

current_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(current_dir, 'src'))


class PRNG:
    def __init__(self, password, seed=None):
        self.password = password
        self.seed = seed or hashlib.sha256(password.encode()).digest()

        self.state = int.from_bytes(self.seed[:8], 'big')
        self.a = 1664525
        self.c = 1013904223
        self.m = 2 ** 32

    def next_int(self, max_value):
        self.state = (self.a * self.state + self.c) % self.m
        return self.state % max_value

    def shuffle_positions(self, total_positions):
        positions = list(range(total_positions))

        for i in range(total_positions - 1, 0, -1):
            j = self.next_int(i + 1)
            positions[i], positions[j] = positions[j], positions[i]

        return positions


class StreamSteganography:

    def __init__(self):
        self.results_folder = 'results'
        os.makedirs(os.path.join(self.results_folder, 'embedded'), exist_ok=True)
        os.makedirs(os.path.join(self.results_folder, 'extracted'), exist_ok=True)
        os.makedirs(os.path.join(self.results_folder, 'analysis'), exist_ok=True)

    def load_image(self, image_path):
        img = Image.open(image_path)
        return np.array(img), img

    def save_image(self, image_array, filename):
        img = Image.fromarray(image_array.astype('uint8'))
        output_path = os.path.join(self.results_folder, 'embedded', filename)
        img.save(output_path)
        return output_path

    def bytes_to_bits(self, data_bytes):
        length = len(data_bytes)
        length_bytes = length.to_bytes(4, byteorder='big')

        all_bytes = length_bytes + data_bytes

        bits = []
        for byte in all_bytes:
            bits.extend([int(b) for b in format(byte, '08b')])

        return bits

    def bits_to_bytes(self, bits):
        if len(bits) < 32:
            return b""

        length_bits = bits[:32]
        length = 0
        for i in range(0, 32, 8):
            byte_bits = length_bits[i:i + 8]
            if len(byte_bits) != 8:
                return b""
            byte_val = int(''.join(str(b) for b in byte_bits), 2)
            length = (length << 8) | byte_val

        total_bits_needed = 32 + length * 8
        if len(bits) < total_bits_needed:
            return b""

        data_bytes = bytearray()
        for i in range(32, total_bits_needed, 8):
            byte_bits = bits[i:i + 8]
            if len(byte_bits) != 8:
                return b""
            byte_val = int(''.join(str(b) for b in byte_bits), 2)
            data_bytes.append(byte_val)

        return bytes(data_bytes)

    def encode_with_prng(self, image_array, data_bytes, password, payload_ratio=1.0):
        height, width, _ = image_array.shape

        bits = []
        for byte in data_bytes:
            bits.extend([int(b) for b in format(byte, '08b')])

        total_bits = len(bits)

        total_capacity = height * width * 3
        available_bits = int(total_capacity * payload_ratio)

        if total_bits > available_bits:
            raise ValueError(
                f"Недостаточно ёмкости: {total_bits} > {available_bits} бит\n"
            )

        prng = PRNG(password)
        total_positions = total_capacity
        positions = prng.shuffle_positions(total_positions)
        selected_positions = positions[:total_bits]

        pixel_indices = []
        for pos in selected_positions:
            pixel_idx = pos // 3
            channel = pos % 3
            i = pixel_idx // width
            j = pixel_idx % width
            pixel_indices.append((i, j, channel))

        stego_image = image_array.copy()

        for idx, (i, j, channel) in enumerate(pixel_indices):
            pixel_value = stego_image[i, j, channel]
            new_pixel = (pixel_value & 0xFE) | bits[idx]
            stego_image[i, j, channel] = new_pixel

        actual_ratio = total_bits / total_capacity

        return stego_image, total_bits, actual_ratio

    def decode_with_prng(self, stego_array, password, total_bits=None):
        height, width, _ = stego_array.shape
        total_capacity = height * width * 3

        print(f"  Размер изображения: {height}x{width} пикселей")
        print(f"  Всего бит: {total_capacity:,}")

        prng = PRNG(password)
        positions = prng.shuffle_positions(total_capacity)
        selected_positions = positions[:total_bits]

        bits = []
        for pos in selected_positions:
            pixel_idx = pos // 3
            channel = pos % 3
            i = pixel_idx // width
            j = pixel_idx % width
            pixel_value = stego_array[i, j, channel]
            lsb = pixel_value & 1
            bits.append(lsb)

        def raw_bits_to_bytes(bits):
            bytes_list = bytearray()
            for i in range(0, len(bits), 8):
                byte_bits = bits[i:i + 8]
                if len(byte_bits) == 8:
                    byte_val = int(''.join(str(b) for b in byte_bits), 2)
                    bytes_list.append(byte_val)
            return bytes(bytes_list)

        data_bytes = raw_bits_to_bytes(bits)
        print(f"  Извлечено {len(data_bytes)} байт")

        return data_bytes


class SteganoSystem:

    def __init__(self):
        self.stego = StreamSteganography()

    def embed_message(self, text_file, password, image_path, output_image):
        print("=" * 60)
        print("ПРОЦЕСС ВСТРАИВАНИЯ")
        print("=" * 60)

        with open(text_file, 'r', encoding='utf-8') as f:
            message = f.read()

        message_bytes = message.encode('utf-8')
        print(f"Прочитано сообщение из {text_file}")
        print(f"  Длина: {len(message)} символов ({len(message_bytes)} байт)")

        print("Шифрование потоковым шифром...")

        key = password_to_key(password, key_length=32)
        iv = secrets.token_bytes(16)
        ciphertext = rc4_encrypt_decrypt(message_bytes, key, iv)

        print(f"  IV: {iv.hex()}")

        ciphertext_len = len(ciphertext)
        data_block = struct.pack('>I', ciphertext_len) + iv + ciphertext

        total_bytes = len(data_block)  # 4 + 16 + N
        total_bits = total_bytes * 8

        print(f"Общий блок данных: {total_bytes} байт ({total_bits} бит)")
        print(f"  Структура: 4 байта (длина) + 16 байт (IV) + {ciphertext_len} байт (шифртекст)")

        print(f"Загрузка изображения {image_path}...")
        image_array, original_img = self.stego.load_image(image_path)
        height, width, _ = image_array.shape
        total_capacity = height * width * 3

        max_data_bytes = total_capacity // 8

        print(f"  Размер: {width}x{height} пикселей")
        print(f"  Максимальная ёмкость: {total_capacity:,} бит")
        print(f"  Требуется: {total_bits:,} бит")

        if total_bytes > max_data_bytes:
            excess_bytes = total_bytes - max_data_bytes
            excess_chars = -excess_bytes

            max_chars = max_data_bytes - 20  # минус служебные 20 байт

            raise ValueError(
                f"Сообщение слишком велико для изображения!\n"
                f"  Максимум для этого изображения: {max_chars:,} символов\n"
                f"  Вы пытаетесь встроить: {len(message):,} символов\n"
                f"  Уменьшите сообщение на {excess_chars:,} символов."
            )

        payload_ratio = total_bits / total_capacity

        print("Встраивание с ГПСЧ...")

        bits = []
        for byte in data_block:
            bits.extend([int(b) for b in format(byte, '08b')])

        total_bits_needed = len(bits)

        stego_array, bits_used, actual_ratio = self.stego.encode_with_prng(
            image_array, data_block, password, payload_ratio
        )

        print(f"  Встроено битов: {bits_used:,}")
        print(f"  Payload Ratio: {actual_ratio:.6%}")

        output_path = self.stego.save_image(stego_array, output_image)
        print(f"Стегоизображение сохранено: {output_path}")

        changed_pixels = np.sum(image_array != stego_array)
        total_components = height * width * 3

        print("-" * 40)
        print("АНАЛИЗ ВСТРАИВАНИЯ:")
        print(f"  Изменено битов: {changed_pixels:,}")
        print(f"  Встроено битов: {total_bits_needed:,}")

        actual_change_percentage = changed_pixels / total_components * 100

        print(f"  Фактический процент изменений: {actual_change_percentage:.6f}%")

        metadata = {
            "original_image": os.path.basename(image_path),
            "text_file": os.path.basename(text_file),
            "message_length": len(message),
            "message_bytes": len(message_bytes),
            "ciphertext_length": ciphertext_len,
            "iv": iv.hex(),
            "algorithm": "stream-rc4",
            "total_data_bytes": total_bytes,
            "total_data_bits": total_bits_needed,
            "image_capacity_bytes": max_data_bytes,
            "image_capacity_bits": total_capacity,
            "payload_ratio": float(payload_ratio),
            "changed_components": int(changed_pixels),
            "change_percentage": float(actual_change_percentage),
            "max_characters_capacity": max_data_bytes - 20,  # минус служебные
            "image_dimensions": f"{width}x{height}"
        }

        metadata_file = output_path.replace('.png', '.json').replace('embedded', 'analysis')
        with open(metadata_file, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, indent=2)

        print(f"Метаданные сохранены в {metadata_file}")

        return output_path, metadata

    def extract_message(self, stego_image, password, output_text_file):
        print("=" * 60)
        print("ПРОЦЕСС ИЗВЛЕЧЕНИЯ")
        print("=" * 60)

        print(f"Загрузка стегоизображения {stego_image}...")
        stego_array, _ = self.stego.load_image(stego_image)
        height, width, _ = stego_array.shape
        total_capacity = height * width * 3

        print(f"  Размер: {width}x{height} пикселей")
        print(f"  Максимальная ёмкость: {total_capacity:,} бит")

        print("Извлечение данных с ГПСЧ...")
        data_bytes = self.stego.decode_with_prng(stego_array, password)

        if len(data_bytes) < 20:  # минимум 4+16 байт
            raise ValueError(f"Недостаточно данных: {len(data_bytes)} < 20 байт")

        ciphertext_len = struct.unpack('>I', data_bytes[:4])[0]

        expected_total_len = 4 + 16 + ciphertext_len
        if len(data_bytes) < expected_total_len:
            data_bytes = data_bytes[:expected_total_len]

        iv = data_bytes[4:20]  # 16 байт
        ciphertext = data_bytes[20:20 + ciphertext_len]

        print(f"Извлечено {len(ciphertext)} байт шифртекста")
        print(f"  Длина ciphertext: {ciphertext_len} байт")
        print(f"  IV: {iv.hex()}")

        print("Дешифрование потоковым шифром...")
        key = password_to_key(password, key_length=32)
        message_bytes = rc4_encrypt_decrypt(ciphertext, key, iv)

        message = message_bytes.decode('utf-8', errors='ignore')

        with open(output_text_file, 'w', encoding='utf-8') as f:
            f.write(message)

        print(f"Сообщение сохранено в {output_text_file}")
        print(f"Длина извлеченного сообщения: {len(message)} символов")

        return message

    def _analyze_embedding(self, original, stego):
        diff = np.sum(original != stego)
        total_pixels = original.shape[0] * original.shape[1] * 3

        print("\n" + "-" * 40)
        print("АНАЛИЗ ВСТРАИВАНИЯ:")
        print(f"  Изменено пикселей: {diff}")
        print(f"  Всего пикселей: {total_pixels}")
        print(f"  Процент изменений: {diff / total_pixels * 100:.4f}%")

        analysis_data = {
            "changed_pixels": int(diff),
            "total_pixels": int(total_pixels),
            "change_percentage": float(diff / total_pixels * 100)
        }

        analysis_file = os.path.join(self.stego.results_folder, 'analysis', 'embedding_stats.json')
        with open(analysis_file, 'w', encoding='utf-8') as f:
            json.dump(analysis_data, f, indent=2)


def main():
    parser = argparse.ArgumentParser()

    subparsers = parser.add_subparsers(dest='command', required=True)

    embed_parser = subparsers.add_parser('embed')
    embed_parser.add_argument('--text', required=True)
    embed_parser.add_argument('--password', required=True)
    embed_parser.add_argument('--image', required=True)
    embed_parser.add_argument('--output', required=True)

    extract_parser = subparsers.add_parser('extract')
    extract_parser.add_argument('--image', required=True)
    extract_parser.add_argument('--password', required=True)
    extract_parser.add_argument('--output', required=True)

    args = parser.parse_args()

    system = SteganoSystem()

    if args.command == 'embed':
        output_path, metadata = system.embed_message(
            args.text, args.password, args.image, args.output
        )

        print("\n" + "=" * 60)
        print("ВСТРАИВАНИЕ ЗАВЕРШЕНО УСПЕШНО")
        print("=" * 60)
        print(f"Стегоизображение: {output_path}")
        print(f"Размер данных: {metadata['total_data_bits']} бит")
        print(f"Payload ratio: {metadata['payload_ratio']:.2%}")

    elif args.command == 'extract':
        message = system.extract_message(
            args.image, args.password, args.output
        )

        print("\n" + "=" * 60)
        print("ИЗВЛЕЧЕНИЕ ЗАВЕРШЕНО УСПЕШНО")
        print("=" * 60)
        print(f"Извлечённое сообщение сохранено в: {args.output}")
        print("Обрезать получаемое сообщение до первых двухста символов? y/n (defalut - y)")
        if input() != "n":
            print("\nПервые 200 символов извлечённого сообщения:")
            print("-" * 50)
            print(message[:200])
            if len(message) > 200:
                print("...")
            print("-" * 50)
        else:
            print("\nИзвлечённое сообщение:")
            print("-" * 50)
            print(message)
            print("-" * 50)


main()
