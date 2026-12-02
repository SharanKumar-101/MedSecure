
import json

import cv2
import numpy as np


def decode_qr_image(image_bytes: bytes) -> dict:
    """Decode a QR image and return its JSON payload."""

    if not image_bytes:
        raise ValueError("Uploaded image is empty")

    image_array = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        raise ValueError("Invalid or unsupported image")

    detector = cv2.QRCodeDetector()
    decoded_text, points, _ = detector.detectAndDecode(image)

    if not decoded_text:
        raise ValueError("No readable QR code found")

    # Work around OpenCV returning the same QR payload twice.
    if len(decoded_text) % 2 == 0:
        midpoint = len(decoded_text) // 2
        first_half = decoded_text[:midpoint]
        second_half = decoded_text[midpoint:]

        if first_half == second_half:
            decoded_text = first_half

    try:
        payload = json.loads(decoded_text)
    except json.JSONDecodeError:
        raise ValueError("QR code does not contain valid JSON") from None

    if not isinstance(payload, dict):
        raise ValueError("QR payload must be a JSON object")

    return payload
