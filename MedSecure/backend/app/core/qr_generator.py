
import json

import qrcode
from PIL import Image
from qrcode.constants import ERROR_CORRECT_M



def create_qr_image(signed_payload: dict) -> Image.Image:
    """Generate a QR image containing a signed medicine payload."""

    qr_data = json.dumps(
        signed_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=15,
        border=4,
    )

    qr.add_data(qr_data, optimize=0)
    qr.make(fit=True)

    return qr.make_image(
        fill_color="black",
        back_color="white",
    ).convert("RGB")
