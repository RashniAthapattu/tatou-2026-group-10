"""Toy watermarking method that writes the secret after the end of the PDF.

It used to run shell commands, which allowed command injection.
Now it uses only Python. The name is kept so that existing versions still work.
"""
from watermarking_method import SecretNotFoundError, WatermarkingMethod, load_pdf_bytes


class UnsafeBashBridgeAppendEOF(WatermarkingMethod):

    name = "bash-bridge-eof"

    @staticmethod
    def get_usage() -> str:
        return "Toy method that appends a watermark record after the PDF EOF. Position and key are ignored."

    def is_watermark_applicable(self, pdf, position=None) -> bool:
        return True

    def add_watermark(self, pdf, secret, key, position=None) -> bytes:
        data = load_pdf_bytes(pdf)
        if not secret:
            raise ValueError("Secret must not be empty")
        return data + b"\n" + secret.encode("utf-8")

    def read_secret(self, pdf, key) -> str:
        data = load_pdf_bytes(pdf)
        end = data.rfind(b"%%EOF")
        if end == -1:
            raise SecretNotFoundError("No end of file marker found")
        secret = data[end + len(b"%%EOF"):].strip()
        if not secret:
            raise SecretNotFoundError("No watermark found")
        return secret.decode("utf-8")