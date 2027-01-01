"""Safe implementation of the bash-bridge-eof watermarking method."""

from __future__ import annotations

from typing import Final

from watermarking_method import (
    SecretNotFoundError,
    WatermarkingMethod,
    load_pdf_bytes,
)


class UnsafeBashBridgeAppendEOF(WatermarkingMethod):
    """Append and read a watermark without executing shell commands."""

    name: Final[str] = "bash-bridge-eof"

    @staticmethod
    def get_usage() -> str:
        return (
            "Toy method that appends a watermark record after the PDF EOF. "
            "Position and key are ignored."
        )

    def add_watermark(
        self,
        pdf,
        secret: str,
        key: str,
        position: str | None = None,
    ) -> bytes:
        """Append the secret directly to the PDF bytes."""
        data = load_pdf_bytes(pdf)

        if not isinstance(secret, str) or not secret:
            raise ValueError("Secret must be a non-empty string")

        separator = b"" if data.endswith(b"\n") else b"\n"
        return data + separator + secret.encode("utf-8")

    def is_watermark_applicable(
        self,
        pdf,
        position: str | None = None,
    ) -> bool:
        return True

    def read_secret(self, pdf, key: str) -> str:
        """Read the content appended after the final PDF EOF marker."""
        data = load_pdf_bytes(pdf)

        marker = b"%%EOF"
        index = data.rfind(marker)

        if index == -1:
            raise SecretNotFoundError("No PDF EOF marker found")

        secret_bytes = data[index + len(marker):].lstrip(b"\r\n")

        if not secret_bytes:
            raise SecretNotFoundError("No watermark secret found")

        return secret_bytes.decode("utf-8", errors="replace")


__all__ = ["UnsafeBashBridgeAppendEOF"]
