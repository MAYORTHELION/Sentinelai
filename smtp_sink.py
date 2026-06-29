"""Local SMTP capture server for DEMO/testing only.

Listens on 127.0.0.1:1025 and writes every received message to
captured_emails.txt so we can verify the SOC tool's email notifications
end-to-end without a real mail server. Not part of the product.
"""
import time

from aiosmtpd.controller import Controller

CAPTURE_FILE = "captured_emails.txt"


class CaptureHandler:
    async def handle_DATA(self, server, session, envelope):
        with open(CAPTURE_FILE, "a", encoding="utf-8") as fh:
            fh.write("\n==================== EMAIL RECEIVED ====================\n")
            fh.write(f"From: {envelope.mail_from}\n")
            fh.write(f"To:   {', '.join(envelope.rcpt_tos)}\n")
            fh.write("-------------------------------------------------------\n")
            fh.write(envelope.content.decode("utf-8", "replace"))
            fh.write("\n=======================================================\n")
        print(f"[sink] captured message to {', '.join(envelope.rcpt_tos)}", flush=True)
        return "250 Message accepted for delivery"


if __name__ == "__main__":
    controller = Controller(CaptureHandler(), hostname="127.0.0.1", port=1025)
    controller.start()
    print("[sink] Local SMTP capture server listening on 127.0.0.1:1025", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        controller.stop()
