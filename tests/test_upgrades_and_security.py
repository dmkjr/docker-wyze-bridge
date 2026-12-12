"""Unit tests for v3 upgrades, merged PR fixes, and security hardening."""

import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

APP_DIR = Path(__file__).resolve().parents[1] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

_TMP_ROOT = tempfile.mkdtemp(prefix="wyze_bridge_test_")
os.environ.setdefault("TOKEN_PATH", os.path.join(_TMP_ROOT, "tokens"))
os.environ.setdefault("IMG_DIR", os.path.join(_TMP_ROOT, "img"))


class TestApiModels(unittest.TestCase):
    def test_new_camera_models_and_uri_mac_lowercase(self):
        from wyzecam.api_models import WyzeCamera, WyzeCredential

        cam = WyzeCamera(
            mac="AABBCCDDEEFF",
            product_model="GW_DBD",
            nickname="Front Door",
        )
        self.assertEqual(cam.model_name, "Doorbell Duo")

        pan4 = WyzeCamera(mac="112233445566", product_model="HL_PAN4")
        self.assertEqual(pan4.model_name, "Pan V4")
        self.assertTrue(pan4.is_pan_cam)
        self.assertTrue(pan4.is_2k)

        with patch.dict(os.environ, {"URI_MAC": "true", "URI_SEPARATOR": "-"}):
            self.assertEqual(cam.name_uri, "front-door-eeff")

        c1 = WyzeCredential()
        c2 = WyzeCredential()
        self.assertNotEqual(c1.phone_id, c2.phone_id)


class TestSecurityAndAuth(unittest.TestCase):
    def test_onvif_auth_and_invalid_nonce(self):
        from wyzebridge.auth import WbAuth, onvif_hash

        nonce_b64 = base64.b64encode(b"random-nonce-bytes").decode()
        created = "2026-12-12T19:00:00Z"

        with patch.object(WbAuth, "enabled", True), patch.object(
            WbAuth, "api", "secret-api-key"
        ):
            digest = onvif_hash(nonce_b64, created, "secret-api-key")
            self.assertTrue(
                WbAuth.auth_onvif(
                    {
                        "username": "wb",
                        "password": digest,
                        "nonce": nonce_b64,
                        "created": created,
                    }
                )
            )
            self.assertFalse(
                WbAuth.auth_onvif(
                    {
                        "username": "wb",
                        "password": "wrong",
                        "nonce": nonce_b64,
                        "created": created,
                    }
                )
            )
            # Malformed base64 nonce must not raise
            self.assertFalse(
                WbAuth.auth_onvif(
                    {
                        "username": "wb",
                        "password": digest,
                        "nonce": "!!!not-base64!!!",
                        "created": created,
                    }
                )
            )

        # Empty API key must not authenticate
        with patch.object(WbAuth, "enabled", True), patch.object(WbAuth, "api", ""):
            self.assertFalse(
                WbAuth.auth_onvif(
                    {
                        "username": "wb",
                        "password": "",
                        "nonce": nonce_b64,
                        "created": created,
                    }
                )
            )

    def test_verify_password_empty_api_key_rejected_and_url_for_safe(self):
        from flask import Flask
        from wyzebridge import web_ui
        from wyzebridge.auth import WbAuth

        app = Flask(__name__)

        @app.route("/")
        def index():
            return "ok"

        with patch.object(WbAuth, "enabled", True), patch.object(
            WbAuth, "api", ""
        ), patch.object(WbAuth, "username", "wbadmin"):
            with app.test_request_context("/api/test?api="):
                self.assertFalse(web_ui.verify_password("", ""))

        with patch.object(WbAuth, "enabled", True), patch.object(
            WbAuth, "api", "real-token"
        ):
            with app.test_request_context("/api/test?api=real-token"):
                self.assertTrue(web_ui.verify_password("", ""))
            with app.test_request_context("/restart/all?api=real-token"):
                self.assertFalse(web_ui.verify_password("", ""))

        with app.test_request_context(
            "/", headers={"X-Forwarded-Prefix": "https://evil.example"}
        ):
            self.assertEqual(web_ui.url_for("index"), "/")

        with app.test_request_context(
            "/", headers={"X-Forwarded-Prefix": "//evil.example"}
        ):
            self.assertEqual(web_ui.url_for("index"), "/")

        with app.test_request_context(
            "/", headers={"X-Ingress-Path": "/api/hassio_ingress/abc123/"}
        ):
            self.assertEqual(web_ui.url_for("index"), "/api/hassio_ingress/abc123/")


class TestMediaMtxConfig(unittest.TestCase):
    def test_mtx_v122_hooks(self):
        from wyzebridge import mtx_server

        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as tf:
            tf.write("{}\n")
            cfg_path = tf.name

        try:
            with patch.object(mtx_server, "MTX_CONFIG", cfg_path):
                srv = mtx_server.MtxServer()
                srv.setup_auth(api="", stream="")
                with open(cfg_path, "r") as f:
                    data = yaml.safe_load(f)
            defaults = data["pathDefaults"]
            self.assertIn("runOnOnline", defaults)
            self.assertIn("runOnOffline", defaults)
            self.assertNotIn("runOnReady", defaults)
            self.assertNotIn("runOnNotReady", defaults)
            self.assertIn("Ready!", defaults["runOnOnline"])
            self.assertIn("NotReady!", defaults["runOnOffline"])
            users = data["authInternalUsers"]
            self.assertTrue(users)
            for user in users:
                self.assertTrue(user.get("user"))
        finally:
            os.unlink(cfg_path)


class TestXxteaCompat(unittest.TestCase):
    def test_xxtea_decrypt_without_padding(self):
        import xxtea

        key = b"0123456789abcdef"
        plaintext = b"16-byte-payload!"
        encrypted = xxtea.encrypt(plaintext, key, padding=False)
        decrypted = xxtea.decrypt(encrypted, key, padding=False)
        self.assertEqual(decrypted, plaintext)


class TestCustomRtspPort(unittest.TestCase):
    def test_ffmpeg_respects_mtx_rtspaddress(self):
        from wyzebridge.ffmpeg import get_ffmpeg_cmd

        with patch.dict(os.environ, {"MTX_RTSPADDRESS": ":8555"}):
            cmd = get_ffmpeg_cmd("front-door", "h264", {})
            self.assertTrue(any("rtsp://0.0.0.0:8555/front-door" in arg for arg in cmd))


class TestTutkConnectInput(unittest.TestCase):
    def test_iotc_connect_by_uid_ex_uses_auth_type_zero(self):
        from ctypes import c_int
        from unittest.mock import MagicMock

        from wyzecam.tutk import tutk

        captured = {}

        def fake_connect(p2p_id, session_id, connect_input_ptr):
            captured["auth_type"] = connect_input_ptr._obj.authentication_type
            captured["timeout"] = connect_input_ptr._obj.timeout
            return c_int(0)

        lib = MagicMock()
        lib.IOTC_Connect_ByUIDEx.side_effect = fake_connect
        tutk.iotc_connect_by_uid_ex(lib, "TESTUID1234567890123", c_int(1), "12345678", 15)
        self.assertEqual(captured["auth_type"], 0)
        self.assertEqual(captured["timeout"], 15)


if __name__ == "__main__":
    unittest.main()
