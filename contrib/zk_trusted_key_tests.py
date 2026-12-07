import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


script = Path(__file__).resolve().parents[1] / "contrib/zk_carrier/scripts/validate_onchain_pairs.py"
spec = importlib.util.spec_from_file_location("zk_diagnostic", script)
diagnostic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagnostic)


class TrustedKeyTests(unittest.TestCase):
    def test_requires_matching_trusted_key_and_circuit(self):
        pair = {"tag": "T", "system": "groth16", "tx_c": "c", "tx_r": "r",
                "commit32": diagnostic.dsha256(b"payload").hex(), "mode": 0,
                "payload_len": 7}
        decoded = {"mode": 0, "version": 1, "circuit_id": 1, "public_len": 2,
                   "proof_len": 23, "vk_len": 11, "public": b"[]",
                   "proof": b'{"protocol":"groth16"}', "vk": b'{"key":"a"}'}
        commitment = {"tag": "DZKC", "mode": 0, "commit32": pair["commit32"]}
        with tempfile.TemporaryDirectory() as directory:
            trusted = Path(directory) / "vk.json"
            trusted.write_text(json.dumps({"key": "a"}))
            with mock.patch.object(diagnostic, "fetch_raw_tx", return_value="00"), \
                 mock.patch.object(diagnostic, "parse_tx", return_value={}), \
                 mock.patch.object(diagnostic, "decode_op_return_commit", return_value=commitment), \
                 mock.patch.object(diagnostic, "reassemble_zkp1", return_value=(b"payload", 1)), \
                 mock.patch.object(diagnostic, "decode_zkp1", return_value=decoded), \
                 mock.patch.object(diagnostic, "snarkjs_verify", return_value=(True, "")) as verify, \
                 contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(diagnostic, "VK_G16", None):
                    self.assertEqual(diagnostic.validate(pair)[1], "NOT-VERIFIED")
                with mock.patch.object(diagnostic, "VK_G16", str(trusted)), \
                     mock.patch.object(diagnostic, "TRUSTED_CIRCUIT_ID", "2"):
                    self.assertEqual(diagnostic.validate(pair)[1], "FAIL")
                with mock.patch.object(diagnostic, "VK_G16", str(trusted)), \
                     mock.patch.object(diagnostic, "TRUSTED_CIRCUIT_ID", "1"):
                    decoded["vk"] = b'{"key":"b"}'
                    self.assertEqual(diagnostic.validate(pair)[1], "FAIL")
                    decoded["vk"] = b'{"key":"a"}'
                    self.assertEqual(diagnostic.validate(pair)[1], "PASS-PROOF")
                self.assertEqual(verify.call_count, 1)


if __name__ == "__main__":
    unittest.main()
