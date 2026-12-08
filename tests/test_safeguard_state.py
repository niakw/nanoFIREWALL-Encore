from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
class SafeguardStateTests(unittest.TestCase):
    def test_native_records_with_sanitizers(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/"test"
            subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror",
                "-fsanitize=address,undefined","-fno-omit-frame-pointer",
                str(ROOT/"src/safeguard_state.c"),
                str(ROOT/"src/third_party/sha256/sha256.c"),
                str(ROOT/"tests/test_safeguard_state.c"),"-o",str(out)],check=True)
            subprocess.run([str(out)],check=True)
