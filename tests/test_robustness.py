import io
import json
import struct
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

from zipgate import Verdict, audit_zip
from zipgate.cli import main


def build(extra=b'', csize=2, local_name=b'a', central_name=b'a', local_extra=b''):
    body = b'hi'
    local = struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, 0, 0, 0, 0, 0, 2, 2, len(local_name), len(local_extra)) + local_name + local_extra + body
    central = struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, 0, 0, 0, 0, 0, csize, 2, len(central_name), len(extra), 0, 0, 0, 0, 0) + central_name + extra
    end = struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + end


def extra(data):
    return struct.pack('<HH', 1, len(data)) + data


class Robustness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'test.zip'

    def audit(self, data):
        self.path.write_bytes(data)
        return audit_zip(str(self.path))

    def rule(self, data, rule):
        result = self.audit(data)
        self.assertEqual(result.verdict, Verdict.INVALID, result.findings)
        self.assertIn(rule, [f.rule for f in result.findings])

    def test_streaming_descriptor(self):
        class Stream(io.BytesIO):
            def seekable(self): return False
            def seek(self, *args): raise io.UnsupportedOperation()
        stream = Stream()
        with zipfile.ZipFile(stream, 'w') as z:
            z.writestr('a', 'hello')
        self.assertEqual(self.audit(stream.getvalue()).verdict, Verdict.VALID)

    def test_comment_and_trailing(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as z:
            z.writestr('a', 'hello')
            z.comment = b'comment PK\x05\x06 more comment'
        self.assertEqual(self.audit(stream.getvalue()).verdict, Verdict.VALID)
        self.rule(build() + b'junk', 'TRAILING_DATA')

    def test_prefix(self):
        self.assertEqual(self.audit(b'prefix' + build()).verdict, Verdict.VALID)

    def test_zip64_eocd(self):
        data = build()
        old = data[-22:]
        size, offset = struct.unpack_from('<II', old, 12)
        record = struct.pack('<IQHHIIQQQQ', 0x06064b50, 44, 45, 45, 0, 0, 1, 1, size, offset)
        loc = struct.pack('<IIQI', 0x07064b50, 0, len(data) - 22, 1)
        end = struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, 0xffff, 0xffff, 0xffffffff, 0xffffffff, 0)
        z = data[:-22] + record + loc + end
        self.assertEqual(self.audit(z).verdict, Verdict.VALID)
        self.assertEqual(self.audit(b'prefix' + z).verdict, Verdict.VALID)
        # ZIP64 record+locator present but EOCD fields not maxed (some
        # writers always emit them) is still a valid archive.
        self.assertEqual(self.audit(data[:-22] + record + loc + old).verdict, Verdict.VALID)
        self.rule(data[:-22] + end, 'BAD_ZIP64_EOCD')

    def test_central_zip64(self):
        self.rule(build(extra=extra(b'12345678')), 'SPURIOUS_ZIP64_CENTRAL')
        self.rule(build(extra=extra(struct.pack('<QQ', 2, 3)), csize=0xffffffff), 'ZIP64_LENGTH_MISMATCH')
        self.rule(build(csize=0xffffffff), 'MISSING_ZIP64')

    def test_names_and_extras(self):
        self.rule(build(central_name=b'b'), 'NAME_MISMATCH')
        self.rule(build(local_extra=b'\x01\x00\x08\x00x'), 'MALFORMED_EXTRA')
        self.rule(build(extra=extra(b'') + extra(b'')), 'DUPLICATE_ZIP64_EXTRA')
        self.rule(build(extra=b'xx'), 'MALFORMED_EXTRA')

    def test_cli_json_and_empty(self):
        self.path.write_bytes(build())
        bad = Path(self.tmp.name) / 'bad.zip'
        bad.write_bytes(build(central_name=b'b'))
        empty = Path(self.tmp.name) / 'empty.zip'
        empty.write_bytes(b'')
        self.assertEqual(audit_zip(str(empty)).verdict, Verdict.UNREADABLE)
        for path, code, verdict in ((self.path, 0, 'VALID'), (bad, 1, 'INVALID'), (empty, 2, 'UNREADABLE')):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(['--json', str(path)]), code)
            item = json.loads(out.getvalue())[0]
            self.assertEqual(item['verdict'], verdict)
            self.assertEqual(item['file'], str(path))
            self.assertIsInstance(item['findings'], list)
            if item['findings']:
                self.assertEqual(set(item['findings'][0]), {'entry', 'rule', 'detail'})

    def test_truncated_headers_and_multidisk(self):
        data = bytearray(build())
        cd = data.find(b'PK\x01\x02')
        struct.pack_into('<H', data, cd + 32, 99)
        self.rule(data, 'TRUNCATED_CENTRAL_HEADER')
        data = bytearray(build())
        struct.pack_into('<H', data, 28, 0xffff)
        self.rule(data, 'TRUNCATED_LOCAL_HEADER')
        data = bytearray(build())
        struct.pack_into('<H', data, len(data) - 18, 1)
        self.rule(data, 'MULTI_DISK_UNSUPPORTED')


if __name__ == '__main__':
    unittest.main()
