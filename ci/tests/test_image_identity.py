import hashlib, io, json, os, sys, tarfile, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import image_identity as i

CONFIG = json.dumps({"architecture": "amd64", "rootfs": {"diff_ids": ["sha256:" + "1" * 64]}}).encode()
DIGEST = "sha256:" + hashlib.sha256(CONFIG).hexdigest()


def archive(entries, manifest=None):
    path = os.path.join(tempfile.mkdtemp(), "image.tar")
    with tarfile.open(path, "w") as tar:
        for name, data in list(entries.items()) + [("manifest.json", json.dumps(manifest if manifest is not None else [{"Config": "blobs/sha256/" + DIGEST[7:]}]).encode())]:
            info = tarfile.TarInfo(name); info.size = len(data); tar.addfile(info, io.BytesIO(data))
    return path


class ArchiveTests(unittest.TestCase):
    def test_config_digest_is_verified(self):
        self.assertEqual(i.archive_config(archive({"blobs/sha256/" + DIGEST[7:]: CONFIG})), DIGEST)
        legacy = archive({DIGEST[7:] + ".json": CONFIG}, [{"Config": DIGEST[7:] + ".json"}])
        self.assertEqual(i.archive_config(legacy), DIGEST)

    def test_tampered_or_ambiguous_archives_are_refused(self):
        for label, path in (("tampered config", archive({"blobs/sha256/" + DIGEST[7:]: CONFIG + b" "})),
                            ("two images", archive({"blobs/sha256/" + DIGEST[7:]: CONFIG}, [{"Config": "blobs/sha256/" + DIGEST[7:]}] * 2)),
                            ("missing blob", archive({})),
                            ("path traversal", archive({"../evil": b"x", "blobs/sha256/" + DIGEST[7:]: CONFIG}))):
            with self.subTest(label):
                with self.assertRaises((i.Mismatch, KeyError)):
                    i.archive_config(path)


class ManifestTests(unittest.TestCase):
    def manifest(self, **over):
        return json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": DIGEST}} | over)

    def test_same_image_passes_other_refused(self):
        path = os.path.join(tempfile.mkdtemp(), "m")
        with open(path, "w") as h: h.write(self.manifest())
        self.assertEqual(i.main(["manifest", path, "--expect", DIGEST]), 0)
        self.assertEqual(i.main(["manifest", path, "--expect", "sha256:" + "0" * 64]), 2)

    def test_index_and_unknown_types_refused(self):
        for raw in (json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []}),
                    self.manifest(mediaType="text/plain"), self.manifest(config={"digest": "md5:x"})):
            with self.subTest(raw=raw[:50]):
                with self.assertRaises(i.Mismatch):
                    i.manifest_config(raw)


if __name__ == "__main__":
    unittest.main()
