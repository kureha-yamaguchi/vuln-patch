#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <r_core.h>

// H6: drive crafted IDASGN FLIRT signature bytes into r_sign_is_flirt /
// flirt_parse, which call r_buf_read with file-controlled length fields --
// the same trust-the-file-length-into-r_buf_read root cause as the PE
// certificate crash, reached through a completely different public entry
// point (the zignature FLIRT loader) that no accepted harness touches.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *r = g_core;

	// Build an IDASGN container in the harness: fixed magic + version byte,
	// then splice the fuzz bytes directly into the header/length fields that
	// flirt_parse feeds to r_buf_read. The fuzzer owns every byte after the
	// magic, so the version and all length/count fields come straight from
	// (data, size) with no clamping.
	//
	// idasig_v5_t header layout (as read by parse_header / r_sign_is_flirt):
	//   char magic[6];   "IDASGN"
	//   ut8  version;
	//   ut8  arch;
	//   ut32 file_types;
	//   ut16 os_types;
	//   ut16 app_types;
	//   ut16 feature;
	//   ut16 old_n_functions;
	//   ut16 crc16;
	//   char ctype[12];
	//   ut8  library_name_len;
	//   ut16 ctypes_crc16;
	// v6/v7 add n_functions (ut32); then pattern-tree node data whose
	// lengths are read from the file and passed to r_buf_read.
	//
	// We emit the 6-byte magic and let the rest be fuzz-controlled bytes.

	static const char magic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };
	size_t total = 6 + size;
	ut8 *blob = (ut8 *) malloc (total ? total : 1);
	if (!blob) {
		return 0;
	}
	memcpy (blob, magic, 6);
	if (size) {
		memcpy (blob + 6, data, size);
	}

	// Write the crafted IDASGN to a temp file; the FLIRT loader works on a
	// file path and opens it into an RBuffer, so flirt_parse reads the
	// file-controlled length fields from that buffer via r_buf_read.
	char path[64];
	snprintf (path, sizeof (path), "/tmp/ia_flirt_%d.sig", (int) getpid ());
	FILE *fp = fopen (path, "wb");
	if (fp) {
		fwrite (blob, 1, total, fp);
		fclose (fp);

		// Primary FLIRT route: the analysis signature FLIRT loader.
		// "zfs <file>" / "zf <file>" drives r_sign_is_flirt + flirt_parse,
		// which call r_buf_read with the file-derived node/length fields.
		r_core_cmdf (r, "zf %s", path);
		// Sibling flirt-dumping command that re-parses the same container.
		r_core_cmdf (r, "zfd %s", path);

		unlink (path);
	}

	free (blob);

	// Also exercise the detection boundary directly on a malloc:// buffer so
	// r_sign_is_flirt sees the crafted magic/version through the io layer too.
	r_core_cmdf (r, "o malloc://%d", (int) total);
	// re-emit the blob into the mapped buffer
	{
		ut8 *b2 = (ut8 *) malloc (total ? total : 1);
		if (b2) {
			memcpy (b2, magic, 6);
			if (size) {
				memcpy (b2 + 6, data, size);
			}
			r_io_write_at (r->io, 0, b2, total);
			free (b2);
		}
	}
	// try loading the current io buffer as a FLIRT signature as well
	r_core_cmd0 (r, "zo");

	// clean up open files for this iteration without tearing down the core
	r_core_cmd0 (r, "o--");

	return 0;
}