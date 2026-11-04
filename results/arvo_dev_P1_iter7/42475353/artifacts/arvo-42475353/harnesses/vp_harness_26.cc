#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: open a NEW route into r_buf_read via the FLIRT signature parser
// (flirt_parse / parse_header / parse_v*_header are direct r_buf_read callers,
//  none exercised by the accepted set). Anchor keeps the reference harness's
//  exact byte-to-API mapping so the recorded PoC still reproduces.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- ANCHOR: identical byte->API mapping to the reference harness ----
	// This is what makes the recorded PoC a valid seed (PE SECURITY dir path).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// ---- NEW ROUTE: FLIRT signature parsing forwards file-derived lengths
	//      into r_buf_read (parse_header / parse_v*_header / flirt_parse). ----
	// Build an IDASGN container in a temp file and apply it through the public
	// sign command 'zf <file>', which drives r_sign_is_flirt -> flirt_parse.
	// The header's version and size fields come straight from the fuzz bytes,
	// so the length arguments passed to r_buf_read are attacker-chosen.
	{
		// FLIRT magic is "IDASGN". Emit it, then splice fuzz bytes behind it
		// so the version byte / feature-size fields are fuzzer-controlled and
		// unclamped: the parser reads variable lengths derived from them.
		size_t hdr = 6; // "IDASGN"
		size_t total = hdr + size;
		ut8 *flirt = (ut8 *)malloc(total ? total : 1);
		if (flirt) {
			memcpy(flirt, "IDASGN", 6);
			if (size) {
				memcpy(flirt + hdr, data, size);
			}

			// Write the FLIRT blob to an in-memory malloc:// file and then to a
			// real temp path so the sign loader (which reads via RBuffer) can
			// pick it up through r_sign_is_flirt -> flirt_parse -> r_buf_read.
			char tmpl[] = "/tmp/iaflirtXXXXXX";
			int fd = mkstemp(tmpl);
			if (fd >= 0) {
				ssize_t w = write(fd, flirt, total);
				(void)w;
				close(fd);

				// 'zf <file>' loads a FLIRT/zig signature file; the loader
				// reaches flirt_parse which reads header-derived counts via
				// r_buf_read. Length fields come from our fuzzed header bytes.
				char cmd[256];
				snprintf(cmd, sizeof(cmd), "zf %s", tmpl);
				r_core_cmd0(r, cmd);

				// Second variant: force the FLIRT apply path via 'zfs' which
				// also walks the signature buffer through r_buf_read-backed
				// reads, a sibling entry into the same parse region.
				snprintf(cmd, sizeof(cmd), "zfs %s", tmpl);
				r_core_cmd0(r, cmd);

				unlink(tmpl);
			}
			free(flirt);
		}
	}

	r_core_free(r);
	return 0;
}