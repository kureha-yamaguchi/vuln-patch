#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive the DEX path AND open a genuinely different route into the
// bin-loading region via r_bin_open (a public entry point not called by any
// accepted harness). We keep the reference harness byte-to-API mapping for the
// PoC (malloc:// + raw bytes + oba), but FIRST build a DEX container from the
// fuzz bytes and drive it through r_bin_open / r_bin_reload so the fuzzer
// explores r_bin_dex_new_buf and its file-controlled size fields on the
// fixed build.

static RCore *g_core = NULL;

// Build a 112-byte DEX header with fuzzer-controlled size/offset fields
// and append the payload after it. The dex plugin's new_buf reads these
// LE32 fields and uses strings_size/strings_offset/data_size unchecked.
static ut8 *build_dex(const uint8_t *data, size_t size, size_t *out_len) {
	// Minimum header is 112 bytes. We overlay fuzz-controlled bytes
	// onto the field region so the fuzzer owns the size/offset words.
	size_t hdr = 112;
	size_t payload = size;
	size_t total = hdr + payload;
	ut8 *buf = (ut8 *)malloc(total);
	if (!buf) {
		return NULL;
	}
	memset(buf, 0, total);

	// magic: "dex\n035\0"
	buf[0] = 'd'; buf[1] = 'e'; buf[2] = 'x'; buf[3] = '\n';
	buf[4] = '0'; buf[5] = '3'; buf[6] = '5'; buf[7] = '\0';

	// Splice fuzz bytes into the header field region [8 .. 112) so the
	// fuzzer directly controls checksum/signature/sizes/offsets, and
	// append the remainder as payload the offsets can point into.
	size_t copy_into_hdr = size;
	if (copy_into_hdr > hdr - 8) {
		copy_into_hdr = hdr - 8;
	}
	if (copy_into_hdr > 0) {
		memcpy(buf + 8, data, copy_into_hdr);
	}
	// Append full payload after header too (lets offsets index real data).
	if (payload > 0) {
		memcpy(buf + hdr, data, payload);
	}

	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new();
		if (!g_core) {
			return 0;
		}
	}
	RCore *r = g_core;

	// ---- Route A: genuinely new entry point into the bin region. ----
	// Build a DEX container from the fuzz bytes and open it through the
	// public r_bin API (r_bin_open / r_bin_reload) over a malloc:// desc.
	// This drives r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> load_buffer -> r_bin_dex_new_buf with the
	// file-controlled strings_size/offset and data_size fields, the H5
	// sibling site, and exercises r_bin_open which no accepted harness calls.
	{
		size_t dlen = 0;
		ut8 *dex = build_dex(data, size, &dlen);
		if (dex) {
			char uri[128];
			snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)dlen);
			RIODesc *desc = r_io_open(r->io, uri, R_PERM_RW, 0644);
			if (desc) {
				r_io_desc_write(desc, dex, (int)dlen);
				// Public bin entry point not called by accepted harnesses.
				RBinOptions opt;
				r_bin_options_init(&opt, desc->fd, 0, 0, r->bin->rawstr);
				r_bin_open(r->bin, uri, &opt);
				// Also exercise the reload public entry on the same fd.
				r_bin_reload(r->bin, desc->fd, 0);
				r_io_desc_close(desc);
			}
			free(dex);
		}
	}

	// ---- Route B: keep the reference harness's exact byte-to-API mapping
	// so the recorded PoC still reaches the anchored PE certificate site. ----
	// This preserves the PoC's validity as a seed while Route A above opens
	// the new DEX route.
	{
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);
		r_core_cmd0(r, "oba 0");
		r_core_cmd0(r, "ia");
	}

	// Clean up loaded files/bins so state does not accumulate across inputs
	// (do not free objects the library still owns; just reset loaded set).
	r_core_cmd0(r, "o--");

	return 0;
}