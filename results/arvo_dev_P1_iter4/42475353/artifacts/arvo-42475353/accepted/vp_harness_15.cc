#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: drive r_bin_object_new's load_bytes branch through cmd_open_bin's "oba <addr>"
// path, where opt->offset is set to an attacker-chosen value. When offset > bytes_sz
// the subtraction bytes_sz - offset underflows, and an unvalidated size flows into
// r_buf_read_at / r_buf_read. We keep the reference harness's byte->API mapping for
// the PoC (malloc:// + write_at + oba) so the recorded PoC still anchors at the known
// PE certificate site, and additionally exercise the offset-carrying "oba <addr>"
// route which no accepted harness drives.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Carve a load offset from the first bytes of the input and give the fuzzer
	// the whole range (do NOT clamp to a safe value). This is the controlling
	// field for the root cause in r_bin_object_new (offset vs bytes_sz).
	ut64 offset = 0;
	{
		// Use up to 8 leading bytes as the offset; this is in addition to,
		// not instead of, the payload (we still write ALL bytes into the fd
		// exactly like the reference harness, so the PoC bytes reach the API
		// unchanged).
		size_t n = size < 8 ? size : 8;
		for (size_t i = 0; i < n; i++) {
			offset = (offset << 8) | (ut64)data[i];
		}
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: open an in-memory fd sized to the
	// input and write the raw bytes into it. The PoC bytes land at offset 0
	// untranslated.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Route 1 (anchor): plain "oba 0" — identical to the reference harness, so
	// the recorded PoC reaches bin_pe_get_certificate at the known site.
	r_core_cmd0 (r, "oba 0");

	// Route 2 (H3, the new route): "oba <baddr> <offset>" drives cmd_open_bin's
	// branch that sets opt.offset / opt.loadaddr = addr and opt.baseaddr = baddr,
	// then calls r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new.
	// With an attacker-chosen offset this exercises the load_bytes size path
	// where bytes_sz - offset can underflow. The command form "oba B A" sets
	// baseaddr=B and mapaddr/offset=A inside cmd_open_bin.
	{
		char cmd[128];
		snprintf (cmd, sizeof (cmd), "oba 0x0 0x%llx",
			(unsigned long long)offset);
		r_core_cmd0 (r, cmd);
	}

	// Route 3: also drive a single-arg offset form, which hits the
	// baseaddr=offset=loadaddr=addr branch of cmd_open_bin -> r_bin_open_io.
	{
		char cmd[128];
		snprintf (cmd, sizeof (cmd), "oba 0x%llx",
			(unsigned long long)offset);
		r_core_cmd0 (r, cmd);
	}

	r_core_free (r);
	return 0;
}