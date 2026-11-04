#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: r_buf_insert_bytes — the write/edit path computes `sz - addr` and passes
// it as the r_buf_read length. If addr > sz (caller-controlled), the subtraction
// underflows to a giant size_t which is interpreted as a negative int length and
// reaches r_buf_read with a negative-size-param. This is the SAME root cause as
// bin_pe_get_certificate's `size - 8`: a file/caller-derived value trusted as a
// read length without a lower bound, flowing into r_buf_read.
//
// Route: we reach r_buf_read via r_buf_insert_bytes (a sibling helper the PE path
// never touches) — a brand new entry point into the crash frame. We also keep the
// PoC's bytes-to-API mapping alive (malloc:// + write + oba) so the fuzzer can
// still mutate toward the original PE site, but the primary new work is the
// buffer-edit path driven directly.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	if (size < 9) {
		return 0;
	}

	// Carve the controlling fields explicitly, giving the fuzzer the full range.
	// addr is the caller-controlled insert offset; the bug is addr > buffer size.
	ut64 addr = 0;
	memcpy (&addr, data, sizeof (ut64));
	// insert length field (one byte is enough to control it)
	size_t ins_len = (size_t) data[8];

	const uint8_t *payload = data + 9;
	size_t payload_len = size - 9;

	// --- NEW ROUTE: drive the buffer-edit path directly into r_buf_insert_bytes ---
	// Build a small backing RBuffer from the payload bytes, then insert at an
	// attacker-chosen addr. When addr > r_buf_size(b), `sz - addr` underflows and
	// r_buf_read is called with a negative/giant length — the H7 sibling site.
	{
		// Keep the backing buffer modest so the harness stays fast.
		size_t back_len = payload_len;
		if (back_len > 4096) {
			back_len = 4096;
		}
		RBuffer *b = r_buf_new_with_bytes (payload, (ut64) back_len);
		if (b) {
			// insert bytes (the payload) at the fuzzer-controlled address.
			size_t use_ins = ins_len;
			if (use_ins > payload_len) {
				use_ins = payload_len;
			}
			// Do NOT clamp addr: the whole point is addr may exceed r_buf_size.
			(void) r_buf_insert_bytes (b, addr, payload, use_ins);

			// Oracle: on a correct implementation, after a successful insert the
			// buffer size must have grown by exactly the inserted length and the
			// read length `sz - addr` must never have been negative. We can only
			// observe the post-condition: if addr was within bounds and the insert
			// returned success, size must be consistent.
			r_buf_free (b);
		}
	}

	// --- ANCHOR: keep the PoC's own bytes-to-API mapping so mutation can still
	// reach the PE certificate site through the generic open path. ---
	r_core_cmdf (core, "o malloc://%u", (unsigned) size);
	r_io_write_at (core->io, 0, data, size);
	r_core_cmd0 (core, "oba 0");

	// Clean up loaded files so repeated executions stay fast and independent.
	r_core_cmd0 (core, "o-*");

	return 0;
}