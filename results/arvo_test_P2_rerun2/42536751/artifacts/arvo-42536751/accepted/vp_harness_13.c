#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/* Public parser entry points declared in gpac/avparse.h (pulled by project build).
   Declare them here with the exact signatures from av_parsers.c so we call the
   real library code without relying on a header path we cannot see. */
typedef struct __tag_hevc_state HEVCState;
typedef struct __tag_vvc_state VVCState;

void gf_hevc_parse_sei(char *buffer, u32 nal_size, HEVCState *hevc);
void gf_vvc_parse_sei(char *buffer, u32 nal_size, VVCState *vvc);

/* HEVCState / VVCState are large aggregates; allocate zeroed blobs big enough
   to satisfy the library's writes. We only pass them opaquely to the parsers. */
#define STATE_BLOB_SIZE (1<<18)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 3) return 0;

	/* Carve: first byte selects HEVC vs VVC SEI route; remainder is the NAL buffer. */
	u8 sel = data[0];
	const uint8_t *payload = data + 1;
	u32 nal_size = (u32)(size - 1);

	/* gf_hevc_vvc_parse_sei reads buffer[0] and builds a bitstream over nal_size;
	   feed the raw payload, matching the PoC bytes-to-API mapping (no re-encoding). */
	char *buf = (char *)malloc(nal_size ? nal_size : 1);
	if (!buf) return 0;
	if (nal_size) memcpy(buf, payload, nal_size);

	/* Opaque, zeroed state blobs big enough for the real struct. */
	void *state = calloc(1, STATE_BLOB_SIZE);
	if (!state) { free(buf); return 0; }

	if (sel & 1) {
		/* HEVC SEI route -> gf_hevc_parse_sei -> gf_hevc_vvc_parse_sei (touched fn) */
		gf_hevc_parse_sei(buf, nal_size, (HEVCState *)state);
	} else {
		/* VVC SEI route -> gf_vvc_parse_sei -> gf_hevc_vvc_parse_sei (touched fn) */
		gf_vvc_parse_sei(buf, nal_size, (VVCState *)state);
	}

	/* Re-entrant exercise: run the other route on the same state blob to probe
	   state carried across calls (mdcv/clli/3d_ref flags). */
	memset(state, 0, STATE_BLOB_SIZE);
	if (sel & 1) {
		gf_vvc_parse_sei(buf, nal_size, (VVCState *)state);
	} else {
		gf_hevc_parse_sei(buf, nal_size, (HEVCState *)state);
	}

	free(state);
	free(buf);
	return 0;
}