#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/ietf.h>

/*
 * Route: drive the fuzzed bytes as an RTSP URL directly into the public
 * gf_rtsp_session_new() entry point, which calls RTSP_UnpackURL() -- the
 * touched region. This is a distinct public API route from the
 * filelist/filter-session chain the other harnesses walk.
 *
 * We also exercise a second public entry point gf_rtsp_get_session_port()
 * on the resulting session (a sibling API no accepted harness calls) to
 * drive the parsed state further, and add a metamorphic oracle on the
 * parsed port.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1) return 0;
	if (size > 65536) return 0;

	/* NUL-terminated copy of the raw PoC bytes -- same bytes-to-API mapping:
	   the URL string is the fuzz payload, no re-encoding. */
	char *url = (char *) malloc(size + 1);
	if (!url) return 0;
	memcpy(url, data, size);
	url[size] = 0;

	/* First parse: default port 554 */
	GF_RTSPSession *sess = gf_rtsp_session_new(url, 554);
	if (sess) {
		/* sibling public API: read back parsed port */
		u16 p1 = gf_rtsp_get_session_port(sess);

		gf_rtsp_session_del(sess);

		/* Metamorphic / idempotence-ish oracle: re-parse the same URL with a
		   different default port. The URL-embedded port (if any) must win in
		   both cases, so the reported port must be identical regardless of the
		   default we pass. A disagreement that is NOT attributable to the
		   default fallback indicates inconsistent URL parsing. */
		char *url2 = (char *) malloc(size + 1);
		if (url2) {
			memcpy(url2, data, size);
			url2[size] = 0;
			GF_RTSPSession *sess2 = gf_rtsp_session_new(url2, 8554);
			if (sess2) {
				u16 p2 = gf_rtsp_get_session_port(sess2);
				/* If first parse yielded a non-default port, it must be stable. */
				if (p1 != 554 && p1 != 0 && p1 != p2
				    && p2 != 8554 /* p2 not merely the other default */) {
					fprintf(stderr,
						"[oracle:rtsp_port_unstable] port differs across default-port: %u vs %u\n",
						(unsigned) p1, (unsigned) p2);
					abort();
				}
				gf_rtsp_session_del(sess2);
			}
			free(url2);
		}
	}

	free(url);
	return 0;
}