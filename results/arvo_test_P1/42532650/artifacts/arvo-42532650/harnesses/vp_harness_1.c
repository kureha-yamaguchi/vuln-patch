#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* These are GF_EXPORT public API in the RTSP module; declare in case the
   installed headers don't surface them in this build path. The crash frames
   name gf_rtsp_session_new / RTSP_UnpackURL directly, and the call graph
   lists gf_rtsp_load_service_name as the sibling route into RTSP_UnpackURL. */
typedef struct __tag_rtsp_session GF_RTSPSession;

GF_RTSPSession *gf_rtsp_session_new(char *sURL, u16 DefaultPort);
GF_Err gf_rtsp_load_service_name(GF_RTSPSession *sess, char *URL);
void gf_rtsp_session_del(GF_RTSPSession *sess);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* carve a NUL-terminated URL string straight from the fuzz input.
	   The PoC is "rtsph://:-1.1701411834604692317316873037158841057272aaa..."
	   fed verbatim as the URL argument - same bytes-to-API mapping, no
	   length prefix, no re-encoding. */
	if (size == 0) return 0;

	/* ensure the gpac allocator / sys layer is initialised so the RTSP
	   session new path (gf_strdup, gf_list_new, gf_rtsp_set_buffer_size)
	   behaves as in the real filter pipeline. */
	gf_sys_init(GF_MemTrackerNone, NULL);

	char *url = (char *) malloc(size + 1);
	if (!url) {
		gf_sys_close();
		return 0;
	}
	memcpy(url, data, size);
	url[size] = 0;

	/* ---- most direct route: gf_rtsp_session_new -> RTSP_UnpackURL ----
	   This is the exact frame chain from the crash report (frames #0/#1).
	   RTSP_UnpackURL copies the schema into schema[10] and the host into
	   text[1024]; a malformed/overlong schema or host drives the stack
	   write that crashed. Try a few DefaultPort values because
	   gf_rtsp_session_new branches on Port (80/8080/443/8443) which can
	   steer tunnel/SSL paths that re-touch the parsed strings. */
	{
		u16 ports[] = {0, 554, 80, 443, 8080, 8443};
		u32 i;
		for (i = 0; i < sizeof(ports)/sizeof(ports[0]); i++) {
			/* fresh copy each call: RTSP_UnpackURL mutates sURL in place
			   (it NUL-terminates at '?', toggles ':' / '@'), so reusing a
			   dirtied buffer would change what the parser sees. */
			char *u2 = (char *) malloc(size + 1);
			if (!u2) break;
			memcpy(u2, url, size + 1);

			GF_RTSPSession *sess = gf_rtsp_session_new(u2, ports[i]);
			if (sess) {
				/* ---- sibling route into RTSP_UnpackURL ----
				   gf_rtsp_load_service_name(sess, URL) re-parses a URL
				   through the same RTSP_UnpackURL on an existing session,
				   exercising the schema/host copy a second time along a
				   path the first call did not. */
				char *u3 = (char *) malloc(size + 1);
				if (u3) {
					memcpy(u3, url, size + 1);
					gf_rtsp_load_service_name(sess, u3);
					free(u3);
				}
				gf_rtsp_session_del(sess);
			}
			free(u2);
		}
	}

	free(url);
	gf_sys_close();
	return 0;
}