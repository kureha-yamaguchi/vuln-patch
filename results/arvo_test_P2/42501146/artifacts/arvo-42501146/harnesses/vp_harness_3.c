#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"
#include "../../core/msg_translator.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	/* Keep the PoC's bytes-to-API mapping: the payload is the raw SIP
	 * message buffer, no length prefix, no re-encoding. We route it in
	 * through build_sip_msg_from_buf(), a public entry point that no
	 * accepted harness reaches; it internally invokes parse_msg() ->
	 * parse_headers() -> get_hdr_field() -> parse_content_length(),
	 * driving the same touched region along a fresh call chain. */
	char *buf = (char*)malloc(size + 1);
	if (buf == NULL) {
		return 0;
	}
	memcpy(buf, data, size);
	buf[size] = '\0';

	struct sip_msg msg;
	memset(&msg, 0, sizeof(msg));

	/* build_sip_msg_from_buf() takes a copy of the buffer into the msg
	 * structure and runs the full parse path. */
	if (build_sip_msg_from_buf(&msg, buf, (int)size, 0) == 0) {
		/* Exercise further parsers over the already-parsed state so the
		 * fuzzer can explore deeper on the fixed build where the original
		 * crash no longer fires. */
		parse_headers(&msg, HDR_EOH_F, 0);
		parse_sdp(&msg);
	}

	free_sip_msg(&msg);
	free(buf);

	return 0;
}