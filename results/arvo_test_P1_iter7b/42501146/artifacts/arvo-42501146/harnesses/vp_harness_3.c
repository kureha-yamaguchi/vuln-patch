#include "../parser/sdp/sdp.h"
#include "../parser/parse_uri.c"
#include "../parser/parse_hname2.h"
#include "../parser/contact/parse_contact.h"
#include "../parser/parse_refer_to.h"
#include "../parser/parse_ppi_pai.h"
#include "../parser/parse_privacy.h"
#include "../parser/parse_diversion.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* H4: drive the (data,size) SIP message through the KEMI header API
 * sr_kemi_hdr_insert(), which independently calls
 * parse_headers(msg, HDR_EOH_F, 0) -> get_hdr_field -> parse_content_length
 * over the raw, non-NUL-terminated msg->buf. This is a second public
 * entry point into the crash region that no accepted harness exercises. */

int sr_kemi_hdr_insert(sip_msg_t *msg, str *txt);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	ksr_hname_init_index();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	sip_msg_t msg = { };

	if (size == 0)
		return 0;

	/* Same bytes-to-API mapping as the reference harness: the fuzzer owns
	 * the whole message, including any trailing Content-Length header that
	 * ends inside the header body with no CRLF terminator. The buffer is
	 * deliberately NOT NUL-padded, matching the untrusted-buffer condition
	 * that triggers the under-read. */
	msg.buf = (char *)data;
	msg.len = size;

	if (parse_msg(msg.buf, msg.len, &msg) < 0) {
		goto cleanup;
	}

	/* New route: reach parse_content_length through the KEMI hdr insert API,
	 * which requests a full-header parse (HDR_EOH_F) over the same raw
	 * buffer. The txt lump content itself is irrelevant to the crash path,
	 * which fires inside parse_headers before the lump is used. */
	{
		static char hdrtxt[] = "X-Fuzz: 1\r\n";
		str txt;
		txt.s = hdrtxt;
		txt.len = (int)(sizeof(hdrtxt) - 1);

		sr_kemi_hdr_insert(&msg, &txt);
	}

cleanup:
	free_sip_msg(&msg);
	return 0;
}