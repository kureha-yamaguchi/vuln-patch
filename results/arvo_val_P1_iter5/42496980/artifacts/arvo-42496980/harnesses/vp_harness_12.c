#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * NEW ROUTE: drive the raw (text,size) buffer through the lower-level
	 * public entry point espeak_ng_Synthesize directly, with an explicit
	 * size argument and a DIFFERENT option set that disables SSML and
	 * PHONEMES parsing. This forces ReadClause/GetC down the plain-text
	 * clause-parsing loop (option_ssml == 0, option_phoneme_input == 0),
	 * a path distinct from the accepted SSML harness, while still reaching
	 * string_decoder_getc_utf_8 via text_decoder_decode_string_multibyte.
	 *
	 * The fuzzer owns the controlling bytes; we only shape the container:
	 * we carve a one-byte "control" prefix that selects the position_type
	 * and whether to append a UTF-8 lead byte class at the tail, steering
	 * toward the 3-byte (0xE0) multibyte branch of the decoder.
	 */

	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Build the text buffer. espeak_ng_Synthesize takes an explicit size
	 * and (for UTF-8) still scans for the NUL terminator internally, so we
	 * terminate a malloc'd copy. We optionally append a trailing lead byte
	 * (0xE0 class) + exactly one tail byte to exercise the 3-byte branch's
	 * off-by-one bounds check near end-of-buffer. */

	int append_lead = (ctrl & 0x01);           /* steer toward 0xE0 branch */
	uint8_t tail_byte = (uint8_t)(0x80 | (ctrl >> 2)); /* a UTF-8 tail byte */

	size_t extra = append_lead ? 2 : 0;
	size_t total = payload_len + extra;

	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;

	if (payload_len)
		memcpy(str, payload, payload_len);
	if (append_lead) {
		str[payload_len]     = (char)0xE0;     /* 3-byte sequence lead */
		str[payload_len + 1] = (char)tail_byte;/* one tail byte only */
	}
	str[total] = 0;

	/* Select a position_type from the control byte — a path not driven by
	 * the accepted SSML harness (which always uses POS_CHARACTER with 0). */
	espeak_POSITION_TYPE ptype;
	switch ((ctrl >> 1) & 0x03) {
	case 0:  ptype = POS_WORD; break;
	case 1:  ptype = POS_SENTENCE; break;
	case 2:  ptype = POS_CHARACTER; break;
	default: ptype = POS_WORD; break;
	}

	/* Option set WITHOUT SSML/PHONEMES — distinct clause-parsing path. */
	unsigned int flags = espeakCHARS_UTF8;
	if (ctrl & 0x80)
		flags |= espeakSSML; /* let the fuzzer occasionally re-enable it */

	unsigned int position = (ctrl >> 4) & 0x03; /* small skip offset */

	espeak_ng_Synthesize((const char *)str, total + 1,
	                     position, ptype, 0, flags, NULL, NULL);

	free(str);
	return 0;
}