#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/*
	 * H6: UCS-2 / 16-bit input via the espeakCHARS_16BIT decoder
	 * (text_decoder_decode_string_multibyte -> string_decoder_getc_wchar/16-bit).
	 * Route in through espeak_Synth_Mark -> sync_espeak_Synth_Mark, a public
	 * entry point that no accepted harness exercises, rather than espeak_Synth.
	 *
	 * The decoder's `end` for 16-bit input is derived from where the first
	 * 0x0000 16-bit unit sits. We build a UCS-2 buffer from the fuzz bytes:
	 * each pair of input bytes becomes one 16-bit code unit, terminated by a
	 * single 0x0000 unit. A truncated SSML construct ("<w", "&x", trailing
	 * punctuation) at the very end makes ReadClause call GetC() after the
	 * input is exhausted, so the 16-bit decoder's unchecked *current read
	 * runs past the end of the heap buffer.
	 */

	if (size == 0)
		return 0;

	/* Cap work so we stay inside the decoder/ReadClause region and don't
	 * spend time deep in word translation (which hosts unrelated bugs). */
	if (size > 48)
		size = 48;

	/* Number of 16-bit code units carved from the fuzz bytes. */
	size_t units = (size + 1) / 2;

	/* Allocate units + 1 terminator, each 2 bytes wide. */
	uint16_t *buf16 = (uint16_t *)malloc((units + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < units; i++) {
		uint16_t lo = data[2 * i];
		uint16_t hi = (2 * i + 1 < size) ? data[2 * i + 1] : 0;
		uint16_t v = (uint16_t)(lo | (hi << 8));
		/* Avoid embedding a NUL unit early, which would shorten the
		 * decoder buffer and hide the end-of-buffer lookahead. */
		if (v == 0)
			v = 0x0020; /* space */
		buf16[i] = v;
	}
	buf16[units] = 0x0000; /* UCS-2 NUL terminator */

	/* flags: 16BIT decoder selection + SSML so the '<' tag and '&' entity
	 * lookahead paths in ReadClause run, matching the controlling field in
	 * the root-cause statement. */
	unsigned int flags = espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

	/* Public entry point not used by any accepted harness. The index_mark
	 * argument selects the Mark path through sync_espeak_Synth_Mark. */
	espeak_Synth_Mark((const char *)buf16,
	                  (units + 1) * sizeof(uint16_t),
	                  "m1",
	                  0,
	                  flags,
	                  NULL,
	                  NULL);

	free(buf16);
	return 0;
}