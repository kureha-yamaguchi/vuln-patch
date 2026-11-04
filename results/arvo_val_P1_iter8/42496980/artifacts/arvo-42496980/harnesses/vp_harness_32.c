#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Pin a known, stable voice so the dictionary/translation stage does
		 * not wander into the unrelated SetTranslator2/letter-rule defects. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* ROUTE H6: feed the fuzz bytes to the UCS-2 / 16-bit decoder.
	 *
	 * The reference harness copies (data) into a NUL-terminated string and
	 * passes it to espeak_Synth with espeakCHARS_UTF8|espeakSSML. The 16-bit
	 * decoder (string_decoder_getc_string_16bit, sibling of the faulting
	 * string_decoder_getc_utf_8) reads 2 bytes per getc under the SAME
	 * no-bounds-check contract. ReadClause's SSML tag/entity lookahead calls
	 * GetC() after EOF, so a truncated "<w"-style tag over-reads past the end
	 * of the 16-bit buffer.
	 *
	 * We interpret EVERY fuzz byte as the low byte of a UCS-2 code unit, so
	 * the recorded PoC "<w" becomes the 16-bit sequence U+003C U+0077 ('<' 'w')
	 * — the same truncated SSML tag, now ending exactly at the 16-bit buffer's
	 * end. We append a single 0x0000 terminator code unit (as the API expects),
	 * placing the decoder->end immediately after the last real code unit so the
	 * post-EOF GetC over-reads the heap buffer via the 16-bit getc. */

	size_t units = size;                 /* one UCS-2 unit per input byte */
	size_t nunits = units + 1;           /* + terminator */
	uint16_t *buf16 = (uint16_t *)malloc(nunits * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < units; i++)
		buf16[i] = (uint16_t)data[i];    /* low byte carries the fuzz byte */
	buf16[units] = 0x0000;               /* NUL terminator code unit */

	/* size argument: number of bytes of the 16-bit buffer (unused in sync
	 * mode but kept consistent). Flags: espeakSSML enables the '<'/'&'
	 * lookahead paths; espeakCHARS_16BIT selects the UCS-2 decoder getc. */
	int flags = espeakCHARS_16BIT | espeakSSML;

	espeak_Synth((const char *)buf16, nunits * sizeof(uint16_t), 0,
	             POS_CHARACTER, 0, flags, NULL, NULL);

	free(buf16);

	return 0;
}