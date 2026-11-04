#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0; /* cannot run without data path */
		espeak_SetSynthCallback(SynthCallback);
		/* Pin a voice/translator once so espeak_Synth has a valid
		 * translator->encoding and we never re-enter voice selection
		 * teardown (SetTranslator2/DeleteTranslator) per input, which
		 * is where the unrelated dictionary-stage UAF crashes live. */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* --- H6 route: UCS-2 / 16-bit decoder path -------------------------
	 *
	 * The reference harness feeds the fuzz bytes to espeak_Synth as a
	 * NUL-terminated byte string under espeakCHARS_UTF8, driving the
	 * UTF-8 decoder getc.  Here we take the SAME fuzz bytes but splice
	 * them into a 16-bit (UCS-2) container and synth with the
	 * espeakCHARS_16BIT flag, so ReadClause's post-EOF GetC hits the
	 * UCS-2 decoder getc (string_decoder_getc_* over 2-byte units)
	 * instead of the UTF-8 one.  This is text_decoder_decode_string_multibyte
	 * selecting a different encoding -- a decoder-getc sibling of the
	 * recorded crash, reached by a flag no accepted harness uses.
	 *
	 * Mapping that keeps the PoC valid: each input byte becomes one
	 * UCS-2 code unit in its low byte.  So "<w" (3c 77) -> code units
	 * 0x003c 0x0077 = '<','w' : the truncated SSML tag '<w' with no '>'
	 * sitting exactly at the end of the 16-bit buffer.  We append one
	 * 0x0000 terminator unit; the decoder's `end` is derived from that
	 * terminator, and the '<'-tag lookahead GetC reads one unit past it.
	 */

	size_t units = size;                 /* one code unit per input byte */
	size_t bytes = (units + 1) * 2;      /* + terminating 0x0000 unit    */
	uint16_t *buf16 = (uint16_t *) malloc(bytes);
	if (!buf16)
		return 0;

	for (size_t i = 0; i < units; i++)
		buf16[i] = (uint16_t) data[i];   /* low byte = fuzz byte */
	buf16[units] = 0x0000;               /* UCS-2 NUL terminator */

	/* SSML enables the '<' tag and '&' entity lookahead paths that run
	 * the unconditional post-EOF GetC; 16BIT selects the UCS-2 decoder. */
	int flags = espeakCHARS_16BIT | espeakSSML | espeakPHONEMES;

	/* size argument is bytes-of-text, mirroring how the reference harness
	 * passes size+1 (it is unused in the synchronous path, but kept for
	 * fidelity). */
	espeak_Synth((const char *) buf16, bytes, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(buf16);
	return 0;
}