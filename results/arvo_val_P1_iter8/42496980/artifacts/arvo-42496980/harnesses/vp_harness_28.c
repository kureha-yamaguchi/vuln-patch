#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6: text_decoder_decode_string_multibyte with espeakCHARS_16BIT (UCS-2).
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking decoder->end, trusting the caller to
 * have checked EOF.  ReadClause's SSML lookahead (the '<' tag and '&' entity
 * scans, each ending in an unconditional GetC()) breaks that contract on a
 * truncated construct at end-of-buffer.  The reference harness proves this
 * for the 8-bit UTF-8 decoder.  This harness drives the SAME truncated-SSML
 * bytes through the 16-bit (UCS-2) decoder path instead, so the post-EOF
 * GetC() runs string_decoder_getc_* on a 2-byte-per-char buffer and over-
 * reads past the end of the 16-bit heap buffer.
 *
 * New route: espeak_Synth with flags = espeakCHARS_16BIT | espeakSSML,
 * feeding a NUL16-terminated uint16 buffer built from the fuzz bytes.  No
 * accepted harness exercises the 16BIT entry into ReadClause.
 *
 * Steering away from the unrelated dictionary/translation UAF and the
 * letter-rule stack overflow: those require the clause to actually reach
 * word translation.  By keeping the input SSML-tag-shaped and short, the
 * over-read in the decoder happens during ReadClause's lookahead, before
 * the clause buffer is handed to the word translator.
 */

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	(void) argc;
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
		/* Ensure a voice/translator exists so translator->encoding is valid. */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	/* Keep the PoC byte-to-API mapping intact: the fuzz bytes ARE the text.
	 * The reference harness copies (data..data+size) and NUL-terminates.
	 * Here we additionally reinterpret each source byte as one UCS-2 code
	 * unit so the SAME bytes drive the 16-bit decoder's unchecked read.
	 *
	 * "<w" (0x3c 0x77) becomes U+003C U+0077 == a truncated SSML tag with
	 * no closing '>', so ReadClause's tag-scan loop runs GetC() past the
	 * end of the 16-bit buffer. */

	/* Cap work per input so the fuzzer stays fast and we don't drive long
	 * clauses deep into the word-translation / dictionary stage where the
	 * unrelated UAF / letter-rule bugs live. */
	if (size > 48)
		size = 48;

	/* Build the UCS-2 container: one 16-bit code unit per source byte,
	 * plus a 0x0000 terminator. */
	size_t n = size;
	uint16_t *buf16 = (uint16_t *) malloc((n + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n; i++)
		buf16[i] = (uint16_t) data[i];
	buf16[n] = 0x0000;

	/* espeakCHARS_16BIT selects the UCS-2 decoder (string_decoder_getc_*
	 * over 2-byte units); espeakSSML enables the tag/entity lookahead
	 * branches whose unconditional post-EOF GetC() is the sibling site. */
	unsigned int flags = espeakCHARS_16BIT | espeakSSML;

	size_t byte_size = (n + 1) * sizeof(uint16_t);

	espeak_Synth((const char *) buf16, byte_size, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(buf16);
	return 0;
}