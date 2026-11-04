/*
 * H6 harness: UCS-2 / 16-bit decoder route into the ReadClause post-EOF GetC
 * over-read.
 *
 * Root cause: the per-encoding getc routines dereference *decoder->current
 * before checking it against decoder->end, relying on callers to have checked
 * text_decoder_eof() first. ReadClause's SSML lookahead (<tag / &entity) breaks
 * that contract. H6 drives the SAME unchecked-read root cause through the
 * ESPEAKCHARS_16BIT (UCS-2) decoder instead of the UTF-8 decoder that produced
 * the recorded crash: the 16-bit getc reads 2 bytes per char with the same
 * unchecked *current access, so a truncated SSML tag ending exactly at the
 * buffer end reads past a 16-bit heap buffer.
 *
 * NEW ROUTE vs the accepted set:
 *   - calls espeak_ng_Synthesize directly with espeakCHARS_16BIT (no accepted
 *     harness drives the UCS-2 multibyte decoder path through this flag), and
 *   - builds a UCS-2 container in the harness: fuzz bytes spliced as 16-bit
 *     code units, terminated by a 0x0000 unit, so the decoder starts inside the
 *     16-bit dialect.
 *
 * The container is seeded with "<w" (0x003C 0x0077) so the SSML tag-scan
 * lookahead reaches GetC at the buffer end even when the fuzzer feeds the
 * recorded PoC bytes; the remaining code units come from the fuzz input so the
 * fuzzer can explore other truncated-construct shapes (&name, repeated
 * punctuation) in the 16-bit dialect.
 *
 * We deliberately avoid driving the dictionary/word-translation stage with
 * single-character / key modes (those produce the unrelated SetWordStress /
 * IsLetterGroup / LookupDict2 crashes); we stay on the plain clause-reading
 * path and let the decoder over-read happen in ReadClause's lookahead.
 */

#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static char *filepath = NULL;

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Ensure a translator/voice exists so the decoder path is live. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Cap work per input so the fuzzer stays fast. */
	if (size > 4096)
		size = 4096;

	/*
	 * Build a UCS-2 (16-bit code unit) container entirely in the harness.
	 *
	 * Layout (in 16-bit code units):
	 *   [0] = 0x003C  ('<')   -- forces the SSML tag-scan lookahead
	 *   [1] = 0x0077  ('w')   -- a letter, so ReadClause enters the tag branch
	 *   [2..] = fuzz bytes reinterpreted as 16-bit units (little-endian)
	 *   last  = 0x0000        -- NUL terminator, so the decoder's end is here
	 *
	 * The tag has no closing '>' at the end of the fuzz payload, so ReadClause
	 * keeps calling GetC() past the final 16-bit code unit -> unchecked read in
	 * the UCS-2 getc routine (string_decoder_getc 16-bit variant).
	 */
	size_t payload_units = size / 2; /* whole 16-bit units from the fuzz bytes */
	size_t total_units = 2 /* "<w" */ + payload_units + 1 /* terminator */;

	uint16_t *buf16 = (uint16_t *)malloc(total_units * sizeof(uint16_t));
	if (!buf16)
		return 0;

	buf16[0] = 0x003C; /* '<' */
	buf16[1] = 0x0077; /* 'w' */

	for (size_t i = 0; i < payload_units; i++) {
		uint16_t lo = data[2 * i];
		uint16_t hi = data[2 * i + 1];
		uint16_t unit = (uint16_t)(lo | (hi << 8));
		/* Keep NULs out of the middle so the clause doesn't terminate early
		 * and the lookahead actually reaches the far end of the buffer. */
		if (unit == 0)
			unit = 0x0020; /* space */
		buf16[2 + i] = unit;
	}
	buf16[total_units - 1] = 0x0000; /* UCS-2 terminator */

	/* size argument is in bytes of the text buffer. */
	size_t byte_size = total_units * sizeof(uint16_t);

	/* Drive the 16-bit decoder route directly; espeakSSML enables the tag
	 * lookahead that calls GetC after EOF. No PUNCTUATION / key modes, so we
	 * stay off the dictionary/word-translation crash paths. */
	unsigned int flags = espeakCHARS_16BIT | espeakSSML;

	espeak_ng_Synthesize(buf16, byte_size, 0, POS_CHARACTER, 0, flags, NULL, NULL);

	free(buf16);
	return 0;
}