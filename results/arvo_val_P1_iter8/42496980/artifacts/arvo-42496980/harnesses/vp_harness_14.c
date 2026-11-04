#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6: text_decoder_decode_string_multibyte via espeakCHARS_16BIT (UCS-2).
 *
 * Root cause: the per-encoding getc routines dereference *decoder->current
 * before checking it against decoder->end, relying on callers to have checked
 * text_decoder_eof() first. ReadClause's SSML lookahead (the '<' tag scan,
 * the '&' entity scan, and punctuation lookahead) violates that contract by
 * calling GetC() after the input is exhausted. With espeakCHARS_16BIT the
 * UCS-2 decoder reads 2 bytes per call with the same unchecked *current
 * access, so a truncated SSML construct ending exactly at the buffer end lets
 * the post-EOF GetC read past the 16-bit buffer.
 *
 * This harness differs from the accepted set by:
 *   - using the 16BIT (UCS-2) decoder path (a different string_decoder_getc_*),
 *   - splicing a UCS-2 truncated-SSML header so the fuzzer starts inside the
 *     right dialect, and
 *   - letting the fuzzer control the flag bits and position/end fields.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least a couple of control bytes. */
	if (size < 2)
		return 0;

	/*
	 * Carve a few controlling fields from the head of the input and give the
	 * fuzzer the whole range of them (do not clamp to safe values).
	 *
	 *   b0: low byte of extra flag bits OR'd into the base flags
	 *   b1: selects position / end_position behaviour
	 */
	unsigned int extra_flags = data[0];
	unsigned int sel = data[1];

	const uint8_t *payload = data + 2;
	size_t payload_len = size - 2;

	/*
	 * Build a UCS-2 (16-bit) text buffer. The container is a sequence of
	 * uint16_t code units followed by a 0x0000 terminator.
	 *
	 * We prepend a fixed truncated-SSML header, encoded as UCS-2, so the
	 * library enters the SSML tag-scan branch immediately: '<' then a letter.
	 * The fuzzed payload bytes are then spliced in as the low bytes of
	 * successive 16-bit code units. This keeps the decoder in 16BIT mode and
	 * drives it toward a GetC() at the end of the heap buffer when the input
	 * ends mid-construct.
	 */
	size_t n_units = 2 /* header: '<' 'w' */ + payload_len + 1 /* terminator */;
	uint16_t *buf16 = (uint16_t *)malloc(n_units * sizeof(uint16_t));
	if (!buf16)
		return 0;

	size_t u = 0;
	buf16[u++] = (uint16_t)'<';
	buf16[u++] = (uint16_t)'w';

	for (size_t i = 0; i < payload_len; i++)
		buf16[u++] = (uint16_t)payload[i];

	buf16[u++] = 0x0000; /* UCS-2 terminator */

	/* Base flags: 16BIT decoder plus SSML tag/entity lookahead paths. */
	unsigned int flags = espeakCHARS_16BIT | espeakSSML;

	/* Let the fuzzer toggle other flag bits (phonemes, endpause, ...). */
	flags |= (extra_flags & (espeakPHONEMES | espeakENDPAUSE));

	/*
	 * Drive position / end_position state, which feeds the UngetC /
	 * skip_characters / end_character_position branches around the lookahead.
	 */
	unsigned int position = 0;
	espeak_POSITION_TYPE position_type = POS_CHARACTER;
	unsigned int end_position = 0;

	switch (sel & 0x3) {
	case 0:
		position = 0;
		end_position = 0;
		break;
	case 1:
		position = (sel >> 2) & 0x3f;
		position_type = POS_CHARACTER;
		break;
	case 2:
		end_position = (sel >> 2) & 0x3f;
		break;
	case 3:
		position = (sel >> 2) & 0x1f;
		end_position = (sel >> 5) & 0x7;
		break;
	}

	/*
	 * Byte size passed to espeak_Synth: number of bytes in the UCS-2 buffer
	 * including the terminator. The multibyte decoder derives its end pointer
	 * from this / from the terminator, which is exactly the field that bounds
	 * the over-read.
	 */
	size_t byte_size = n_units * sizeof(uint16_t);

	espeak_Synth((const char *)buf16, byte_size, position, position_type,
	             end_position, flags, NULL, NULL);

	free(buf16);
	return 0;
}