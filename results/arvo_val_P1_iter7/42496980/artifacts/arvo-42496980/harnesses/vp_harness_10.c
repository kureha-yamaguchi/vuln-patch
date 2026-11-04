#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: string_decoder_getc_codepage
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without checking current < end, relying on callers (ReadClause/GetC) to have
 * checked Eof() first. ReadClause's SSML tag/entity look-ahead breaks that.
 *
 * This harness opens a DIFFERENT route from the UTF-8 anchor: it selects an
 * 8-bit codepage voice (so translator->encoding installs the codepage decoder)
 * and feeds the bytes with espeakCHARS_8BIT, so the GetC look-ahead over-read
 * happens inside string_decoder_getc_codepage rather than the UTF-8 path.
 *
 * New route / new project functions called vs the accepted set:
 *   - espeak_SetVoiceByName (voice selection to force a non-UTF-8 encoding)
 *   - espeak_Synth driven with espeakCHARS_8BIT (different decoder ->get)
 *
 * To avoid the known-unrelated LookupDict2 / single_letter stack/global
 * over-reads in the dictionary letter-translation stage, we keep the input
 * shape biased toward SSML-tag / entity look-ahead at end-of-buffer (the
 * region's unchecked-read defect) and disable punctuation announcement, and
 * we prepend an SSML tag/entity trigger so the decoder look-ahead is the
 * reached behaviour rather than per-letter dictionary spelling.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

/* Voices whose translator->encoding is an 8-bit codepage (not UTF-8),
 * so espeakCHARS_8BIT installs string_decoder_getc_codepage. */
static const char *voice_table[] = {
	"ru",   /* KOI8-R */
	"en",   /* ISO-8859-1 fallback */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"cs",
	"fa",
	"hu",
	"tr",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		extern char *filepath;
		/* ESPEAK_DATA_PATH is set by LLVMFuzzerInitialize in the project's
		 * build harness; fall back silently if not. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve one control byte to pick the codepage voice; give the fuzzer the
	 * whole range. The remaining bytes are the payload. */
	unsigned voice_idx = data[0] % (sizeof(voice_table) / sizeof(voice_table[0]));
	const char *voice = voice_table[voice_idx];

	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Select an 8-bit codepage voice so translator->encoding is a codepage
	 * and espeakCHARS_8BIT installs string_decoder_getc_codepage.  If the
	 * voice is unavailable, fall back to "en" rather than bailing. */
	if (espeak_SetVoiceByName(voice) != EE_OK)
		espeak_SetVoiceByName("en");

	/* Build the container in the harness: prepend an SSML tag-open trigger so
	 * ReadClause takes the '<' / '&' look-ahead branch that reads past end,
	 * then splice the fuzz payload into the field that matters (the bytes
	 * following the trigger, which the look-ahead will run off the end of). */
	static const char prefix[] = "<";
	size_t prefix_len = sizeof(prefix) - 1;

	char *str = malloc(prefix_len + payload_len + 1);
	if (!str)
		return 0;
	memcpy(str, prefix, prefix_len);
	memcpy(str + prefix_len, payload, payload_len);
	str[prefix_len + payload_len] = 0;

	size_t total = prefix_len + payload_len;

	/* espeakCHARS_8BIT selects the 8-bit/codepage decoder path; espeakSSML
	 * enables the tag/entity look-ahead scanners in ReadClause.  Punctuation
	 * announcement is left disabled (default) to steer away from the unrelated
	 * dictionary letter-translation over-reads. */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}