#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: LookupLetter sibling-bug harness.
 *
 * Root cause under study: IsLetterGroup / MatchRule / LookupLetter make
 * unbounded assumptions about the readable bytes around the current word
 * pointer. LookupLetter in particular builds single_letter[10] via
 * utf8_out() and writes single_letter[len+2], single_letter[3+len],
 * trusting that a letter's utf8 encoding fits, then drives TranslateRules
 * with that under-bounded buffer.
 *
 * Route: espeak_Synth (the anchor route the recorded PoC was shaped for)
 * with the fuzzer driven into the single-letter spelling path by prefixing
 * a say-as-characters control and feeding multibyte/high-codepoint text.
 * We set espeakSSML so the <say-as interpret-as="characters"> markup forces
 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter for each glyph,
 * exercising the multibyte-letter length assumption directly.
 *
 * We keep the reference harness's bytes->API mapping: a NUL-terminated
 * copy of (data,size) is passed to espeak_Synth with the correct length
 * (size+1 including the terminator) so the UTF-8 decoder does not over-read
 * past the allocation — that keeps us out of the unrelated decoder bug and
 * inside the dictionary/letter-group region.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

/* Fixed container that steers the library into the spell-each-letter path. */
static const char PREAMBLE[] = "<say-as interpret-as=\"characters\">";
static const char POSTAMBLE[] = "</say-as>";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* A voice must be selected so the global translator is non-NULL
		 * before any region function dereferences it. */
		if (espeak_ng_SetVoiceByName("en") != ENS_OK)
			return 0;
		initialized = 1;
	}

	/* Need at least one byte of payload to be interesting. */
	if (size == 0)
		return 0;
	/* keep per-input work small */
	if (size > 4096)
		size = 4096;

	size_t pre = sizeof(PREAMBLE) - 1;
	size_t post = sizeof(POSTAMBLE) - 1;

	/* Splice the fuzz bytes (already UTF-8, per the anchor mapping) into the
	 * body of a say-as-characters element so every glyph is spelled out,
	 * driving TranslateLetter -> LookupLetter. The multibyte sequences the
	 * fuzzer produces in the payload are what stress LookupLetter's fixed
	 * single_letter[10] buffer. */
	size_t total = pre + size + post;
	char *str = (char *)malloc(total + 1);
	if (str == NULL)
		return 0;

	memcpy(str, PREAMBLE, pre);
	memcpy(str + pre, data, size);
	memcpy(str + pre + size, POSTAMBLE, post);
	str[total] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* Pass the full allocated length including the NUL terminator, so the
	 * UTF-8 decoder has a correct bound and we don't trip the unrelated
	 * decoder over-read; the interesting over-read is deeper, in the
	 * letter-group / single-letter rule matching. */
	espeak_Synth((char *)str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}