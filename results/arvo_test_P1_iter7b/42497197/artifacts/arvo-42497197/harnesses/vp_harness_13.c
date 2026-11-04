#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

/* Emit a Unicode codepoint as well-formed UTF-8 into buf (which has >= 4 bytes
   of room at off). Returns number of bytes written. Only emits valid
   sequences so the library's UTF-8 decoder never over-reads. */
static size_t emit_utf8(char *buf, size_t off, unsigned int cp) {
	if (cp == 0) cp = 0x20;            /* never embed a NUL mid-string */
	if (cp > 0x10FFFF) cp &= 0xFFFF;   /* clamp to valid range */
	if (cp >= 0xD800 && cp <= 0xDFFF)  /* avoid surrogate range */
		cp = 0x41 + (cp & 0x1F);
	if (cp < 0x80) {
		buf[off] = (char)cp;
		return 1;
	} else if (cp < 0x800) {
		buf[off]   = (char)(0xC0 | (cp >> 6));
		buf[off+1] = (char)(0x80 | (cp & 0x3F));
		return 2;
	} else if (cp < 0x10000) {
		buf[off]   = (char)(0xE0 | (cp >> 12));
		buf[off+1] = (char)(0x80 | ((cp >> 6) & 0x3F));
		buf[off+2] = (char)(0x80 | (cp & 0x3F));
		return 3;
	} else {
		buf[off]   = (char)(0xF0 | (cp >> 18));
		buf[off+1] = (char)(0x80 | ((cp >> 12) & 0x3F));
		buf[off+2] = (char)(0x80 | ((cp >> 6) & 0x3F));
		buf[off+3] = (char)(0x80 | (cp & 0x3F));
		return 4;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		/* The OSS-Fuzz build provides ESPEAK_DATA_PATH / default data dir.
		   espeak_Initialize loads data; if it fails it calls exit(), which
		   we cannot help here, but a successful init is required for the
		   dictionary/letter-group region to be reachable at all. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Select the English voice explicitly so translator/dictionary are
		   loaded and groups1/2/3 letter-group tables exist. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Carve a "spell-word" mode selector from the first byte. The point of
	   H3 is to drive multibyte letters through TranslateLetter -> LookupLetter,
	   where single_letter[10] is written at [len+2]/[3+len] trusting len is
	   small. We feed high codepoints as the word's letters. */
	unsigned char mode = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Build a clean UTF-8 text buffer ourselves. We never hand raw fuzz bytes
	   to the library decoder; every codepoint we emit is a valid, fully
	   terminated UTF-8 sequence, so the input decoder (string_decoder_getc_utf_8)
	   cannot over-read. Worst case 4 bytes per codepoint plus prefix/suffix. */
	size_t max_cp = plen; /* at most one codepoint per payload byte-group */
	size_t cap = (max_cp + 16) * 4 + 64;
	char *text = (char *)malloc(cap);
	if (!text) return 0;

	size_t off = 0;

	/* Prefix to steer individual-letter spelling. Depending on mode bits we
	   wrap the letters so TranslateWord3 takes the SpeakIndividualLetters path.
	   Using a leading space keeps word boundaries clean for TranslateClause. */
	text[off++] = ' ';

	/* Decide whether to force spelling via SSML characters say-as. Only enable
	   when mode bit set, and always emit well-formed markup. */
	int use_sayas = (mode & 0x01) != 0;
	if (use_sayas) {
		const char *tag = "<say-as interpret-as=\"characters\">";
		size_t tl = strlen(tag);
		memcpy(text + off, tag, tl);
		off += tl;
	}

	/* Consume payload as a sequence of codepoints. We take between 1 and 3
	   bytes from the payload per codepoint to produce a varied mix of ASCII,
	   2-byte, 3-byte and 4-byte letters, exercising the len fields in
	   LookupLetter's single_letter[] and TranslateRules' string[]/word_copy. */
	size_t i = 0;
	size_t emitted = 0;
	/* Cap number of codepoints to keep per-input work small/fast. */
	const size_t MAX_CP = 400;
	while (i < plen && emitted < MAX_CP) {
		unsigned int cp;
		unsigned char sel = payload[i] & 0x03;
		if (sel == 0) {
			/* ASCII letter range */
			cp = 0x41 + (payload[i] % 26);
			i += 1;
		} else if (sel == 1 && i + 1 < plen) {
			/* 2-byte codepoint built from 2 payload bytes */
			cp = 0x80 + (((unsigned int)payload[i] << 4) ^ payload[i+1]);
			cp &= 0x7FF;
			if (cp < 0x80) cp += 0x100;
			i += 2;
		} else if (sel == 2 && i + 2 < plen) {
			/* 3-byte codepoint (incl. letter-like high ranges) */
			cp = 0x800 + (((unsigned int)payload[i] << 8)
			               ^ ((unsigned int)payload[i+1] << 4)
			               ^ payload[i+2]);
			cp &= 0xFFFF;
			if (cp < 0x800) cp += 0x1000;
			i += 3;
		} else {
			/* 4-byte / private-use-ish high codepoint */
			cp = 0x10000 + (((unsigned int)payload[i] << 8) ^ payload[i]);
			cp &= 0x1FFFF;
			if (cp < 0x10000) cp += 0x10000;
			i += 1;
		}

		if (off + 5 >= cap) break;
		off += emit_utf8(text, off, cp);
		emitted++;

		/* Occasionally insert a separating space to form multiple words,
		   stressing word-boundary assumptions feeding TranslateWord2. */
		if ((payload[i > 0 ? i - 1 : 0] & 0x40) && off + 1 < cap) {
			text[off++] = ' ';
		}
	}

	if (use_sayas) {
		const char *endtag = "</say-as>";
		size_t el = strlen(endtag);
		if (off + el < cap) {
			memcpy(text + off, endtag, el);
			off += el;
		}
	}

	/* Always terminate with a space then NUL so word scanning finds a clean
	   delimiter inside the allocated buffer, and the decoder stops at NUL
	   well before the allocation end. */
	if (off + 2 >= cap) off = cap - 2;
	text[off++] = ' ';
	text[off] = 0;

	/* Flags: UTF-8 chars; enable SSML only when we emitted markup so the
	   parser path matches the content. No phoneme-input mode (that would
	   route bytes through EncodePhonemes, not the letter-group region). */
	int synth_flags = espeakCHARS_UTF8;
	if (use_sayas)
		synth_flags |= espeakSSML;

	/* Pass the true allocated/terminated length (bytes used incl. NUL).
	   off is the index of the NUL; length incl NUL is off+1. This is exactly
	   the buffer we filled, so the decoder is never told the buffer is longer
	   than it is. */
	espeak_Synth(text, off + 1, 0, POS_CHARACTER, 0, synth_flags, NULL, NULL);

	free(text);
	return 0;
}