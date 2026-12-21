#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t hash;
    size_t events;
} EventTrace;

static void trace_byte(EventTrace *trace, unsigned char byte)
{
    trace->hash ^= byte;
    trace->hash *= UINT64_C(1099511628211);
}

static void trace_value(EventTrace *trace, uint64_t value)
{
    unsigned i;
    for (i = 0; i < 8; ++i) {
        trace_byte(trace, (unsigned char)(value & 0xff));
        value >>= 8;
    }
}

static int enter_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    EventTrace *trace = (EventTrace *)userdata;
    (void)detail;
    trace_byte(trace, 1);
    trace_value(trace, (uint64_t)type);
    ++trace->events;
    return 0;
}

static int leave_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    EventTrace *trace = (EventTrace *)userdata;
    (void)detail;
    trace_byte(trace, 2);
    trace_value(trace, (uint64_t)type);
    ++trace->events;
    return 0;
}

static int enter_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    EventTrace *trace = (EventTrace *)userdata;
    (void)detail;
    trace_byte(trace, 3);
    trace_value(trace, (uint64_t)type);
    ++trace->events;
    return 0;
}

static int leave_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    EventTrace *trace = (EventTrace *)userdata;
    (void)detail;
    trace_byte(trace, 4);
    trace_value(trace, (uint64_t)type);
    ++trace->events;
    return 0;
}

static int text_callback(MD_TEXTTYPE type, const MD_CHAR *text,
                         MD_SIZE size, void *userdata)
{
    EventTrace *trace = (EventTrace *)userdata;
    const unsigned char *bytes = (const unsigned char *)text;
    size_t i;

    trace_byte(trace, 5);
    trace_value(trace, (uint64_t)type);
    trace_value(trace, (uint64_t)size);
    for (i = 0; i < (size_t)size * sizeof(MD_CHAR); ++i)
        trace_byte(trace, bytes[i]);
    ++trace->events;
    return 0;
}

/* Keep an EOF-truncated container marker out of block-level mark detection. */
static int trailing_container_mark(const uint8_t *input, size_t length)
{
    size_t start = length;
    size_t p;
    unsigned spaces = 0;

    while (start > 0 && input[start - 1] != '\n' &&
           input[start - 1] != '\r')
        --start;

    p = start;
    while (p < length && input[p] == ' ' && spaces < 4) {
        ++p;
        ++spaces;
    }
    if (spaces > 3 || p == length)
        return 0;

    if (input[p] == '>')
        return 1;
    if (input[p] == '-' || input[p] == '+' || input[p] == '*')
        return p + 1 == length || input[p + 1] == ' ' ||
               input[p + 1] == '\t';

    if (input[p] >= '0' && input[p] <= '9') {
        while (p < length && input[p] >= '0' && input[p] <= '9')
            ++p;
        return p < length && (input[p] == '.' || input[p] == ')') &&
               (p + 1 == length || input[p + 1] == ' ' ||
                input[p + 1] == '\t');
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    const uint8_t *input;
    size_t input_size, tail, shaped_size;
    MD_CHAR *shaped;
    MD_PARSER parser = {
        0, 0,
        enter_block, leave_block,
        enter_span, leave_span,
        text_callback, NULL, NULL
    };
    EventTrace first = { UINT64_C(14695981039346656037), 0 };
    EventTrace second = { UINT64_C(14695981039346656037), 0 };
    EventTrace original = { UINT64_C(14695981039346656037), 0 };
    int first_result, second_result;

    if (size < 8 || size > 65536)
        return 0;

    /* Preserve the reference target's two four-byte fields and raw payload. */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    input = data + 8;
    input_size = size - 8;
    parser.flags = parser_flags;

    if (trailing_container_mark(input, input_size))
        return 0;

    /*
     * Exercise a single-paragraph link candidate before the raw call. Its
     * bytes come from the input's final line, avoiding container-mark syntax.
     * The two buffers have identical declared contents and sizes but different
     * readable bytes just outside that size. Correct parses must agree.
     */
    tail = input_size;
    while (tail > 0 && input[tail - 1] != '\n' && input[tail - 1] != '\r')
        --tail;
    shaped_size = 4 + (input_size - tail) + 1;
    shaped = (MD_CHAR *)malloc((shaped_size + 2) * sizeof(MD_CHAR));
    if (shaped == NULL)
        return 0;

    memcpy(shaped, "[x](", 4);
    if (input_size != tail)
        memcpy(shaped + 4, input + tail, input_size - tail);
    shaped[shaped_size - 1] = 'a';

    shaped[shaped_size] = 'x';
    shaped[shaped_size + 1] = 'x';
    first_result = md_parse(shaped, shaped_size, &parser, &first);

    shaped[shaped_size] = ')';
    shaped[shaped_size + 1] = ')';
    second_result = md_parse(shaped, shaped_size, &parser, &second);
    free(shaped);

    if (first_result == 0 && second_result == 0 &&
        (first.hash != second.hash || first.events != second.events)) {
        fprintf(stderr, "[oracle:eof-read] identical Markdown changed with the byte beyond EOF\n");
        abort();
    }

    /* The anchored direct-parser route: original bytes and exact length. */
    md_parse((const MD_CHAR *)input, input_size, &parser, &original);
    return 0;
}