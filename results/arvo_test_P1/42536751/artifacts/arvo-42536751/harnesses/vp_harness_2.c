#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;
    u32 iter;

    if (!size) return 0;
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Different route: explicit session creation, lock-free scheduler,
       non-blocking mode (main-thread-only stepping via repeated gf_fs_run),
       no regulation. */
    GF_FilterSession *fs = gf_fs_new(0, GF_FS_SCHEDULER_LOCK_FREE,
                                     GF_FS_FLAG_NON_BLOCKING | GF_FS_FLAG_NO_REGULATION,
                                     NULL);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    /* Bit-level analysis mode (INSPECT_ANALYZE_BS_BITS) with XML output:
       full slice header parse + bit logger before ref list computation. */
    GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:xml:analyze=bits", &e);
    (void)src;
    (void)insp;

    /* Step the session in non-blocking mode until EOS or error. */
    for (iter = 0; iter < 20000; iter++) {
        e = gf_fs_run(fs);
        if (e != GF_OK) break;
    }

    /* Stop path: flushes remaining tasks through gf_fs_thread_proc. */
    gf_fs_stop(fs);
    gf_fs_del(fs);

    unlink(filename);
    return 0;
}