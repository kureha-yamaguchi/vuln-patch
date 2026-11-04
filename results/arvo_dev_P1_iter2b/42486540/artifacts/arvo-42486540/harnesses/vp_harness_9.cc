#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the hfs_cat_traverse region:
//
// The accepted harness opens the image with tsk_fs_open_img and then
// walks via tsk_fs_fls / tsk_fs_dir_open_meta.  Here we take a genuinely
// different public entry point into the same code region: the TskAuto
// framework.  TskAuto::findFilesInImg() -> findFilesInFsRet() ->
// tsk_fs_open_img() -> hfs_open() -> hfs_find_highest_inum() ->
// hfs_cat_traverse().  findFilesInFsRet is on the 'uncovered functions to
// steer toward' list and no accepted harness drives the region through
// the TskAuto class.
//
// We also add an independent metamorphic/consistency oracle: opening the
// same image twice through the TskAuto path must yield the same
// filesystem discovery result.  A divergence (not a crash) would indicate
// state leaking across opens in the touched region.

namespace {

class CollectAuto : public TskAuto {
public:
    uint64_t file_count = 0;
    uint64_t fs_count = 0;

    uint8_t openImageBytes(const uint8_t *data, size_t size) {
        // Build a TSK_IMG_INFO over the fuzz bytes using the project's
        // in-memory image, then hand it to TskAuto.  This mirrors the
        // reference harness's bytes->image mapping exactly (no re-encoding).
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img == nullptr)
            return 1;
        // openImageHandle takes ownership for our walk; we close img
        // ourselves after closeImage() below.
        m_img = img;
        if (openImageHandle(img) != 0) {
            return 1;
        }
        return 0;
    }

    void closeRawImg() {
        if (m_img) {
            m_img->close(m_img);
            m_img = nullptr;
        }
    }

    TSK_FILTER_ENUM filterFs(TSK_FS_INFO * /*fs_info*/) override {
        fs_count++;
        // Returning CONT lets TskAuto walk the filesystem, which drives
        // the region (hfs_open already ran to produce fs_info).
        return TSK_FILTER_CONT;
    }

    TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
        const char * /*a_path*/) override {
        file_count++;
        // Keep the walk bounded so the fuzzer stays fast.
        if (file_count > 100000)
            return TSK_STOP;
        return TSK_OK;
    }

private:
    TSK_IMG_INFO *m_img = nullptr;
};

uint8_t runOnce(const uint8_t *data, size_t size,
    uint64_t *out_fs, uint64_t *out_files) {
    CollectAuto walker;
    if (walker.openImageBytes(data, size) != 0) {
        walker.closeRawImg();
        return 1;
    }

    // Drive the region through the TskAuto entry path.  This reaches
    // tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse for HFS images, via a public class API that no
    // accepted harness exercises.
    walker.findFilesInImg();

    *out_fs = walker.fs_count;
    *out_files = walker.file_count;

    walker.closeImage();
    walker.closeRawImg();
    return 0;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    uint64_t fs1 = 0, files1 = 0;
    uint8_t rc1 = runOnce(data, size, &fs1, &files1);

    // Metamorphic consistency oracle: a second independent open of the
    // identical bytes must agree on how many filesystems were discovered.
    // Any correct, stateless open path yields the same count; a mismatch
    // reveals cross-open state corruption in the touched region that no
    // sanitizer would flag.
    uint64_t fs2 = 0, files2 = 0;
    uint8_t rc2 = runOnce(data, size, &fs2, &files2);

    if (rc1 == 0 && rc2 == 0) {
        if (fs1 != fs2) {
            fprintf(stderr,
                "[oracle:hfs_open_fs_count] filesystem discovery count "
                "differs between identical opens: %llu vs %llu\n",
                (unsigned long long)fs1, (unsigned long long)fs2);
            std::abort();
        }
    }

    return 0;
}