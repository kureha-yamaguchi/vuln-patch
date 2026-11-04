#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstring>
#include <cstdlib>
#include <vector>

// Minimal TskAuto subclass so we can drive the new route
// TskAuto::findFilesInFsRet -> tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum
// -> hfs_cat_traverse. This is a public C++ entry point not used by the
// accepted harnesses, so it opens a genuinely new route into the region.
class HfsAuto : public TskAuto {
public:
    virtual TSK_RETVAL_ENUM processFile(TSK_FS_FILE * /*fs_file*/,
                                        const char * /*a_path*/) {
        // Keep per-file work minimal; the goal is to reach the open/traverse path.
        return TSK_OK;
    }
    virtual uint8_t handleError() {
        return 0;
    }
};

// HFS+ volume header layout constants (on-disk big-endian).
// We build a minimal volume so hfs_open takes the HFS+ branch and proceeds
// to populate catalog_header from the on-disk fields, which the fuzzer owns.
//
// HFS_VH_OFF is 1024 (the volume header lives at byte offset 1024).
// hfs_plus_vh begins with a 2-byte signature "H+" (0x482B) or "HX" (0x4858).
//
// We splice fuzz bytes directly into the whole image so that the catalog
// header nodesize/rootNode/totalNodes and the catalog file attribute/extent
// records are all attacker controlled. We do NOT clamp those fields.

static const uint32_t IMG_SIZE = 32768; // enough to hold a volume header region

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // Build an in-memory image buffer.
    std::vector<uint8_t> img_buf(IMG_SIZE, 0);

    // Copy the fuzz payload into the image starting at the volume header
    // offset, so the mutated bytes land on the volume header / catalog header
    // fields that hfs_open parses. The recorded PoC was shaped for the raw
    // image buffer; placing it at HFS_VH_OFF keeps the bytes->API mapping
    // consistent with the on-disk volume header that hfs_open reads.
    //
    // First, also lay the payload at offset 0 so that any fields the library
    // reads before HFS_VH_OFF (and the auto-detect for other FS types) still
    // see the fuzzer-controlled bytes.
    size_t copy0 = size < IMG_SIZE ? size : IMG_SIZE;
    memcpy(img_buf.data(), data, copy0);

    // Place a copy of the payload at the HFS+ volume header offset too.
    const size_t vh_off = 1024; // HFS_VH_OFF
    if (vh_off < IMG_SIZE) {
        size_t avail = IMG_SIZE - vh_off;
        size_t copyv = size < avail ? size : avail;
        memcpy(img_buf.data() + vh_off, data, copyv);
    }

    // Force the HFS+ signature so hfs_open takes the HFS+ branch rather than
    // being rejected by the magic check. The fuzzer still controls everything
    // after the signature (version, catalog extent/attr, nodesize, rootNode,
    // totalNodes). Signature bytes: 'H' '+' = 0x48 0x2B.
    img_buf[vh_off + 0] = 0x48;
    img_buf[vh_off + 1] = 0x2B;
    // version field (2 bytes) -> pick 0x0004 which is a plausible HFS+ version.
    img_buf[vh_off + 2] = 0x00;
    img_buf[vh_off + 3] = 0x04;

    TSK_IMG_INFO *img = mem_open(img_buf.data(), img_buf.size());
    if (img == nullptr)
        return 0;

    try {
        // NEW ROUTE: go through TskAuto rather than calling tsk_fs_open_img
        // directly. openImageHandle attaches the image; findFilesInFsRet then
        // internally calls tsk_fs_open_img which dispatches to hfs_open.
        HfsAuto automator;

        // Attach the in-memory image to the TskAuto instance.
        if (automator.openImageHandle(img) == 0) {
            // Drive the HFS+ detection path specifically so hfs_open is
            // invoked and reaches hfs_find_highest_inum / hfs_cat_traverse.
            automator.findFilesInFsRet((TSK_OFF_T) 0, TSK_FS_TYPE_HFS_DETECT);

            // Also try full auto-detect so sibling openers get a shot at the
            // same bytes (secondary route coverage within the same region).
            automator.findFilesInFsRet((TSK_OFF_T) 0, TSK_FS_TYPE_DETECT);

            // TskAuto owns the image once attached via openImageHandle; let its
            // destructor / closeImage manage teardown.
            automator.closeImage();
        } else {
            // openImageHandle failed; close the image ourselves.
            img->close(img);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}