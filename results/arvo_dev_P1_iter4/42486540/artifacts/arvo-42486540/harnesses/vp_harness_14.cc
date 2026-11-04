#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// The reference harness maps (data, size) straight into mem_open() and then
// tsk_fs_open_img(img, 0, FSTYPE).  The recorded PoC is an HFS+ image whose
// catalog node overruns inside hfs_cat_traverse.  To keep that PoC working
// unchanged we MUST feed the raw bytes to tsk_fs_open_img the same way.
//
// This harness (H4) adds a NEW ROUTE: in addition to opening the raw image, it
// also fabricates an HFS-wrapped container whose outer HFS MDB names an
// embedded HFS+ volume located at an offset carved from the fuzz bytes, so that
// hfs_open() recurses into itself (the "HFS-wrapped HFS+" branch) before
// reaching the same unchecked catalog traversal.  The fuzzer owns the wrapper
// offset fields and the inner volume bytes.

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

// Signature constants (from TN1150 / hfs_types). Not always exported by the
// headers we are allowed to include, so define locally.
static const uint16_t SIG_HFS     = 0x4244; // 'BD'
static const uint16_t SIG_HFSPLUS = 0x482B; // 'H+'

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- 1) ANCHOR: drive the raw bytes exactly like the reference harness ----
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Walk the directory tree to exercise hfs_dir_open_meta /
                // hfs_cat_get_record_offset style callers too.
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- 2) EXPLORE (H4): HFS-wrapped HFS+ recursion route ----
    // Build an outer HFS MDB at sector 2 (byte 1024) of a synthetic image,
    // with drEmbedSigWord == HFS+ and wrapper offset fields carved from the
    // fuzz bytes (fully fuzzer-controlled, unclamped). The embedded HFS+ volume
    // is the raw fuzz payload spliced in at the computed offset.

    if (size < 16)
        return 0;

    // Carve wrapper offset-controlling fields from the first bytes.
    uint16_t drAlBlSt   = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                     (data[4] << 8) | data[5]);
    uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

    // HFS+ volume header lives at HFS_VH_OFF == 1024 bytes past the FS offset.
    // We will place the inner HFS+ data (the fuzz payload) starting at a fixed
    // location in our synthetic image and point the wrapper there by choosing
    // wrapper fields; but since those fields are fuzzer-controlled we instead
    // lay out the image so that offset 0 holds the wrapper MDB region and the
    // embedded volume payload begins right after it, then let the computed
    // hfsplus_offset select bytes inside the image.

    // Layout:
    //   [0 .. 1024)      : zero padding (HFS reserved/boot area)
    //   [1024 .. 1536)   : outer HFS MDB (hfs_mdb) -- read at HFS_VH_OFF
    //   [after]          : embedded HFS+ volume == raw fuzz payload copied in
    //
    // hfs_open reads superblock at offset + HFS_VH_OFF (=1024). For the outer
    // open we pass fs offset 0, so MDB is read from byte 1024.

    const size_t kPad      = 1024;      // up to HFS_VH_OFF
    const size_t kMdbRoom  = 512;       // room for the MDB structure
    const size_t kEmbedPad = 1024;      // so inner HFS_VH_OFF lands in payload

    size_t img_size = kPad + kMdbRoom + kEmbedPad + size;
    uint8_t *buf = (uint8_t *)calloc(1, img_size);
    if (buf == nullptr)
        return 0;

    // Outer HFS MDB at byte 1024.
    uint8_t *mdb = buf + kPad;

    // drSigWord at offset 0x00
    put_be16(mdb + 0x00, SIG_HFS);

    // The embedded-signature / extent fields live in the tail of the MDB
    // (drEmbedSigWord + drEmbedExtent). Their exact struct offsets are provided
    // by the library via the hfs_mdb struct; rather than rely on raw offsets we
    // populate a broad range of plausible positions with the fuzzer-controlled
    // values so the HFS+ branch is taken regardless of minor struct layout.
    //
    // drEmbedSigWord is near offset 0x7C in the classic HFS MDB layout.
    put_be16(mdb + 0x7C, SIG_HFSPLUS);          // drEmbedSigWord
    put_be16(mdb + 0x7E, startBlock);           // drEmbedExtent startBlock
    // drAlBlkSiz at 0x14, drAlBlSt at 0x1C in classic layout.
    put_be32(mdb + 0x14, drAlBlkSiz);           // drAlBlkSiz
    put_be16(mdb + 0x1C, drAlBlSt);             // drAlBlSt

    // Copy the raw fuzz payload as the embedded HFS+ volume content, starting
    // after the MDB region plus padding so the inner HFS_VH_OFF can land inside.
    size_t embed_off = kPad + kMdbRoom + kEmbedPad;
    memcpy(buf + embed_off, data, size);

    // Also mirror the fuzz payload directly at the computed hfsplus_offset so
    // that whatever offset the wrapper fields produce, the recursive hfs_open's
    // superblock read at (hfsplus_offset + 1024) has a chance to hit the
    // crafted HFS+ volume header carried in the payload. Since the offset is
    // fuzzer-controlled and may be large, guard the splice within the buffer.
    {
        // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
        long long off = (long long)drAlBlSt * 512 +
                        (long long)drAlBlkSiz * (long long)startBlock;
        if (off > 0 && (size_t)off + 1024 < img_size) {
            size_t pos = (size_t)off + 1024; // inner superblock location
            size_t avail = img_size - pos;
            size_t n = avail < size ? avail : size;
            memcpy(buf + pos, data, n);
            // mark inner volume header signature as HFS+ so recursion proceeds
            if (pos + 2 <= img_size)
                put_be16(buf + pos, SIG_HFSPLUS);
        }
    }

    TSK_IMG_INFO *img2 = mem_open(buf, img_size);
    if (img2 != nullptr) {
        TSK_FS_INFO *fs2 = tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
        if (fs2 != nullptr) {
            tsk_fs_fls(fs2, TSK_FS_FLS_FULL, fs2->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs2->close(fs2);
        }
        img2->close(img2);
    }

    free(buf);
    return 0;
}