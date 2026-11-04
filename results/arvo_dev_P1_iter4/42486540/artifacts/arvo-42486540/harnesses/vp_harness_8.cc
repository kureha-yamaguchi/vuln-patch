#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// HFS signature constants (from tsk/fs/tsk_hfs.h). We define local copies
// only if the project headers do not already provide them, to keep the build
// robust.  These are the canonical on-disk magic values.
#ifndef HFS_VH_SIG_HFS
#define HFS_VH_SIG_HFS      0x4244  /* "BD" */
#endif
#ifndef HFS_VH_SIG_HFSPLUS
#define HFS_VH_SIG_HFSPLUS  0x482b  /* "H+" */
#endif
#ifndef HFS_VH_SIG_HFSX
#define HFS_VH_SIG_HFSX     0x4858  /* "HX" */
#endif

// -------------------------------------------------------------------------
// Primary route (ANCHOR):
//   Feed the raw fuzz bytes directly to tsk_fs_open_img(..., TSK_FS_TYPE_DETECT)
//   exactly as the reference harness does. This keeps the PoC's byte->API
//   mapping identical so the recorded PoC still reaches hfs_cat_traverse.
//
// Exploration (H4): we ALSO build an HFS-wrapped HFS+ container in the harness
//   whose outer MDB has drEmbedSigWord==HFS+ and nonzero wrapper offsets taken
//   from the fuzz bytes, so hfs_open recurses into an attacker-chosen inner
//   offset and drives the same unchecked catalog traversal through a different
//   branch.
// -------------------------------------------------------------------------

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static void run_detect(const uint8_t *buf, size_t len) {
    TSK_IMG_INFO *img = mem_open(buf, len);
    if (img == nullptr)
        return;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive the parsed filesystem through directory enumeration too so
        // additional catalog-traversal paths (hfs_dir_open_meta -> ... ->
        // hfs_cat_traverse) are exercised when the open succeeds.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            for (size_t i = 0; i < n && i < 64; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }
        fs->close(fs);
    }
    img->close(img);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ----- ANCHOR: pass the raw bytes exactly like the reference harness -----
    // This preserves the recorded PoC's byte->API mapping so the known crash
    // path is reached unchanged.
    run_detect(data, size);

    // ----- EXPLORE (H4): HFS-wrapped HFS+ recursion -----
    // Build an outer HFS MDB whose embedded signature is HFS+ and whose
    // wrapper offset fields point into the fuzz payload, which we splice in as
    // the inner HFS+ volume (plus catalog nodes). hfs_open will then recurse
    // via hfs_open(img, offset + hfsplus_offset, ...) and exercise the inner
    // catalog traversal with attacker-chosen offsets.
    //
    // Layout of the wrapper image we construct:
    //   bytes [0 .. 1024)   : zero padding (HFS reserved area / boot blocks)
    //   byte  1024          : outer MDB (hfs_mdb)
    //   the rest            : the fuzz payload, placed so that the computed
    //                         hfsplus_offset lands inside it.
    //
    // We keep the construction small and fast. The inner payload is just the
    // fuzz bytes, so the fuzzer controls the inner volume header + catalog
    // node bytes, while the outer wrapper fields are carved explicitly from
    // the first bytes of the fuzz input (given to libFuzzer un-clamped).

    if (size >= 8) {
        // Carve wrapper offset-controlling fields from the fuzz bytes. Give
        // the fuzzer the full range (no clamping to "safe" values).
        uint16_t drAlBlSt = (uint16_t)((data[0] << 8) | data[1]);
        uint32_t drAlBlkSiz =
            (uint32_t)((data[2] << 24) | (data[3] << 16) |
                       (data[4] << 8) | data[5]);
        uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

        // Choose a fixed, modest wrapper region so that the embedded volume
        // starts at a predictable place inside our buffer, and make the inner
        // HFS+ volume header land at the chosen offset. We also keep a copy
        // path where the fuzzer fully controls the inner bytes.
        const size_t kMdbOff = 1024;             // outer MDB location
        const size_t kMdbSize = 512;             // MDB sector
        const size_t kInnerOff = kMdbOff + kMdbSize;

        // Total container = padding + MDB + inner payload.
        size_t total = kInnerOff + size;
        uint8_t *container = (uint8_t *)malloc(total);
        if (container) {
            memset(container, 0, kInnerOff);

            uint8_t *mdb = container + kMdbOff;

            // hfs_mdb signature (drSigWord) at offset 0x00 -> HFS wrapper.
            put_be16(mdb + 0x00, HFS_VH_SIG_HFS);

            // drEmbedSigWord at offset 0x7C -> HFS+ so hfs_open recurses.
            put_be16(mdb + 0x7C, HFS_VH_SIG_HFSPLUS);

            // drAlBlSt (offset 0x1C): offset in 512-byte blocks of wrapper
            // allocation block 0 relative to start of volume.
            put_be16(mdb + 0x1C, drAlBlSt);

            // drAlBlkSiz (offset 0x14): size of each allocation block.
            put_be32(mdb + 0x14, drAlBlkSiz);

            // drEmbedExtent_startBlock (offset 0x7E): start of embedded FS.
            put_be16(mdb + 0x7E, startBlock);

            // Splice the fuzz payload as the inner volume + catalog bytes.
            memcpy(container + kInnerOff, data, size);

            run_detect(container, total);

            free(container);
        }
    }

    // ----- EXPLORE: second recursion variant with HFSX embedded signature,
    // offset chosen so the recursive hfs_open lands exactly on the fuzz
    // payload start (hfsplus_offset == kInnerOff) regardless of carved fields.
    if (size >= 2) {
        const size_t kMdbOff = 0;                 // HFS_VH_OFF reads MDB here
        const size_t kInnerOff = 2048;            // where inner volume lives
        size_t total = kInnerOff + size;
        uint8_t *container = (uint8_t *)malloc(total);
        if (container) {
            memset(container, 0, kInnerOff);
            uint8_t *mdb = container + kMdbOff;

            put_be16(mdb + 0x00, HFS_VH_SIG_HFS);
            put_be16(mdb + 0x7C, HFS_VH_SIG_HFSX);

            // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock.
            // Make it == kInnerOff via drAlBlSt only (kInnerOff/512 == 4).
            put_be16(mdb + 0x1C, (uint16_t)(kInnerOff / 512)); // drAlBlSt
            put_be32(mdb + 0x14, 0);                            // drAlBlkSiz
            put_be16(mdb + 0x7E, 0);                            // startBlock

            memcpy(container + kInnerOff, data, size);

            run_detect(container, total);

            free(container);
        }
    }

    return 0;
}