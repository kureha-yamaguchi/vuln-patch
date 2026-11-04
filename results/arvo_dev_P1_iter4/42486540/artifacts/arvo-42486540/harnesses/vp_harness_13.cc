#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Signature constants (avoid relying on possibly-unexported macros).
static const uint16_t SIG_HFS      = 0x4244; // 'BD'
static const uint16_t SIG_HFSPLUS  = 0x482B; // 'H+'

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

// Walk the opened fs a little to drive the parsed catalog state through
// directory enumeration (hfs_dir_open_meta -> hfs_cat_traverse) as well.
static void exercise_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Directory enumeration path (distinct from fls's internal walk).
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 64) n = 64; // keep per-input work small
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr)
                tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
    }

    // Also run the recursive fls walk like the reference harness.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
}

// Build an outer HFS wrapper MDB whose drEmbedSigWord==HFS+, with
// attacker-chosen wrapper offsets, and splice the fuzz bytes as the inner
// HFS+ volume so hfs_open recurses into an unchecked inner catalog.
static void explore_hfs_wrapper(const uint8_t *data, size_t size) {
    // The inner volume header lives at HFS_VH_OFF (0x400) from the inner
    // offset. Build a buffer large enough to hold wrapper + inner payload.
    const size_t HFS_VH_OFF_LOCAL = 0x400;

    // Derive wrapper fields from the leading fuzz bytes so libFuzzer owns them.
    uint16_t drAlBlSt   = 0;
    uint32_t drAlBlkSiz = 0;
    uint16_t startBlock = 0;
    if (size >= 8) {
        drAlBlSt   = (uint16_t)((data[0] << 8) | data[1]);
        drAlBlkSiz = (uint32_t)((data[2] << 8) | data[3]); // small-ish
        startBlock = (uint16_t)((data[4] << 8) | data[5]);
    }

    // Compute the inner offset exactly as hfs_open does.
    long long hfsplus_offset =
        (long long)drAlBlSt * 512 +
        (long long)drAlBlkSiz * (long long)startBlock;

    // Guard against absurd offsets that just waste memory; also avoid 0
    // (hfs_open rejects a zero offset explicitly).
    if (hfsplus_offset <= 0 || hfsplus_offset > (1 << 20))
        return;

    // Total image: wrapper region [0 .. hfsplus_offset) then the inner
    // volume: HFS_VH_OFF padding + the fuzz payload as the inner structures.
    size_t inner_base = (size_t)hfsplus_offset;
    size_t total = inner_base + HFS_VH_OFF_LOCAL + size;
    if (total > (4u << 20)) // cap total image size
        return;

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (buf == nullptr)
        return;

    // Outer HFS MDB header lives at 0x400 (HFS_VH_OFF) in the wrapper.
    uint8_t *mdb = buf + HFS_VH_OFF_LOCAL;
    // signature at offset 0
    put_be16(mdb + 0x00, SIG_HFS);
    // drEmbedSigWord: offset 0x7C in hfs_mdb (TN1150 layout)
    put_be16(mdb + 0x7C, SIG_HFSPLUS);
    // drAlBlSt (uint16) offset 0x1C
    put_be16(mdb + 0x1C, drAlBlSt);
    // drAlBlkSiz (uint32) offset 0x14
    put_be32(mdb + 0x14, drAlBlkSiz);
    // drEmbedExtent_startBlock (uint16) offset 0x7E
    put_be16(mdb + 0x7E, startBlock);

    // Splice the raw fuzz bytes at the inner volume location so the inner
    // hfs_open reads an attacker-controlled HFS+ volume header + catalog.
    // The inner VH is expected at inner_base + HFS_VH_OFF_LOCAL.
    size_t inner_vh = inner_base + HFS_VH_OFF_LOCAL;
    if (inner_vh + size <= total)
        memcpy(buf + inner_vh, data, size);

    TSK_IMG_INFO *img = mem_open(buf, total);
    if (img != nullptr) {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != nullptr) {
            exercise_fs(fs);
            fs->close(fs);
        }
        img->close(img);
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---- ANCHOR: exact reference-harness byte-to-API mapping ----
    // The recorded PoC must reach hfs_open via the detect dispatcher the
    // same way the reference harness delivers it.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                exercise_fs(fs);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORE (H4): HFS-wrapped HFS+ recursion route ----
    // Wrap the same fuzz bytes inside an outer HFS MDB whose embedded
    // signature forces hfs_open to recurse at an attacker-chosen inner
    // offset, then drive the inner catalog traversal.
    explore_hfs_wrapper(data, size);

    return 0;
}