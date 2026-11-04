#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// HFS wrapper / HFS+ on-disk signatures (big-endian on disk).
// These constants are internal to tsk/fs/hfs.h which is not on the public
// include path, so we spell out the ASCII values directly:
//   HFS_VH_SIG_HFS      = 0x4244  ("BD")
//   HFS_VH_SIG_HFSPLUS  = 0x482B  ("H+")
static const uint16_t SIG_HFS = 0x4244;
static const uint16_t SIG_HFSPLUS = 0x482B;

static inline void put_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

static inline void put_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static inline uint16_t get_u16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

// hfs_mdb (wrapper superblock) lives at byte offset 1024 (HFS_VH_OFF) from the
// start of the volume.  hfs_open reads the first sizeof(hfs_plus_vh) bytes from
// HFS_VH_OFF and interprets them as either an HFS+ volume header or, when the
// signature is "BD", as an hfs_mdb wrapper.  Field offsets within hfs_mdb used
// below follow the TN1150 MDB layout:
//   +0x000  drSigWord              (u16)
//   +0x014  drAlBlkSiz            (u32)  size of allocation block
//   +0x01C  drAlBlSt             (u16)  offset in 512-byte blocks to block 0
//   +0x07C  drEmbedSigWord        (u16)
//   +0x07E  drEmbedExtent_startBlock (u16)
#define HFS_VH_OFF 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need enough fuzz bytes to carve wrapper fields plus an inner volume.
    if (size < 32)
        return 0;

    // --- Carve the controlling wrapper fields from the fuzz input. ---
    // Give libFuzzer the full range of these; they decide where the embedded
    // HFS+ volume (and thus the vulnerable catalog traversal) is anchored.
    uint16_t drAlBlSt = get_u16(data + 0);         // sectors (x512)
    uint32_t drAlBlkSiz = get_u32(data + 2);       // allocation block size
    uint16_t startBlock = get_u16(data + 6);       // embedded extent start block

    const uint8_t *inner = data + 8;
    size_t inner_len = size - 8;

    // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock. hfs_open re-opens
    // recursively at offset + hfsplus_offset. Keep it bounded so that the
    // inner HFS+ volume we splice lands at a known, small offset: force the
    // wrapper fields to place the inner volume right after the wrapper region.
    // We still let the fuzzer control them, but we choose the actual placement
    // of our crafted inner volume to match a fixed, reachable offset so the
    // recursion lands on real bytes most of the time.
    //
    // Chosen embedded offset: EMB_OFF bytes into the image.
    const TSK_OFF_T EMB_OFF = 4096;

    // Build the composite image:
    //   [0, 1024)        : zero padding (boot blocks area)
    //   [1024, ...)      : wrapper hfs_mdb (we only need the first ~512 bytes)
    //   [EMB_OFF, ...)   : embedded HFS+ volume header at EMB_OFF + 1024
    //
    // The inner HFS+ volume header is read at (offset + hfsplus_offset) +
    // HFS_VH_OFF, i.e. EMB_OFF + 1024. We splice fuzz-controlled inner bytes
    // there so the fuzzer controls catalog_header.nodesize / rootNode /
    // totalNodes and the catalog node contents that drive hfs_cat_traverse.

    // Decide image size.
    size_t img_size = (size_t)EMB_OFF + 1024 + 2048;
    if (inner_len + img_size > (1u << 22))
        inner_len = (1u << 22) - img_size; // cap total growth
    img_size += inner_len;

    std::vector<uint8_t> img(img_size, 0);

    // --- Wrapper MDB at HFS_VH_OFF ---
    uint8_t *mdb = img.data() + HFS_VH_OFF;

    // drSigWord = "BD" (HFS wrapper)
    put_u16_be(mdb + 0x000, SIG_HFS);

    // drAlBlkSiz (allocation block size) — fuzz controlled
    put_u32_be(mdb + 0x014, drAlBlkSiz);

    // drAlBlSt (offset in 512-byte blocks) — fuzz controlled
    put_u16_be(mdb + 0x01C, drAlBlSt);

    // drEmbedSigWord = "H+" so the wrapper branch recurses into HFS+.
    put_u16_be(mdb + 0x07C, SIG_HFSPLUS);

    // drEmbedExtent_startBlock — fuzz controlled
    put_u16_be(mdb + 0x07E, startBlock);

    // We cannot fully control where hfs_open recurses (it uses the fuzzed
    // wrapper arithmetic), but to maximise the chance the recursion lands on
    // our crafted inner volume we ALSO place a valid HFS+ volume header both at
    // our chosen EMB_OFF and overwrite the computed-offset region when it is in
    // range. The simplest robust approach: additionally mirror a crafted inner
    // HFS+ volume header into the raw fuzz-controlled location if that location
    // is inside the image.

    // --- Splice the fuzz-controlled inner HFS+ volume at EMB_OFF + 1024 ---
    // That is where hfs_open will read the inner superblock from IF the fuzzer
    // drives the wrapper arithmetic to EMB_OFF. To make that easy, we also
    // compute what hfsplus_offset the current wrapper fields yield and, when it
    // is a small in-range value, drop the same inner bytes at that spot too.
    size_t inner_dst = (size_t)EMB_OFF + HFS_VH_OFF;
    if (inner_dst < img.size()) {
        size_t avail = img.size() - inner_dst;
        size_t to_copy = inner_len < avail ? inner_len : avail;
        memcpy(img.data() + inner_dst, inner, to_copy);
        // Stamp an HFS+ signature so auto-detect / recursion recognises it.
        put_u16_be(img.data() + inner_dst + 0, SIG_HFSPLUS);
    }

    // Also honour the actual computed offset so the real recursion path is the
    // one that lands on crafted catalog data.
    TSK_OFF_T computed =
        ((TSK_OFF_T)drAlBlSt * 512) + ((TSK_OFF_T)drAlBlkSiz * startBlock);
    if (computed > 0) {
        size_t cdst = (size_t)computed + HFS_VH_OFF;
        if (cdst < img.size()) {
            size_t avail = img.size() - cdst;
            size_t to_copy = inner_len < avail ? inner_len : avail;
            memcpy(img.data() + cdst, inner, to_copy);
            put_u16_be(img.data() + cdst + 0, SIG_HFSPLUS);
        }
    }

    // --- Open the composite image and drive the vulnerable path. ---
    TSK_IMG_INFO *imgi = mem_open(img.data(), img.size());
    if (imgi == nullptr)
        return 0;

    // Route H3: explicit HFS type at offset 0 so hfs_open takes the wrapper
    // branch and recurses into the embedded HFS+ volume, exercising
    // hfs_find_highest_inum -> hfs_cat_traverse at the recursed offset.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(imgi, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // Drive the parsed state deeper via a sibling caller of
        // hfs_cat_traverse: directory metadata open (hfs_dir_open_meta via
        // tsk_fs_dir_open_meta). This opens an additional route into the
        // catalog traversal beyond the highest-inum scan done at open time.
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

    imgi->close(imgi);
    return 0;
}