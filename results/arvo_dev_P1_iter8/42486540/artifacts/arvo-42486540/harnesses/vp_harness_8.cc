#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// HFS on-disk constants (from tsk/fs/tsk_hfs.h, stable public values)
#ifndef HFS_VH_OFF
#define HFS_VH_OFF 1024
#endif
#ifndef HFS_VH_SIG_HFSPLUS
#define HFS_VH_SIG_HFSPLUS 0x482b   /* "H+" */
#endif
#ifndef HFS_VH_SIG_HFS
#define HFS_VH_SIG_HFS 0x4244       /* "BD" */
#endif

// Helpers to write big-endian fields (HFS is big-endian on disk).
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR ----
    // Feed the raw (data, size) to tsk_fs_open_img exactly as the reference
    // harness does, with no re-encoding or prefix consumption.  On the
    // vulnerable build the recorded PoC drives hfs_open -> hfs_find_highest_inum
    // -> hfs_cat_traverse and crashes immediately here.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = nullptr;
            try {
                fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
            } catch (...) {
                fs = nullptr;
            }
            if (fs != nullptr) {
                // Deliberately do NOT drive directory / extended-attribute
                // parsing here: that reaches hfs_load_extended_attrs, an
                // unrelated parser stage.  Just close.
                try {
                    fs->close(fs);
                } catch (...) {
                }
            }
            try {
                img->close(img);
            } catch (...) {
            }
        }
    }

    // ---- EXPLORE (H5): HFS-wrapped HFS+ recursive open route ----
    // Build a classic HFS MDB at HFS_VH_OFF whose drEmbedSigWord is HFS+,
    // so hfs_open takes the wrapper branch and recursively re-opens
    // hfs_open(img, offset + hfsplus_offset, ...).  The inner HFS+ volume's
    // catalog header bytes are attacker controlled, letting the recursive
    // path reach hfs_cat_traverse along a branch (HFS_VH_SIG_HFS) distinct
    // from the PoC's direct HFS+ open.  The embedded-offset fields
    // (drAlBlSt / drAlBlkSiz / drEmbedExtent_startBlock) are carved from the
    // fuzz bytes and given to libFuzzer unclamped.
    //
    // We require a minimum amount of payload to splice in the inner volume.
    if (size < 64) {
        return 0;
    }

    // The hfs_mdb lives at HFS_VH_OFF.  Offsets within hfs_mdb (big-endian):
    //   drSigWord              @ 0   (2 bytes)   -> HFS_VH_SIG_HFS
    //   drEmbedSigWord         @ 0x7C (124)      -> HFS+ sig
    //   drEmbedExtent_startBlk @ 0x7E (126)      -> startBlock (2 bytes)
    //   drAlBlkSiz             @ 0x14 (20)       -> block size (4 bytes)
    //   drAlBlSt               @ 0x1C (28)       -> alloc blk start (2 bytes)
    // These offsets follow the TN1150 Master Directory Block layout used by
    // TSK's hfs_mdb struct.  We keep them modest so the recursive open lands
    // inside our own buffer rather than off the end of the image.
    //
    // Layout of our synthesized image:
    //   [0 .. HFS_VH_OFF)                : zero padding
    //   [HFS_VH_OFF .. HFS_VH_OFF+512)   : the outer HFS MDB
    //   inner HFS+ volume header lives at outer_offset + hfsplus_offset,
    //   where hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock.
    //
    // To keep the recursion inside our buffer we compute hfsplus_offset from
    // fuzz-controlled fields but place the inner payload so that whatever the
    // library computes, it reads crafted bytes (the whole buffer is mapped).

    // Carve controlling fields from the first bytes of the input.
    // drAlBlSt in 512-byte units; keep it small-ish via a mask but still
    // attacker-influenced across a wide range.
    uint16_t drAlBlSt =
        (uint16_t)((data[0] << 8) | data[1]);           // full 16-bit range
    uint32_t drAlBlkSiz =
        (uint32_t)((data[2] << 8) | data[3]);           // 0..65535 (bytes)
    uint16_t startBlock =
        (uint16_t)((data[4] << 8) | data[5]);           // full 16-bit range

    // Compute what hfs_open will compute for the embedded offset.
    long long hfsplus_offset =
        (long long)drAlBlSt * 512LL +
        (long long)drAlBlkSiz * (long long)startBlock;

    // We want the inner HFS+ volume header to land somewhere inside our own
    // buffer so the recursion actually reads crafted bytes.  Cap the total
    // buffer size to avoid huge allocations while still allowing the library
    // to see the exact offset values we encoded.
    const size_t MDB_BASE = (size_t)HFS_VH_OFF;      // 1024
    const size_t MDB_SIZE = 512;

    // Total offset (relative to buffer start) where hfs_open will try to read
    // the inner HFS+ superblock header (it re-reads at HFS_VH_OFF relative to
    // the new base offset).  Inner VH is read at (hfsplus_offset + HFS_VH_OFF).
    long long inner_vh_pos = hfsplus_offset + (long long)HFS_VH_OFF;

    // Reject absurd offsets so we don't allocate gigabytes; still leaves a
    // very wide controllable range for the recursive path to be exercised.
    if (inner_vh_pos < 0 || inner_vh_pos > (long long)(64 * 1024 * 1024)) {
        return 0;
    }

    // Size the synthetic image: enough to cover the outer MDB and the inner
    // HFS+ volume header plus a catalog-sized payload region after it.
    size_t payload_len = size - 6;  // bytes available to splice as inner data
    size_t need_end = (size_t)inner_vh_pos + payload_len + 1024;
    size_t total = need_end;
    if (total < MDB_BASE + MDB_SIZE) {
        total = MDB_BASE + MDB_SIZE;
    }
    if (total > (size_t)(80 * 1024 * 1024)) {
        return 0;
    }

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (buf == nullptr) {
        return 0;
    }

    // ---- outer HFS MDB ----
    uint8_t *mdb = buf + MDB_BASE;
    put_be16(mdb + 0x00, HFS_VH_SIG_HFS);            // drSigWord
    put_be32(mdb + 0x14, drAlBlkSiz);                // drAlBlkSiz
    put_be16(mdb + 0x1C, drAlBlSt);                  // drAlBlSt
    put_be16(mdb + 0x7C, HFS_VH_SIG_HFSPLUS);        // drEmbedSigWord -> HFS+
    put_be16(mdb + 0x7E, startBlock);                // drEmbedExtent_startBlock

    // ---- inner HFS+ volume: splice the remaining fuzz bytes as its header
    // and catalog region so the recursive hfs_open parses attacker bytes. ----
    size_t inner = (size_t)inner_vh_pos;
    if (inner + payload_len <= total) {
        memcpy(buf + inner, data + 6, payload_len);
        // Ensure the inner signature is HFS+ so the recursive open proceeds
        // past the magic check and into catalog setup / traversal.
        put_be16(buf + inner + 0x00, HFS_VH_SIG_HFSPLUS);
    }

    {
        TSK_IMG_INFO *img2 = mem_open(buf, total);
        if (img2 != nullptr) {
            TSK_FS_INFO *fs2 = nullptr;
            try {
                // Auto-detect so the HFS opener runs and takes the wrapper
                // branch, recursing into the crafted inner volume.
                fs2 = tsk_fs_open_img(img2, 0, TSK_FS_TYPE_HFS_DETECT);
            } catch (...) {
                fs2 = nullptr;
            }
            if (fs2 != nullptr) {
                try {
                    fs2->close(fs2);
                } catch (...) {
                }
            }
            try {
                img2->close(img2);
            } catch (...) {
            }
        }
    }

    free(buf);
    return 0;
}