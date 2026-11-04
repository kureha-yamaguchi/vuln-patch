#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 route: HFS-wrapped HFS+ recursion path.
//
// Anchor: feed (data,size) to tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)
// exactly as the reference harness does, so the recorded PoC still drives the
// known catalog-traversal overflow through hfs_open on the first input.
//
// Explore: AFTER establishing that anchor, also build an HFS-wrapper container
// in-memory whose MDB has drEmbedSigWord == HFS+ and nonzero wrapper offsets
// so hfs_open RECURSES into an inner HFS+ volume (the H4 branch, a distinct
// code path through hfs_open the PoC does not take). The inner volume bytes and
// the catalog header are spliced from the fuzz input so the inner catalog
// traversal can overrun along the recursion path. We additionally drive the
// resulting filesystem (if it opens) through hfs_dir_open_meta via
// tsk_fs_dir_open_meta — an uncovered route-in — to exercise the
// hfs_cat_traverse leaf/catalog-lookup consumer side.

// HFS/HFS+ signature constants (TN1150). Not all are exported by the public
// headers available here, so define locally.
#ifndef HFS_VH_SIG_HFS
#define HFS_VH_SIG_HFS      0x4244   // 'BD'
#endif
#ifndef HFS_VH_SIG_HFSPLUS
#define HFS_VH_SIG_HFSPLUS  0x482b   // 'H+'
#endif
#ifndef HFS_VH_SIG_HFSX
#define HFS_VH_SIG_HFSX     0x4858   // 'HX'
#endif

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

// Walk the opened filesystem via directory enumeration (hfs_dir_open_meta) so
// the catalog-lookup consumer side of hfs_cat_traverse gets exercised too.
static void drive_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Route through tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 64) n = 64;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr) {
                tsk_fs_file_close(f);
            }
        }
        tsk_fs_dir_close(dir);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: exact reference byte-to-API mapping ------------------------
    // The recorded PoC crashes here on the vulnerable build the moment the
    // catalog traversal runs, just like the reference harness.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Explore the catalog-lookup consumer path (new route-in)
                // before the generic fls walk.
                drive_fs(fs);
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORE: H4 HFS-wrapper recursion container ------------------------
    // Build an outer HFS MDB whose drEmbedSigWord is HFS+ so hfs_open recurses
    // into an inner HFS+ volume placed at an offset derived from wrapper fields.
    // The inner volume and its catalog header are built from the same fuzz
    // bytes so the inner catalog traversal can overrun along the recursion path.
    if (size >= 8) {
        // Layout:
        //   sector 0 is reserved (boot blocks); MDB sits at offset 1024.
        //   We choose fixed small wrapper offsets so hfsplus_offset is nonzero
        //   and lands inside our buffer, then splice fuzz bytes into the inner
        //   HFS+ volume header region.
        const size_t SECTOR = 512;
        const uint32_t drAlBlkSiz = 512;   // inner allocation block size
        const uint16_t drAlBlSt   = 4;     // wrapper alloc block 0 at 4*512=2048
        const uint16_t startBlock = 2;     // inner FS 2 blocks further in
        // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
        //                = 2048 + 1024 = 3072
        const TSK_OFF_T hfsplus_offset =
            (TSK_OFF_T)drAlBlSt * 512 + (TSK_OFF_T)drAlBlkSiz * startBlock;

        // The inner HFS+ volume header lives at hfsplus_offset + HFS_VH_OFF.
        // HFS_VH_OFF is 1024. We need the buffer to be large enough to hold the
        // inner volume header plus some catalog node data.
        const size_t inner_vh_off = (size_t)hfsplus_offset + 1024;
        const size_t vh_region = inner_vh_off + 4096 /* volume header + slack */;
        const size_t cat_region = 64 * 1024;        // room for catalog nodes
        const size_t total = vh_region + cat_region;

        uint8_t *buf = (uint8_t *)calloc(1, total);
        if (buf != nullptr) {
            // ---- outer HFS MDB at offset 1024 ----
            uint8_t *mdb = buf + 1024;
            put_be16(mdb + 0x00, (uint16_t)HFS_VH_SIG_HFS);  // drSigWord 'BD'
            // Fields in hfs_mdb used by hfs_open:
            //   drAlBlSt (sectors), drAlBlkSiz, drEmbedSigWord,
            //   drEmbedExtent_startBlock.
            // Offsets within hfs_mdb are not public here, so we place plausible
            // values at the classic TN1150 MDB field offsets; the fuzzer can
            // mutate surrounding bytes. We mirror known MDB layout:
            //   drAlBlSt        @ 0x1C (uint16)
            //   drAlBlkSiz      @ 0x14 (uint32)  -- note order per spec varies;
            // Rather than rely on exact offsets we populate the whole MDB from
            // fuzz bytes first, then stamp the critical steering fields.
            size_t take = size < 160 ? size : 160;
            memcpy(mdb + 0x20, data, take);  // fill MDB tail with fuzz data

            // Stamp the steering fields at TN1150 offsets.
            put_be16(mdb + 0x14, drAlBlkSiz >> 16);        // high word unused
            put_be32(mdb + 0x14, drAlBlkSiz);              // drAlBlkSiz
            put_be16(mdb + 0x1C, drAlBlSt);                // drAlBlSt
            put_be16(mdb + 0x7C, (uint16_t)HFS_VH_SIG_HFSPLUS); // drEmbedSigWord
            put_be16(mdb + 0x7E, startBlock);              // embed start block

            // ---- inner HFS+ volume header ----
            uint8_t *ivh = buf + inner_vh_off;
            put_be16(ivh + 0x00, (uint16_t)HFS_VH_SIG_HFSPLUS); // signature
            put_be16(ivh + 0x02, 4);                            // version
            // Splice the bulk of the fuzz input across the inner volume header
            // and the catalog header region so the catalog nodesize / rootNode
            // / totalNodes and node bytes are attacker controlled.
            size_t avail = total - inner_vh_off;
            size_t copy = size < avail ? size : avail;
            memcpy(ivh, data, copy);
            // Re-stamp the inner signature/version in case fuzz data clobbered
            // it (we want hfs_open to accept the inner volume).
            put_be16(ivh + 0x00, (uint16_t)HFS_VH_SIG_HFSPLUS);
            put_be16(ivh + 0x02, 4);

            TSK_IMG_INFO *img2 = mem_open(buf, total);
            if (img2 != nullptr) {
                // Autodetect: hfs_open sees the outer HFS magic, reads the
                // wrapper MDB, and RECURSES into the inner HFS+ at
                // offset 0 + hfsplus_offset -> inner catalog traversal.
                TSK_FS_INFO *fs2 =
                    tsk_fs_open_img(img2, 0, TSK_FS_TYPE_DETECT);
                if (fs2 != nullptr) {
                    drive_fs(fs2);
                    tsk_fs_fls(fs2, TSK_FS_FLS_FULL, fs2->root_inum,
                               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                    fs2->close(fs2);
                }
                img2->close(img2);
            }
            free(buf);
        }
    }

    return 0;
}