#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: HFS-wrapped HFS+ recursion path.
//
// Route: tsk_fs_open_img(..., TSK_FS_TYPE_DETECT) feeds every FS opener,
// including hfs_open.  We build an OUTER HFS MDB (signature HFS_VH_SIG_HFS,
// 'BD') with drEmbedSigWord == HFS_VH_SIG_HFSPLUS ('H+') and nonzero
// drAlBlSt / drAlBlkSiz / drEmbedExtent_startBlock, which makes hfs_open
// recurse via hfs_open(img, offset + hfsplus_offset, ...).  The inner volume
// at that computed offset is a corrupt HFS+ volume whose catalog node bytes
// come from the fuzz payload, so the recursive call drives into the same
// hfs_find_highest_inum -> hfs_cat_traverse node-offset overrun but through a
// DIFFERENT branch (the wrapper-recursion path) than the PoC took.
//
// The fuzzer owns:
//   - the wrapper geometry (drAlBlSt / drAlBlkSiz / startBlock), carved from
//     the first bytes (NOT clamped, given the whole range);
//   - the entire inner HFS+ volume + catalog bytes (the rest of the payload
//     spliced in at the computed inner offset).
//
// On a FIXED build the recursion succeeds or fails cleanly and we then walk
// the resulting fs, exercising hfs_dir_open_meta (an uncovered route-in).

// The outer HFS MDB lives at HFS_VH_OFF == 1024 from the image start.
// We only need the few fields hfs_open reads: signature (drSigWord),
// drEmbedSigWord, drAlBlSt, drAlBlkSiz, drEmbedExtent_startBlock.
// Rather than depend on exact struct layout, place known-good magic bytes
// and expose the geometry fields; TSK parses this big-endian.

// Byte offsets inside hfs_mdb (TN1150 MDB layout):
//   0x000  drSigWord            (2)   'BD' = HFS_VH_SIG_HFS = 0x4244
//   0x012  drAlBlkSiz           (4)   size of each allocation block
//   0x01C  drAlBlSt             (2)   first alloc block, in 512-byte units
//   0x07C  drEmbedSigWord       (2)   'H+' = HFS_VH_SIG_HFSPLUS = 0x482B
//   0x07E  drEmbedExtent_startBlock (2)
//   0x080  drEmbedExtent_blockCount (2)
// These classic offsets are stable in the on-disk MDB format.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes plus some payload for the inner volume.
    if (size < 16)
        return 0;

    // Carve the wrapper geometry from the leading bytes.  These directly
    // control hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock, i.e.
    // WHERE in our constructed image the recursive hfs_open starts reading
    // its inner HFS+ volume header.  Give the fuzzer the whole range so it
    // can aim the recursion at arbitrary (mis)aligned inner offsets -- the
    // sibling bug is exactly that the inner catalog is trusted regardless.
    uint16_t drAlBlSt   = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                     (data[4] << 8) | data[5]);
    uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // Compute the inner offset exactly as hfs_open does.  HFS_VH_OFF (1024)
    // is where both the outer MDB and (relative to the inner offset) the
    // inner HFS+ volume header are read.  We want the inner header to land
    // inside our buffer, so we size the image to cover it and splice the
    // payload there.  To keep runs fast, clamp only the IMAGE SIZE we are
    // willing to materialise, not the geometry fields the library sees.
    //
    // hfs_open reads the inner superblock at (offset + hfsplus_offset) + 1024.
    const int64_t VH_OFF = 1024; // HFS_VH_OFF
    int64_t hfsplus_offset =
        (int64_t)drAlBlSt * 512 + (int64_t)drAlBlkSiz * (int64_t)startBlock;

    // Reject configurations we won't / can't build into a bounded image.
    // (hfs_open itself rejects hfsplus_offset == 0.)
    if (hfsplus_offset <= 0)
        return 0;

    // The inner HFS+ superblock is read at inner_sb = hfsplus_offset + 1024.
    int64_t inner_sb = hfsplus_offset + VH_OFF;

    // Cap total image size so a huge geometry value doesn't force a giant
    // allocation.  This is a harness-resource bound, not a validation of the
    // fields the library trusts.
    const int64_t MAX_IMG = 1 << 20; // 1 MiB
    int64_t need = inner_sb + (int64_t)payload_len;
    if (need > MAX_IMG)
        return 0;

    size_t img_size = (size_t)(inner_sb + (int64_t)payload_len);
    if (img_size < (size_t)(VH_OFF + 0x90))
        img_size = (size_t)(VH_OFF + 0x90);

    uint8_t *img_buf = (uint8_t *)calloc(1, img_size);
    if (img_buf == nullptr)
        return 0;

    // --- Build the OUTER HFS wrapper MDB at HFS_VH_OFF (1024). ---
    uint8_t *mdb = img_buf + VH_OFF;
    put_be16(mdb + 0x000, 0x4244);          // drSigWord 'BD' = HFS_VH_SIG_HFS
    put_be32(mdb + 0x012, drAlBlkSiz);       // drAlBlkSiz (fuzzer-controlled)
    put_be16(mdb + 0x01C, drAlBlSt);         // drAlBlSt (fuzzer-controlled)
    put_be16(mdb + 0x07C, 0x482B);          // drEmbedSigWord 'H+' = HFSPLUS
    put_be16(mdb + 0x07E, startBlock);       // drEmbedExtent_startBlock
    put_be16(mdb + 0x080, 1);                // drEmbedExtent_blockCount

    // --- Splice the fuzz payload as the INNER HFS+ volume + catalog. ---
    // The recursive hfs_open reads its superblock at inner_sb; let the fuzzer
    // supply those raw bytes (HFS+ signature 'H+' at the start, catalog
    // header with nodesize / rootNode / totalNodes, and the corrupt catalog
    // node whose record-offset array drives the overrun).
    if (payload_len > 0)
        memcpy(img_buf + inner_sb, payload, payload_len);

    static bool initialized = false;
    if (!initialized) {
        // Quiet mode; no per-call global init required by this API beyond
        // what mem_open / tsk_fs_open_img do internally.
        initialized = true;
    }

    TSK_IMG_INFO *img = mem_open(img_buf, img_size);
    if (img == nullptr) {
        free(img_buf);
        return 0;
    }

    // Auto-detect so tsk_fs_open_img_decrypt dispatches to hfs_open, which
    // recognises the outer HFS wrapper and recurses into the inner HFS+.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // New route beyond the anchor: on a fixed build the recursion either
        // fails cleanly (fs == NULL) or yields a usable fs; if usable, drive
        // the same bytes deeper through hfs_dir_open_meta via the directory
        // enumeration path (uncovered route-in to the same region).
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
    free(img_buf);
    return 0;
}