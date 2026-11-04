#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: HFS wrapper (HFS_VH_SIG_HFS outer) with drEmbedSigWord=HFS_VH_SIG_HFSPLUS,
// driving the recursive hfs_open at an embedded offset derived from untrusted
// wrapper fields (drAlBlSt*512 + drAlBlkSiz*startBlock), which then runs the
// same unchecked catalog B-tree traversal in hfs_cat_traverse.
//
// Route novelty vs the accepted set:
//   - We build an HFS *wrapper* container in the harness so that hfs_open takes
//     the HFS-wrapped-HFS+ branch and re-enters hfs_open recursively (the
//     "called by: hfs_open" self edge). That branch is not taken by any prior
//     harness, which anchors directly on a plain HFS+ volume.
//   - After opening the resulting filesystem, we additionally drive the input
//     through tsk_fs_dir_getsize / tsk_fs_dir_get and the HFS catalog record
//     lookup via tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse,
//     exercising hfs_cat_get_record_offset-style record parsing on the same
//     untrusted nodes.
//
// HFS field offsets below are from TN1150 / hfs_mdb layout. We only need enough
// of the on-disk layout to make the library take the wrapper branch; the rest
// of the bytes (the embedded HFS+ volume + crafted catalog) are owned by the
// fuzzer and spliced in verbatim so mutations reach the catalog traversal.

// On-disk HFS MDB (master directory block) field offsets, relative to the MDB
// which itself sits at byte offset 1024 (HFS_VH_OFF) in the volume.
// We mirror only the fields hfs_open reads for the wrapper branch.
//   drSigWord              @ 0x000  (u16, big-endian) = 'BD' = HFS_VH_SIG_HFS
//   drAlBlkSiz             @ 0x014  (u32)
//   drAlBlSt              @ 0x01C  (u16)
//   drEmbedSigWord         @ 0x07C  (u16) = 'H+' = HFS_VH_SIG_HFSPLUS
//   drEmbedExtent_startBlock @ 0x07E (u16)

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes plus a payload to form the embedded volume.
    if (size < 8)
        return 0;

    // Carve wrapper control fields from the first bytes. Give the fuzzer the
    // whole range of these (no clamping) so it can drive the embedded offset
    // arithmetic (drAlBlSt*512 + drAlBlkSiz*startBlock) freely, including
    // values that place the inner HFS+ volume anywhere in the buffer.
    const uint16_t drAlBlkSiz_hi = (uint16_t)data[0];
    const uint16_t drAlBlkSiz_lo = (uint16_t)data[1];
    const uint16_t drAlBlSt      = (uint16_t)((data[2] << 8) | data[3]);
    const uint16_t startBlock    = (uint16_t)((data[4] << 8) | data[5]);
    const uint16_t wrapper_mode  = (uint16_t)((data[6] << 8) | data[7]);

    const uint8_t *payload = data + 8;
    const size_t payload_len = size - 8;

    // Layout of our synthesised volume image:
    //   [0 .. HFS_VH_OFF)        zero padding (boot blocks)
    //   [HFS_VH_OFF .. +512)     HFS MDB wrapper header (crafted)
    //   embedded_off = HFS_VH_OFF + 512
    //   [embedded_off .. )       fuzzer payload (the embedded HFS+ volume
    //                            with its crafted catalog / B-tree nodes)
    //
    // We set the wrapper embedded-offset fields so that
    //   drAlBlSt*512 + drAlBlkSiz*startBlock == embedded_off_in_bytes
    // relative to the start of the wrapper (offset 0 here), landing the
    // recursive hfs_open on our payload. We let the fuzzer perturb the exact
    // values via wrapper_mode so some inputs hit the intended embedded start
    // and others drive the offset off the end (exercising the unchecked
    // arithmetic and read-random bounds).

    const size_t HFS_VH_OFF = 1024;
    const size_t MDB_SIZE   = 512;
    const size_t embedded_off = HFS_VH_OFF + MDB_SIZE;

    size_t total = embedded_off + payload_len;
    if (total < embedded_off)  // overflow guard
        return 0;
    // Keep images bounded so the fuzzer stays fast.
    if (total > (size_t)(1 << 22))
        return 0;

    uint8_t *img_buf = (uint8_t *)calloc(1, total);
    if (img_buf == NULL)
        return 0;

    // Copy payload (embedded volume) verbatim so mutations reach the catalog.
    if (payload_len)
        memcpy(img_buf + embedded_off, payload, payload_len);

    // Build the HFS wrapper MDB at HFS_VH_OFF.
    uint8_t *mdb = img_buf + HFS_VH_OFF;

    // drSigWord = HFS_VH_SIG_HFS
    put_u16_be(mdb + 0x000, (uint16_t)HFS_VH_SIG_HFS);

    // drAlBlkSiz (allocation block size in bytes). Compose from fuzz bytes but
    // guarantee it is non-zero and modest so the offset math is meaningful.
    uint32_t drAlBlkSiz = ((uint32_t)drAlBlkSiz_hi << 8) | drAlBlkSiz_lo;
    if (drAlBlkSiz == 0)
        drAlBlkSiz = 512;
    put_u32_be(mdb + 0x014, drAlBlkSiz);

    // Choose embedded offset so the recursive open lands on our payload for
    // "mode 0", but let the fuzzer take control for other modes.
    uint16_t use_drAlBlSt;
    uint16_t use_startBlock;
    if ((wrapper_mode & 1) == 0) {
        // Intended placement: offset == embedded_off bytes.
        // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock.
        // Pick startBlock=0 and drAlBlSt = embedded_off / 512.
        use_drAlBlSt   = (uint16_t)(embedded_off / 512);
        use_startBlock = 0;
    } else {
        // Fuzzer-controlled: feed raw carved values straight in.
        use_drAlBlSt   = drAlBlSt;
        use_startBlock = startBlock;
    }
    put_u16_be(mdb + 0x01C, use_drAlBlSt);

    // drEmbedSigWord = HFS_VH_SIG_HFSPLUS -> take the wrapper branch.
    put_u16_be(mdb + 0x07C, (uint16_t)HFS_VH_SIG_HFSPLUS);
    // drEmbedExtent_startBlock
    put_u16_be(mdb + 0x07E, use_startBlock);

    TSK_IMG_INFO *img = mem_open(img_buf, total);
    if (img == NULL) {
        free(img_buf);
        return 0;
    }

    // Drive the wrapper -> recursive hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse path. Use explicit HFS type to force the HFS opener
    // (and thus the wrapper branch) rather than relying on auto-detect order.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != NULL) {
        // New route beyond the open path: exercise the directory/catalog
        // record-parsing traversal (hfs_dir_open_meta -> hfs_cat_traverse,
        // and record-offset lookup) on the same untrusted nodes.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != NULL) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Bound iteration so a huge (possibly corrupt) count stays fast.
            if (n > 4096)
                n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != NULL)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Also probe a metadata lookup to route through the catalog
        // record-offset parsing for a specific inum derived from the input.
        TSK_INUM_T probe = (TSK_INUM_T)(fs->first_inum +
            (payload_len ? (payload[0] % 32) : 0));
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, NULL, probe);
        if (mf != NULL)
            tsk_fs_file_close(mf);

        fs->close(fs);
    }

    img->close(img);
    free(img_buf);
    return 0;
}