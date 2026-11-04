#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdlib>
#include <cstring>

// Big-endian store helpers (HFS/HFS+ structures are big-endian on disk).
static inline void be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static inline void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

// On-disk constants (from tsk/fs/tsk_hfs.h conventions).
#define HFS_SIG_HFS      0x4244  // 'BD'  classic HFS
#define HFS_SIG_HFSPLUS  0x482b  // 'H+'
#define HFS_VH_OFF_LOCAL 1024    // superblock offset in HFS/HFS+

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need enough bytes to both construct the wrapper fields from fuzz input
    // and to supply the inner HFS+ volume body.
    if (size < 64)
        return 0;

    // Layout of the synthetic image we build:
    //   [0 .. HFS_VH_OFF_LOCAL)         : zero padding (reserved sectors)
    //   [HFS_VH_OFF_LOCAL ..]           : outer classic HFS MDB
    //   inner HFS+ volume placed further in, pointed to by embedded extent.
    //
    // The fuzzer owns:
    //   - drAlBlSt, drAlBlkSiz, drEmbedExtent_startBlock (embedded offset math)
    //   - the entire inner payload (HFS+ volume header + catalog node bytes),
    //     which is just (data+payload_off .. end) spliced after the inner VH
    //     offset, so the mem image serves raw fuzz bytes for the catalog file.
    //
    // We fix drEmbedSigWord = HFS+ so hfs_open takes the wrapper branch and
    // recurses with hfs_open(img, offset + hfsplus_offset, ...).

    // Carve the embedded offset controlling fields from the first bytes.
    uint16_t f_drAlBlSt     = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t f_drAlBlkSiz   = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                         (data[4] << 8) | data[5]);
    uint16_t f_startBlock   = (uint16_t)((data[6] << 8) | data[7]);

    // The rest of the fuzz bytes form the raw body that backs the inner
    // HFS+ volume (its VH and catalog B-tree nodes). Give libFuzzer the whole
    // range; do NOT clamp the controlling fields to "safe" values.
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // Compute the inner offset the way hfs_open will:
    //   hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
    // We want that to land at a chosen slot in our image so we can place a
    // fuzzer-controlled inner volume there. To keep the recursion reaching a
    // real inner VH, we also honor exactly these fields by placing the inner
    // body at that computed byte offset (when it is sane for our buffer).
    //
    // But since the fuzzer owns these fields and we must NOT clamp them, we
    // instead build the image large enough that, for a broad band of values,
    // the computed offset points inside our buffer where the payload lives.
    // We do this by:
    //   (a) choosing a deterministic inner-placement offset INNER_OFF, and
    //   (b) back-solving plausible field values is not allowed (no clamping),
    // so instead we place a copy of the payload at BOTH a deterministic inner
    // offset AND spread it so mutated field values still frequently hit bytes.
    //
    // Practical approach: build one large image whose region starting at
    // HFS_VH_OFF_LOCAL + a base contains the payload repeated/tiled, so that a
    // wide range of (drAlBlSt,drAlBlkSiz,startBlock) derived offsets land on
    // fuzzer bytes that look like an inner HFS+ volume header at +1024.

    // Decide total image size.
    // Reserve: 1024 (pad) + 512 (outer MDB area) + payload tiled region.
    const size_t base = (size_t)HFS_VH_OFF_LOCAL;      // outer MDB at 1024
    const size_t outer_region = 2048;                  // room for MDB fields
    // Tile the payload so inner VH (which sits at computed_off+1024) tends to
    // hit meaningful bytes for many field values.
    size_t tile = payload_len ? payload_len : 1;
    size_t tiled = tile * 4 + 4096;                    // some spread + slack
    size_t img_len = base + outer_region + tiled + 8192;
    if (img_len < size + 8192)
        img_len = size + 8192;
    // Cap to keep per-input work small/fast.
    const size_t IMG_CAP = 1 << 20; // 1 MiB
    if (img_len > IMG_CAP)
        img_len = IMG_CAP;

    uint8_t *buf = (uint8_t *)calloc(1, img_len);
    if (buf == NULL)
        return 0;

    // --- Build outer classic HFS MDB at HFS_VH_OFF_LOCAL ---
    // hfs_mdb layout (big-endian). We only need the fields hfs_open reads:
    //   drSigWord              @ +0   : 2 bytes  -> HFS_SIG_HFS
    //   drEmbedSigWord         @ +124 : 2 bytes  -> HFS+ (wrapper trigger)
    //   drEmbedExtent_startBlock @ +126: 2 bytes
    //   drAlBlSt               @ +28  : 2 bytes
    //   drAlBlkSiz             @ +20  : 4 bytes
    // These offsets match tsk/fs/tsk_hfs.h's hfs_mdb ordering: the signature
    // is first, drAlBlkSiz and drAlBlSt are early MDB fields, and the embedded
    // extent sits in the drEmbedSigWord/drEmbedExtent group near offset 124.
    uint8_t *mdb = buf + base;

    be16(mdb + 0, HFS_SIG_HFS);                 // drSigWord = classic HFS
    be32(mdb + 20, f_drAlBlkSiz);               // drAlBlkSiz (fuzzed)
    be16(mdb + 28, f_drAlBlSt);                 // drAlBlSt   (fuzzed)
    be16(mdb + 124, HFS_SIG_HFSPLUS);           // drEmbedSigWord = HFS+
    be16(mdb + 126, f_startBlock);              // embedded extent start block

    // --- Place the fuzzer-controlled inner HFS+ body (tiled) ---
    // Start the tiled payload right after the outer MDB region. The inner
    // volume header the recursion reads is at (inner_base + 1024). We tile the
    // raw payload across the region so that for many field-derived offsets the
    // recursion sees plausible HFS+ bytes (signature, catalog header, nodes).
    size_t region_start = base + outer_region;
    size_t region_end = img_len;
    if (payload_len > 0) {
        size_t off = region_start;
        while (off < region_end) {
            size_t n = payload_len;
            if (off + n > region_end)
                n = region_end - off;
            memcpy(buf + off, payload, n);
            off += n ? n : 1;
        }
    }

    // Also drop a canonical inner HFS+ volume header where the *simplest*
    // field values would point, to maximize the chance the recursion both
    // detects HFS+ and then runs hfs_find_highest_inum -> hfs_cat_traverse.
    // If drAlBlSt small and startBlock*drAlBlkSiz lands in-buffer, great;
    // otherwise this canonical copy still seeds a reachable inner VH.
    {
        // Compute the recursion's inner offset (same math as hfs_open).
        TSK_OFF_T hfsplus_offset =
            (TSK_OFF_T)f_drAlBlSt * 512 +
            (TSK_OFF_T)f_drAlBlkSiz * (TSK_OFF_T)f_startBlock;
        // outer volume offset is 0 in our open call below.
        TSK_OFF_T inner_vh = hfsplus_offset + HFS_VH_OFF_LOCAL;
        if (hfsplus_offset != 0 && inner_vh >= 0 &&
            (size_t)inner_vh + 16 <= img_len) {
            // Ensure at least the HFS+ signature is present at the inner VH so
            // the recursion commits to the HFS+ path and reaches the catalog
            // B-tree traverse (hfs_cat_traverse) during hfs_find_highest_inum.
            be16(buf + (size_t)inner_vh + 0, HFS_SIG_HFSPLUS);
        }
    }

    // --- Open via the public auto-detect API ---
    // tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT) runs every opener, so hfs_open
    // fires, matches classic HFS, hits the wrapper branch, and recurses into the
    // fuzzer-controlled inner HFS+ volume -> hfs_find_highest_inum ->
    // hfs_cat_traverse. We intentionally do NOT call fls / file_open_meta /
    // dir enumeration here, to steer away from the unrelated
    // hfs_load_extended_attrs attribute-file parser; the catalog B-tree node
    // walk (the region under analysis) runs during open itself.
    TSK_IMG_INFO *img = NULL;
    TSK_FS_INFO *fs = NULL;

    try {
        img = mem_open(buf, img_len);
        if (img == NULL) {
            free(buf);
            return 0;
        }

        fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != NULL) {
            // Do not drive the attribute/metadata parser; just release.
            fs->close(fs);
            fs = NULL;
        }

        img->close(img);
        img = NULL;
    } catch (...) {
        if (fs != NULL)
            fs->close(fs);
        if (img != NULL)
            img->close(img);
        free(buf);
        return 0;
    }

    free(buf);
    return 0;
}