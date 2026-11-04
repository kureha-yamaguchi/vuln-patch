#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// HFS on-disk constants (from tsk/fs/tsk_hfs.h, stable public values)
#define HFS_VH_OFF_LOCAL 1024
#define HFS_SIG_HFS      0x4244  // 'BD'
#define HFS_SIG_HFSPLUS  0x482B  // 'H+'

// Offsets within hfs_mdb (classic HFS Master Directory Block).
// The MDB begins at HFS_VH_OFF (1024). Layout per TN1150 / tsk_hfs.h:
//   drSigWord            @ 0   (2 bytes)
//   drCrDate             @ 2   (4)
//   drLsMod              @ 6   (4)
//   drAtrb               @ 10  (2)
//   drNmFls              @ 12  (2)
//   drVBMSt              @ 14  (2)
//   drAllocPtr           @ 16  (2)
//   drNmAlBlks           @ 18  (2)
//   drAlBlkSiz           @ 20  (4)
//   drClpSiz             @ 24  (4)
//   drAlBlSt             @ 28  (2)
//   drNxtCNID            @ 30  (4)
//   ... (volume name etc) ...
//   drEmbedSigWord       @ 124 (2)
//   drEmbedExtent_startBlock @ 126 (2)
//   drEmbedExtent_blockCount @ 128 (2)
// These byte offsets match the hfs_mdb struct used by hfs_open's wrapper branch.
#define MDB_SIG_OFF            0
#define MDB_ALBLKSIZ_OFF       20
#define MDB_ALBLST_OFF         28
#define MDB_EMBEDSIG_OFF       124
#define MDB_EMBED_STARTBLK_OFF 126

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
    // Need enough to form a wrapper MDB and still carry an inner volume payload.
    if (size < 32)
        return 0;

    // --- Carve the wrapper embed fields from the first fuzz bytes. ---
    // Give the fuzzer the low range so the inner offset lands inside our buffer,
    // but still let it drive the exact field values (no safe clamp on the values
    // themselves — only the resulting offset is bounded by buffer size below).
    uint16_t drAlBlSt   = (uint16_t)(((uint32_t)data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz = ((uint32_t)data[2] << 8) | data[3];     // keep modest
    uint16_t startBlock = (uint16_t)(((uint32_t)data[4] << 8) | data[5]);

    // Compute embedded offset exactly as hfs_open does:
    //   hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock
    // We bound it so the inner volume lands within our synthetic image, giving
    // the fuzzer a live recursion target rather than a read past EOF.
    uint64_t inner_off =
        (uint64_t)drAlBlSt * 512ull +
        (uint64_t)drAlBlkSiz * (uint64_t)startBlock;

    // Cap the inner offset to a sane window; the embedded HFS+ volume header
    // sits at inner_off + HFS_VH_OFF (1024). Keep total image bounded.
    // The embedded payload is the original fuzz bytes (the PoC catalog data).
    const uint64_t MAX_INNER = 1u << 16; // 64 KiB window for the wrapper region
    inner_off &= (MAX_INNER - 1);
    // Re-derive consistent embed fields so the library recomputes the same offset.
    // Express inner_off purely through drAlBlSt*512 (set drAlBlkSiz*startBlock=0).
    drAlBlSt   = (uint16_t)(inner_off / 512ull);
    drAlBlkSiz = 0;
    startBlock = 0;
    uint64_t real_inner = (uint64_t)drAlBlSt * 512ull;

    // --- Build the synthetic HFS-wrapped image. ---
    // Region [0, real_inner+HFS_VH_OFF) holds the outer wrapper MDB.
    // At real_inner we splice the original fuzz bytes verbatim: the inner
    // hfs_open reads its superblock at real_inner+HFS_VH_OFF (1024) and its
    // catalog data from there, so the PoC's catalog B-tree bytes reach
    // hfs_cat_traverse via the recursive hfs_open -> hfs_find_highest_inum.
    size_t header_room = (size_t)real_inner + HFS_VH_OFF_LOCAL + 512;
    size_t total = header_room + size;

    // Guard against pathological sizes.
    if (total > (8u << 20))
        return 0;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    // Write the outer wrapper MDB at HFS_VH_OFF.
    uint8_t *mdb = buf + HFS_VH_OFF_LOCAL;
    put_be16(mdb + MDB_SIG_OFF, HFS_SIG_HFS);            // drSigWord = 'BD' (classic HFS)
    put_be32(mdb + MDB_ALBLKSIZ_OFF, drAlBlkSiz);        // drAlBlkSiz
    put_be16(mdb + MDB_ALBLST_OFF, drAlBlSt);            // drAlBlSt
    put_be16(mdb + MDB_EMBEDSIG_OFF, HFS_SIG_HFSPLUS);   // drEmbedSigWord = 'H+'
    put_be16(mdb + MDB_EMBED_STARTBLK_OFF, startBlock);  // embed startBlock = 0

    // Splice the fuzz bytes as the embedded (inner) HFS+ volume region.
    // The inner superblock is read at real_inner + HFS_VH_OFF; the PoC's bytes
    // are the catalog payload the inner traverse walks.
    memcpy(buf + real_inner, data, size);

    // --- Drive the real public API over the synthetic wrapped image. ---
    TSK_IMG_INFO *img = nullptr;
    TSK_FS_INFO *fs = nullptr;

    img = mem_open(buf, total);
    if (img == nullptr) {
        free(buf);
        return 0;
    }

    // Auto-detect open at offset 0: hfs_open sees the HFS wrapper, recurses to
    // the embedded HFS+ at real_inner, and runs hfs_find_highest_inum ->
    // hfs_cat_traverse over the attacker-controlled catalog node bytes.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Keep the route shallow: do NOT drive metadata/extended-attr parsing
        // (hfs_inode_lookup -> hfs_load_extended_attrs) which is an unrelated
        // parser stage. The open itself already exercises the catalog B-tree
        // traverse (hfs_find_highest_inum) — the region under analysis.
        fs->close(fs);
    }

    img->close(img);
    free(buf);
    return 0;
}