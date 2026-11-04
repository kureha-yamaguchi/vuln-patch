#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Offsets / magic constants mirrored from TSK's HFS on-disk layout.
// HFS_VH_OFF is where hfs_open reads its superblock (1024).
#ifndef HFS_VH_OFF
#define HFS_VH_OFF 1024
#endif
#ifndef HFS_VH_SIG_HFS
#define HFS_VH_SIG_HFS 0x4244      /* "BD" */
#endif
#ifndef HFS_VH_SIG_HFSPLUS
#define HFS_VH_SIG_HFSPLUS 0x482b  /* "H+" */
#endif

// Classic HFS MDB (hfs_mdb) field offsets relative to the MDB start.
// From tsk/fs/tsk_hfs.h layout:
//   drSigWord                @ 0   (2 bytes)
//   ... various date/attr fields ...
//   drAlBlkSiz               @ 20  (4 bytes)
//   drAlBlSt                 @ 28  (2 bytes)
//   drEmbedSigWord           @ 0x7C (124) (2 bytes)
//   drEmbedExtent_startBlock @ 0x7E (126) (2 bytes)
//   drEmbedExtent_blockCount @ 0x80 (128) (2 bytes)
// These match TSK's hfs_mdb struct ordering; we only need to populate the
// fields hfs_open's wrapper branch consumes.
#define MDB_DRALBLKSIZ_OFF 20
#define MDB_DRALBLST_OFF   28
#define MDB_DREMBEDSIG_OFF 124
#define MDB_DRSTARTBLK_OFF 126

static void put16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need room to build an outer MDB plus an inner HFS+ volume from the
    // fuzz payload. Keep per-input work cheap and bounded.
    if (size < 64)
        return 0;

    // --- Carve the controlling wrapper fields from the fuzz bytes. ---
    // hfsplus_offset = drAlBlSt*512 + drAlBlkSiz*startBlock.
    // The fuzzer owns these; we only clamp enough to keep the spliced inner
    // volume inside the image we actually allocate (so the recursion lands on
    // attacker-controlled catalog bytes rather than off the end of the image).
    uint16_t drAlBlSt  = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t drAlBlkSiz =
        (uint32_t)((data[2] << 24) | (data[3] << 16) |
                   (data[4] << 8) | data[5]);
    uint16_t startBlock = (uint16_t)((data[6] << 8) | data[7]);

    // The rest of the payload is the inner HFS+ volume image (verbatim, the
    // same bytes-to-bytes mapping the reference harness uses for mem_open).
    const uint8_t *inner = data + 8;
    size_t inner_size = size - 8;

    // Compute where hfs_open will recurse to. Keep it small and in-range so
    // the inner catalog bytes are the fuzzed payload.
    // Reduce the controlled fields modulo a bounded block so the embedded
    // offset is reachable within our allocated container but still driven by
    // the fuzzer (we do NOT clamp to any single "safe" value).
    uint64_t sector = (uint64_t)drAlBlSt;        // 512-byte sectors
    uint64_t block  = (uint64_t)drAlBlkSiz * (uint64_t)startBlock;
    uint64_t embed_off = sector * 512ULL + block;

    // The inner volume's superblock must sit at embed_off + HFS_VH_OFF.
    // Bound embed_off so the container stays a sane size.
    const uint64_t kMaxEmbed = 0x8000; // 32 KiB window for the embedded FS start
    embed_off %= (kMaxEmbed + 1);

    // Recompute wrapper fields to realize this bounded embed_off exactly via
    // drAlBlSt (in 512-byte sectors), leaving drAlBlkSiz/startBlock as noise
    // the library will still multiply (keeping them fuzzer-visible).
    // To preserve fuzzer control over the *branch-taking* decision we keep the
    // raw values for drAlBlkSiz/startBlock but set block=0 by making startBlock
    // 0 only when needed; simplest: encode the whole embed_off into drAlBlSt.
    uint16_t enc_drAlBlSt  = (uint16_t)((embed_off / 512ULL) & 0xffff);
    uint16_t enc_startBlock = 0; // keep multiplicative term out, offset is exact

    uint64_t real_embed = (uint64_t)enc_drAlBlSt * 512ULL;

    // Total container: inner volume placed at real_embed.
    // Ensure the inner superblock (HFS_VH_OFF bytes) and some catalog slack fit.
    uint64_t container_size = real_embed + HFS_VH_OFF + (uint64_t)inner_size + 512;
    if (container_size > (1u << 20)) // 1 MiB ceiling, keep it fast
        return 0;

    uint8_t *buf = (uint8_t *)calloc(1, (size_t)container_size);
    if (buf == nullptr)
        return 0;

    // --- Build the OUTER classic-HFS MDB at HFS_VH_OFF. ---
    uint8_t *mdb = buf + HFS_VH_OFF;
    put16be(mdb + 0, HFS_VH_SIG_HFS);                 // drSigWord = "BD"
    put32be(mdb + MDB_DRALBLKSIZ_OFF, drAlBlkSiz);    // fuzzer-driven
    put16be(mdb + MDB_DRALBLST_OFF, enc_drAlBlSt);    // selects embed offset
    put16be(mdb + MDB_DREMBEDSIG_OFF, HFS_VH_SIG_HFSPLUS); // take wrapper branch
    put16be(mdb + MDB_DRSTARTBLK_OFF, enc_startBlock);

    // --- Splice the inner HFS+ volume payload at the embedded offset. ---
    // hfs_open recurses to (offset + real_embed) and reads its superblock at
    // +HFS_VH_OFF, then parses catalog_header fields from these bytes.
    uint8_t *inner_dst = buf + real_embed;
    size_t avail = (size_t)(container_size - real_embed);
    size_t copy = inner_size < avail ? inner_size : avail;
    memcpy(inner_dst, inner, copy);

    // --- Drive the real API: open as an in-memory image, then call the
    //     HFS opener directly via the explicit HFS detect type so we exercise
    //     the HFS-wrapper recursion route (a sibling entry path the reference
    //     harness's TSK_FS_TYPE_DETECT path does not pin down). ---
    TSK_IMG_INFO *img = mem_open(buf, (size_t)container_size);
    if (img == nullptr) {
        free(buf);
        return 0;
    }

    TSK_FS_INFO *fs = nullptr;
    try {
        // Explicit HFS type -> tsk_fs_open_img_decrypt -> hfs_open.
        // hfs_open sees HFS sig + HFS+ drEmbedSigWord and recurses to the
        // fuzzed inner volume, reaching hfs_find_highest_inum ->
        // hfs_cat_traverse along the recursive (wrapped) route.
        fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    } catch (...) {
        img->close(img);
        free(buf);
        return 0;
    }

    if (fs != nullptr) {
        try {
            // Exercise directory enumeration on the opened (wrapped) volume,
            // driving hfs_dir_open_meta -> hfs_cat_traverse (another caller of
            // the faulting helper, per the call graph) before teardown.
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
            if (dir != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir);
                if (n > 64) n = 64;
                for (size_t i = 0; i < n; ++i) {
                    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                    if (f != nullptr)
                        tsk_fs_file_close(f);
                }
                tsk_fs_dir_close(dir);
            }
        } catch (...) {
            // fall through to close
        }
        fs->close(fs);
    }

    img->close(img);
    free(buf);
    return 0;
}